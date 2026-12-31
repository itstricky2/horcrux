// Command horcrux splits a file into encrypted pieces, some number of which
// restore it.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"horcrux/internal/horcrux"
)

const version = "0.2.2"

const usage = `horcrux splits a file into encrypted pieces. Any M of the N pieces restore it.

Usage:
  horcrux split   [-n N] [-m M] [options] FILE   split FILE ("-" reads standard input)
  horcrux restore [options] [PATH...]            restore from pieces or folders (default: .)
  horcrux verify  [--set ID] [PATH...]           test a restore without writing the content
  horcrux query   PIECE...                       describe pieces
  horcrux version

Split options:
  -n N          number of pieces to make (2-255)
  -m M          number of pieces needed to restore (2-N)
  -d DIR        where to put the pieces (default: next to FILE)
  -z            compress before encrypting
  --direct      share the content itself instead of an encryption key (up to 4 KiB)
  --label NAME  start of the piece file names (default: a random ID)
  --force       overwrite existing pieces

Restore options:
  -o FILE       where to write ("-" is standard output; default: the original name)
  --force       overwrite an existing file
  --set ID      only use pieces of this set; give the whole ID shown by split
`

// clean makes one line of text safe to print. File names and piece contents can come from
// other people, and could otherwise send control codes to the terminal or fake
// lines of output.
func clean(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if unicode.IsPrint(r) && !(r == utf8.RuneError && n == 1) {
			b.WriteString(s[:n])
		} else {
			q := strconv.QuoteToASCII(s[:n])
			b.WriteString(q[1 : len(q)-1])
		}
		s = s[n:]
	}
	return b.String()
}

// warnLeftovers looks in dirs, ignoring any that are not folders.
func warnLeftovers(w io.Writer, dirs ...string) {
	seen := map[string]bool{}
	for _, dir := range dirs {
		if dir = filepath.Clean(dir); seen[dir] {
			continue
		}
		seen[dir] = true
		temporary, replaced := horcrux.Leftovers(dir)
		for _, p := range temporary {
			fmt.Fprintf(w, "warning: %s was left by an interrupted run and may hold decrypted content; delete it if no other horcrux is running\n", clean(p))
		}
		for _, p := range replaced {
			fmt.Fprintf(w, "warning: %s is an old piece left by an interrupted split --force; delete it if the new pieces pass verify, or else rename it back\n", clean(p))
		}
	}
}

// interruptible lets a read that waits for input, such as from a terminal, end
// when ctx does. The abandoned read keeps going, so r must not be used again.
type interruptible struct {
	ctx context.Context
	r   io.Reader
}

func (i interruptible) Read(b []byte) (int, error) {
	if err := i.ctx.Err(); err != nil {
		return 0, err
	}
	type result struct {
		n   int
		err error
	}
	buf := make([]byte, len(b)) // b belongs to the caller again once we return
	done := make(chan result, 1)
	go func() {
		n, err := i.r.Read(buf)
		done <- result{n, err}
	}()
	select {
	case r := <-done:
		return copy(b, buf[:r.n]), r.err
	case <-i.ctx.Done():
		return 0, i.ctx.Err()
	}
}

func isTerminal(f any) bool {
	file, ok := f.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// terminalWriter refuses control characters, which restored content could use to
// take over the terminal.
type terminalWriter struct {
	w    io.Writer
	last byte
}

func (t *terminalWriter) Write(b []byte) (int, error) {
	for _, c := range b {
		// UTF-8 encodes the control characters U+0080 to U+009F as C2 80 to C2 9F.
		if c < 0x20 && c != '\n' && c != '\t' || c == 0x7f || c >= 0x80 && c < 0xa0 && (t.last == 0xc2 || t.last < 0x80) {
			return 0, errors.New("the content is not plain text, so it will not be shown on a terminal; use -o FILE")
		}
		t.last = c
	}
	return t.w.Write(b)
}

// setFlag adds --set. Giving it an empty value is an error, as that is more
// likely an unset shell variable than a wish to accept any set.
func setFlag(fs *flag.FlagSet) *string {
	set := new(string)
	fs.Func("set", "", func(s string) (err error) {
		*set, err = horcrux.ParseSetID(s)
		return err
	})
	return set
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, context.Canceled) {
			err = errors.New("interrupted")
		}
		fmt.Fprintln(os.Stderr, "horcrux:", clean(err.Error()))
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no command given")
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "split":
		return split(ctx, args, stdin, stdout, stderr)
	case "restore", "bind": // bind is the original tool's name for it
		return restore(ctx, args, stdout, stderr)
	case "verify":
		return verify(ctx, args, stdout, stderr)
	case "query":
		return query(ctx, args, stdout)
	case "version", "--version":
		fmt.Fprintln(stdout, "horcrux", version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; see horcrux help", cmd)
}

// parse handles flags that come before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) (rest []string, err error) {
	fs.SetOutput(io.Discard)
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, errors.New("see horcrux help")
			}
			return nil, err
		}
		used := len(args) - fs.NArg()
		if used > 0 && args[used-1] == "--" {
			return append(rest, fs.Args()...), nil
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
}

func split(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	var o horcrux.SplitOptions
	fs := flag.NewFlagSet("split", flag.ContinueOnError)
	fs.IntVar(&o.Total, "n", 0, "")
	fs.IntVar(&o.Required, "m", 0, "")
	fs.IntVar(&o.Required, "t", 0, "") // the original tool's name for -m
	fs.StringVar(&o.Dir, "d", "", "")
	fs.StringVar(&o.Label, "label", "", "")
	fs.BoolVar(&o.Gzip, "z", false, "")
	fs.BoolVar(&o.Direct, "direct", false, "")
	fs.BoolVar(&o.Force, "force", false, "")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("split needs exactly one file")
	}
	path := rest[0]
	terminal := isTerminal(stdin)
	stdin = interruptible{ctx, stdin}

	var src io.Reader
	if path == "-" {
		if o.Total == 0 || o.Required == 0 {
			return errors.New("give both -n and -m when reading standard input")
		}
		if terminal {
			fmt.Fprintln(stderr, "Reading from the terminal, where what you type is visible. Press Ctrl-D to finish.")
		}
		src, o.Name = stdin, "secret"
	} else {
		if info, err := os.Stat(path); err != nil {
			return err
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		src, o.Name = f, filepath.Base(path)
		if o.Dir == "" {
			o.Dir = filepath.Dir(path)
		}
	}
	if o.Dir == "" {
		o.Dir = "."
	}
	in := bufio.NewReader(stdin)
	if o.Total == 0 {
		if o.Total, err = ask(in, stderr, "How many pieces do you want? "); err != nil {
			return err
		}
	}
	if o.Required == 0 {
		if o.Required, err = ask(in, stderr, "How many should be needed to restore the file? "); err != nil {
			return err
		}
	}

	warnLeftovers(stderr, o.Dir)
	paths, set, err := horcrux.Split(ctx, src, o)
	if err != nil {
		return err
	}
	for _, p := range paths {
		fmt.Fprintln(stdout, p)
	}
	fmt.Fprintf(stderr, "Made %d pieces; any %d restore the file. A test restore succeeded.\n", o.Total, o.Required)
	fmt.Fprintf(stderr, "Set ID: %s\nRecord it: \"restore --set ID\" then refuses pieces forged by someone else.\n", set)
	return nil
}

func ask(in *bufio.Reader, out io.Writer, question string) (int, error) {
	fmt.Fprint(out, question)
	line, err := in.ReadString('\n')
	if errors.Is(err, context.Canceled) {
		return 0, err
	}
	if err != nil && line == "" {
		return 0, errors.New("no answer; use -n and -m")
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		return 0, errors.New("not a number")
	}
	return n, nil
}

// unlock loads pieces and recovers their key. The caller closes the pieces.
func unlock(ctx context.Context, paths []string, set string, stderr io.Writer) (*horcrux.Pieces, *horcrux.Unlocked, error) {
	if len(paths) == 0 {
		paths = []string{"."}
	}
	warnLeftovers(stderr, paths...)
	ps, err := horcrux.Load(ctx, paths)
	if err != nil {
		return nil, nil, err
	}
	report(stderr, ps.Problems)
	u, err := ps.Unlock(ctx, set)
	if err != nil {
		ps.Close()
		return nil, nil, err
	}
	report(stderr, u.Suspect)
	if u.Legacy {
		fmt.Fprintln(stderr, "warning: these pieces use the original tool's format, which cannot detect all damage or any forgery; check the result")
	}
	return ps, u, nil
}

func report(w io.Writer, problems []horcrux.Problem) {
	for _, p := range problems {
		fmt.Fprintln(w, "warning: bad piece", clean(p.String()))
	}
}

func restore(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	out := fs.String("o", "", "")
	force := fs.Bool("force", false, "")
	set := setFlag(fs)
	paths, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	ps, u, err := unlock(ctx, paths, *set, stderr)
	if err != nil {
		return err
	}
	defer ps.Close()
	known := len(u.Suspect)
	defer func() { report(stderr, u.Suspect[known:]) }()
	if *out == "-" {
		if isTerminal(stdout) {
			stdout = &terminalWriter{w: stdout}
		}
		return u.WriteTo(ctx, stdout)
	}
	if dir := filepath.Dir(*out); !slices.ContainsFunc(paths, func(p string) bool { return filepath.Clean(p) == dir }) {
		warnLeftovers(stderr, dir)
	}
	path, err := u.Restore(ctx, *out, *force)
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, "Restored", clean(path))
	return nil
}

func verify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	set := setFlag(fs)
	paths, err := parse(fs, args)
	if err != nil {
		return err
	}
	ps, u, err := unlock(ctx, paths, *set, stderr)
	if err != nil {
		return err
	}
	defer ps.Close()
	known := len(u.Suspect)
	size, err := u.Verify(ctx)
	report(stderr, u.Suspect[known:])
	if err != nil {
		return err
	}
	if u.Legacy {
		fmt.Fprintf(stdout, "%q can be decrypted (%d bytes), but the old format cannot prove that it is intact.\n", u.Name, size)
	} else {
		fmt.Fprintf(stdout, "OK: %q can be restored (%d bytes); %d of %d pieces needed.\nSet ID: %s\n", u.Name, size, u.Required, u.Total, u.Set)
	}
	if bad := len(ps.Problems) + len(u.Suspect); bad > 0 {
		return fmt.Errorf("%d piece(s) are bad and should be replaced", bad)
	}
	return nil
}

func query(ctx context.Context, args []string, stdout io.Writer) error {
	paths, err := parse(flag.NewFlagSet("query", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("query needs at least one piece")
	}
	failed := 0
	for _, path := range paths {
		ps, err := horcrux.Load(ctx, []string{path})
		if err != nil {
			return err
		}
		for _, p := range ps.Problems {
			fmt.Fprintln(stdout, clean(p.String()))
			failed++
		}
		for _, p := range ps.Good {
			state := "checksum OK"
			if p.Legacy {
				state = "old format, no checksum"
			}
			fmt.Fprintf(stdout, "%s: piece %d of %d, %d needed, %s, set %q, %s\n", clean(p.Path), p.Index, p.Total, p.Required, p.Mode, p.Set, state)
		}
		ps.Close()
	}
	if failed > 0 {
		return fmt.Errorf("%d file(s) could not be read as pieces", failed)
	}
	return nil
}
