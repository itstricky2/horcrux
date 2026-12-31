package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cli(stdin string, args ...string) (stdout, stderr string, err error) {
	var o, e bytes.Buffer
	err = run(context.Background(), args, strings.NewReader(stdin), &o, &e)
	return o.String(), e.String(), err
}

func TestCommands(t *testing.T) {
	t.Chdir(t.TempDir())
	os.WriteFile("diary.txt", []byte("dear diary"), 0o600)

	// Flags may follow the file, and -t works as in the original.
	if _, e, err := cli("", "split", "diary.txt", "-n", "3", "-t", "2", "-d", "out"); err != nil {
		t.Fatal(err, e)
	}
	pieces, _ := filepath.Glob("out/*.horcrux")
	if len(pieces) != 3 {
		t.Fatal(pieces)
	}
	if o, _, err := cli("", "query", pieces[0]); err != nil || !strings.Contains(o, "piece 1 of 3, 2 needed") || strings.Contains(o, "diary") {
		t.Fatal(o, err)
	}
	if o, _, err := cli("", "verify", "out"); err != nil || !strings.Contains(o, "OK") {
		t.Fatal(o, err)
	}
	if _, _, err := cli("", "restore", "out"); err == nil {
		t.Fatal("overwrote diary.txt")
	}
	os.Remove("diary.txt")
	if _, _, err := cli("", "bind", "out"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile("diary.txt"); string(b) != "dear diary" {
		t.Fatalf("%q", b)
	}

	// A damaged piece is reported; verify fails but restore still works.
	os.WriteFile(pieces[0], []byte("junk"), 0o600)
	if o, e, err := cli("", "verify", "out"); err == nil || !strings.Contains(o, "OK") || !strings.Contains(e, pieces[0]) {
		t.Fatal(o, e, err)
	}
	if o, _, err := cli("", "restore", "out", "-o", "-"); err != nil || o != "dear diary" {
		t.Fatal(o, err)
	}
	if _, _, err := cli("", "query", pieces[0]); err == nil {
		t.Fatal("query accepted junk")
	}
}

func TestSecretFromStdinAndPrompts(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, _, err := cli("hunter2", "split", "-n", "3", "-m", "2", "--direct", "-d", "s", "-"); err != nil {
		t.Fatal(err)
	}
	if o, _, err := cli("", "restore", "-o", "-", "s"); err != nil || o != "hunter2" {
		t.Fatal(o, err)
	}
	if _, _, err := cli("hunter2", "split", "-"); err == nil {
		t.Fatal("stdin without counts accepted")
	}
	os.WriteFile("f", []byte("x"), 0o600)
	if o, _, err := cli("4\n2\n", "split", "f"); err != nil || strings.Count(o, "\n") != 4 {
		t.Fatal(o, err)
	}
}

func TestUsageErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{nil, {"nope"}, {"split"}, {"split", "missing"}, {"split", "."}, {"split", "-x", "f"}, {"restore"}, {"restore", "missing"}, {"query"}} {
		if _, _, err := cli("", args...); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
}

func TestHostileFileNamesAreEscaped(t *testing.T) {
	t.Chdir(t.TempDir())
	os.Mkdir("p", 0o700)
	if err := os.WriteFile("p/a\x1b[31m\u202e\u009b.horcrux", []byte("junk\n"), 0o600); err != nil {
		t.Skip(err)
	}
	for _, args := range [][]string{{"verify", "p"}, {"restore", "p"}, {"query", "p"}} {
		o, e, err := cli("", args...)
		if err == nil || strings.ContainsAny(o+e, "\x1b\u202e\u009b") || !strings.Contains(o+e, `a\x1b[31m`) {
			t.Errorf("%v printed %q %q", args, o, e)
		}
	}
	if got := clean("ok é\n\x9b\x1b"); got != `ok é\n\x9b\x1b` {
		t.Errorf("%q", got)
	}
}

func TestLeftoversAreReported(t *testing.T) {
	t.Chdir(t.TempDir())
	os.WriteFile("f", []byte("x"), 0o600)
	if _, e, err := cli("", "split", "-n", "2", "-m", "2", "-d", "p", "f"); err != nil || strings.Contains(e, "interrupted") || !strings.Contains(e, "Set ID: ") {
		t.Fatal(e, err)
	}
	os.WriteFile(".horcrux-tmp-123", []byte("x"), 0o600)
	if _, e, err := cli("", "restore", "-o", "g", "p"); err != nil || !strings.Contains(e, ".horcrux-tmp-123") {
		t.Fatal(e, err)
	}
}

func TestFileNamesCannotFakeOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	os.Mkdir("p", 0o700)
	if err := os.WriteFile("p/a\nOK: fake.horcrux", []byte("junk\n"), 0o600); err != nil {
		t.Skip(err)
	}
	for _, cmd := range []string{"verify", "restore", "query"} {
		o, e, err := cli("", cmd, "p")
		if err == nil || strings.Contains(o+e, "\nOK") || !strings.Contains(o+e, `a\nOK: fake`) {
			t.Errorf("%s printed %q", cmd, o+e)
		}
	}
	if _, _, err := cli("", "restore", "p\nOK: fake"); err == nil || strings.Contains(clean(err.Error()), "\n") {
		t.Errorf("error can fake a line: %v", err)
	}
}

func TestSetNeedsWholeID(t *testing.T) {
	t.Chdir(t.TempDir())
	os.WriteFile("f", []byte("x"), 0o600)
	_, e, err := cli("", "split", "-n", "3", "-m", "2", "-d", "p", "f")
	if err != nil {
		t.Fatal(err)
	}
	_, id, _ := strings.Cut(e, "Set ID: ")
	id, _, _ = strings.Cut(id, "\n")
	for _, cmd := range []string{"verify", "restore"} {
		for _, bad := range []string{"", id[:8], "0" + id[1:31]} {
			if _, _, err := cli("", cmd, "--set", bad, "p"); err == nil || !strings.Contains(err.Error(), "whole set ID") {
				t.Errorf("%s --set %q: %v", cmd, bad, err)
			}
		}
	}
	if o, _, err := cli("", "restore", "--set", id, "-o", "-", "p"); err != nil || o != "x" {
		t.Errorf("%q %v", o, err)
	}
}

func TestInterruptWhileWaitingForInput(t *testing.T) {
	t.Chdir(t.TempDir())
	os.WriteFile("f", []byte("x"), 0o600)
	for _, args := range [][]string{
		{"split", "f"}, // asks for the counts
		{"split", "-n", "3", "-m", "2", "-d", "p", "-"},
		{"split", "-n", "3", "-m", "2", "-d", "p", "--direct", "-"},
		{"split", "-n", "3", "-m", "2", "-d", "p", "-z", "-"},
	} {
		silent, w := io.Pipe() // never delivers anything
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			var o, e bytes.Buffer
			done <- run(ctx, args, silent, &o, &e)
		}()
		time.Sleep(50 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%v: %v", args, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%v did not stop", args)
		}
		w.Close()
		if left, _ := os.ReadDir("p"); len(left) != 0 {
			t.Errorf("%v left %v", args, left)
		}
	}
}

func TestReplacedPiecesAreReported(t *testing.T) {
	t.Chdir(t.TempDir())
	os.WriteFile("f", []byte("x"), 0o600)
	if _, _, err := cli("", "split", "-n", "2", "-m", "2", "-d", "p", "f"); err != nil {
		t.Fatal(err)
	}
	old := filepath.FromSlash("p/x_1_of_2.horcrux.replaced-0123abcd")
	os.WriteFile(old, []byte("x"), 0o600)
	for _, args := range [][]string{{"verify", "p"}, {"restore", "-o", "g", "p"}, {"restore", "-o", "p/g", "p"}, {"split", "-n", "2", "-m", "2", "-d", "p", "--label", "y", "f"}} {
		if _, e, err := cli("", args...); err != nil || strings.Count(e, old) != 1 {
			t.Errorf("%v: %v %q", args, err, e)
		}
	}
}

func TestTerminalGetsOnlyPlainText(t *testing.T) {
	for text, ok := range map[string]bool{
		"plain\ttext\n": true, "é ü 日本 à": true, "\x1b]0;x\a": false, "a\rb": false, "\u009b2J": false, "\x9b2J": false, "\x7f": false,
	} {
		var b bytes.Buffer
		_, err := io.WriteString(&terminalWriter{w: &b}, text)
		if (err == nil) != ok || (!ok && b.Len() > 0) {
			t.Errorf("%q: err=%v wrote %q", text, err, b.String())
		}
		// The same must hold when the text arrives byte by byte.
		w := &terminalWriter{w: io.Discard}
		err = nil
		for i := 0; i < len(text) && err == nil; i++ {
			_, err = w.Write([]byte{text[i]})
		}
		if (err == nil) != ok {
			t.Errorf("%q in parts: %v", text, err)
		}
	}
}
