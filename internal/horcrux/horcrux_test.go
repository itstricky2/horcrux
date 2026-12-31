package horcrux

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"horcrux/internal/shamir"
)

var ctx = context.Background()

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func mustSplit(t *testing.T, content []byte, o SplitOptions) []string {
	t.Helper()
	if o.Dir == "" {
		o.Dir = t.TempDir()
	}
	if o.Name == "" {
		o.Name = "diary.txt"
	}
	paths, _, err := Split(ctx, bytes.NewReader(content), o)
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

// recover runs a full restore and returns the content and all complaints.
func recoverFrom(t *testing.T, paths ...string) ([]byte, []Problem, error) {
	t.Helper()
	ps, err := Load(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		return nil, ps.Problems, err
	}
	dir := t.TempDir()
	dst, err := u.Restore(ctx, filepath.Join(dir, "out"), false)
	if err != nil {
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("failed restore left files behind: %v", left)
		}
		return nil, append(ps.Problems, u.Suspect...), err
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return got, append(ps.Problems, u.Suspect...), nil
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// forge edits a piece and fixes its checksum, as an attacker would.
func forge(t *testing.T, path string, edit func(h *header, body []byte) []byte) {
	t.Helper()
	b := read(t, path)
	b = b[:len(b)-sha256.Size]
	pre, body, _ := bytes.Cut(b, []byte("\n"+bodyMarker+"\n"))
	line := pre[bytes.LastIndexByte(pre, '\n')+1:]
	var h header
	if err := json.Unmarshal(line, &h); err != nil {
		t.Fatal(err)
	}
	body = edit(&h, bytes.Clone(body))
	var out bytes.Buffer
	if err := writeHeader(&out, &h); err != nil {
		t.Fatal(err)
	}
	out.Write(body)
	sum := sha256.Sum256(out.Bytes())
	write(t, path, append(out.Bytes(), sum[:]...))
}

func TestRoundTrip(t *testing.T) {
	sizes := []int{0, 1, 100, chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize, 5*chunkSize + 77}
	for _, c := range [][2]int{{2, 2}, {5, 3}, {4, 4}, {3, 2}} {
		for _, size := range sizes {
			for _, gz := range []bool{false, true} {
				t.Run(fmt.Sprintf("%dof%d/%d/gzip=%v", c[1], c[0], size, gz), func(t *testing.T) {
					content := randomBytes(size)
					paths := mustSplit(t, content, SplitOptions{Total: c[0], Required: c[1], Gzip: gz})
					got, problems, err := recoverFrom(t, paths[c[0]-c[1]:]...)
					if err != nil || len(problems) > 0 || !bytes.Equal(got, content) {
						t.Fatalf("restore failed: %v %v", err, problems)
					}
				})
			}
		}
	}
	for _, size := range []int{0, 1, MaxDirect} {
		content := randomBytes(size)
		paths := mustSplit(t, content, SplitOptions{Total: 5, Required: 3, Direct: true})
		if got, _, err := recoverFrom(t, paths[1], paths[4], paths[2]); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("direct %d: %v", size, err)
		}
	}
	if _, _, err := Split(ctx, bytes.NewReader(randomBytes(MaxDirect+1)), SplitOptions{Name: "x", Total: 3, Required: 2, Direct: true, Dir: t.TempDir()}); err == nil {
		t.Error("oversized direct content accepted")
	}
}

func TestManyPieces(t *testing.T) {
	paths := mustSplit(t, []byte("hello"), SplitOptions{Total: 255, Required: 200})
	if got, _, err := recoverFrom(t, paths[55:]...); err != nil || string(got) != "hello" {
		t.Fatal(err)
	}
}

func TestGzipShrinks(t *testing.T) {
	content := bytes.Repeat([]byte("all work and no play "), 20000)
	paths := mustSplit(t, content, SplitOptions{Total: 3, Required: 2, Gzip: true})
	if n := len(read(t, paths[0])); n > len(content)/10 {
		t.Fatalf("piece is %d bytes", n)
	}
}

func TestTooFew(t *testing.T) {
	for _, direct := range []bool{false, true} {
		paths := mustSplit(t, []byte("secret"), SplitOptions{Total: 5, Required: 3, Direct: direct})
		if _, _, err := recoverFrom(t, paths[:2]...); err == nil || !strings.Contains(err.Error(), "3 required, 2 found") {
			t.Fatalf("got %v", err)
		}
		// Copies of a piece do not count twice.
		dup := filepath.Join(t.TempDir(), "copy.horcrux")
		write(t, dup, read(t, paths[0]))
		if _, _, err := recoverFrom(t, paths[0], paths[1], dup); err == nil {
			t.Fatal("duplicate counted")
		}
		if got, p, err := recoverFrom(t, paths[0], dup, paths[1], paths[2]); err != nil || len(p) > 0 || string(got) != "secret" {
			t.Fatalf("duplicate caused trouble: %v %v", p, err)
		}
	}
}

// Flipping any byte of a piece must be noticed.
func TestEveryByteIsProtected(t *testing.T) {
	for _, o := range []SplitOptions{{Total: 2, Required: 2}, {Total: 3, Required: 2}, {Total: 3, Required: 2, Direct: true}} {
		paths := mustSplit(t, []byte("some content"), o)
		orig := read(t, paths[0])
		for i := range orig {
			bad := bytes.Clone(orig)
			bad[i] ^= 1
			write(t, paths[0], bad)
			if p, err := OpenPiece(ctx, paths[0]); err == nil {
				p.file.Close()
				t.Fatalf("change to byte %d of %d not noticed", i, len(orig))
			}
		}
		for _, n := range []int{0, 1, 20, len(orig) / 2, len(orig) - 1} {
			write(t, paths[0], orig[:n])
			if _, err := OpenPiece(ctx, paths[0]); err == nil {
				t.Fatalf("truncation to %d not noticed", n)
			}
		}
		write(t, paths[0], append(bytes.Clone(orig), 0))
		if _, err := OpenPiece(ctx, paths[0]); err == nil {
			t.Fatal("extra data not noticed")
		}
	}
}

func TestDamagedPieceIsSkipped(t *testing.T) {
	content := randomBytes(200000)
	paths := mustSplit(t, content, SplitOptions{Total: 5, Required: 3})
	b := read(t, paths[0])
	b[len(b)/2] ^= 4
	write(t, paths[0], b)
	got, problems, err := recoverFrom(t, paths...)
	if err != nil || !bytes.Equal(got, content) || len(problems) != 1 || problems[0].Path != paths[0] {
		t.Fatalf("%v %v", err, problems)
	}
	if _, _, err := recoverFrom(t, paths[:3]...); err == nil {
		t.Fatal("restored without enough good pieces")
	}
}

func TestForgedPieces(t *testing.T) {
	content := randomBytes(3 * chunkSize)
	edits := map[string]func(h *header, body []byte) []byte{
		"share": func(h *header, b []byte) []byte { h.Share[3] ^= 1; return b },
		"meta":  func(h *header, b []byte) []byte { h.Meta[3] ^= 1; return b },
		"set":   func(h *header, b []byte) []byte { h.Set = strings.Repeat("ab", 16); return b },
		"index": func(h *header, b []byte) []byte { h.Index = h.Total - 1; return b },
		"body":  func(h *header, b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"drop":  func(h *header, b []byte) []byte { return b[:len(b)-sealedChunk] },
		"empty": func(h *header, b []byte) []byte { return nil },
		"swap": func(h *header, b []byte) []byte {
			return append(append(bytes.Clone(b[sealedChunk:2*sealedChunk]), b[:sealedChunk]...), b[2*sealedChunk:]...)
		},
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			// Whatever happens, wrong content must never come out.
			paths := mustSplit(t, content, SplitOptions{Total: 5, Required: 3})
			forge(t, paths[0], edit)
			for _, sel := range [][]string{paths[:3], paths} {
				got, _, err := recoverFrom(t, sel...)
				if err == nil && !bytes.Equal(got, content) {
					t.Fatal("wrong content restored")
				}
				if err != nil && len(sel) == 5 && name != "set" {
					t.Fatalf("spare pieces did not help: %v", err)
				}
			}
			if name == "swap" {
				return
			}
			striped := mustSplit(t, content, SplitOptions{Total: 3, Required: 3})
			forge(t, striped[0], edit)
			got, _, err := recoverFrom(t, striped...)
			if err == nil && !(name == "meta" && bytes.Equal(got, content)) {
				t.Fatal("altered striped piece accepted")
			}
		})
	}
	t.Run("direct", func(t *testing.T) {
		paths := mustSplit(t, []byte("pay Alice"), SplitOptions{Total: 4, Required: 2, Direct: true})
		forge(t, paths[0], func(h *header, b []byte) []byte { h.Share[len(h.Share)-1] ^= 1; return b })
		if _, _, err := recoverFrom(t, paths[:2]...); err == nil {
			t.Fatal("altered share accepted")
		}
		got, problems, err := recoverFrom(t, paths...)
		if err != nil || string(got) != "pay Alice" || len(problems) != 1 || problems[0].Path != paths[0] {
			t.Fatalf("culprit not isolated: %v %v", err, problems)
		}
	})
	t.Run("all pieces agree on wrong counts", func(t *testing.T) {
		paths := mustSplit(t, []byte("x"), SplitOptions{Total: 5, Required: 3})
		for _, p := range paths {
			forge(t, p, func(h *header, b []byte) []byte { h.Required = 4; return b })
		}
		if _, _, err := recoverFrom(t, paths...); err == nil {
			t.Fatal("altered parameters accepted")
		}
	})
}

func TestVerifyFindsBadCopy(t *testing.T) {
	paths := mustSplit(t, []byte("content"), SplitOptions{Total: 4, Required: 2})
	forge(t, paths[3], func(h *header, b []byte) []byte { b[0] ^= 1; return b })
	ps, err := Load(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	size, err := u.Verify(ctx)
	if err != nil || size != 7 || len(u.Suspect) != 1 || u.Suspect[0].Path != paths[3] {
		t.Fatalf("size=%d err=%v suspect=%v", size, err, u.Suspect)
	}
}

func TestMixedSets(t *testing.T) {
	dir := t.TempDir()
	mustSplit(t, []byte("one"), SplitOptions{Total: 3, Required: 2, Dir: dir, Label: "a"})
	mustSplit(t, []byte("two"), SplitOptions{Total: 3, Required: 2, Dir: dir, Label: "b"})
	ps, err := Load(ctx, []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	if _, err := ps.Unlock(ctx, ""); err == nil || !strings.Contains(err.Error(), "--set") {
		t.Fatalf("got %v", err)
	}
	seen := map[string]bool{}
	for _, p := range ps.Good {
		u, err := ps.Unlock(ctx, p.Set)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := u.WriteTo(ctx, &b); err != nil {
			t.Fatal(err)
		}
		seen[b.String()] = true
	}
	if !seen["one"] || !seen["two"] {
		t.Fatal("sets were confused")
	}
}

func TestPiecesHideNameAndContent(t *testing.T) {
	for _, direct := range []bool{false, true} {
		for _, p := range mustSplit(t, []byte("the treasure"), SplitOptions{Name: "treasure-map.txt", Total: 3, Required: 2, Direct: direct}) {
			if bytes.Contains(read(t, p), []byte("treasure")) || strings.Contains(filepath.Base(p), "treasure") {
				t.Errorf("%s reveals the name or content", p)
			}
		}
	}
}

func TestUnsafeStoredName(t *testing.T) {
	for _, name := range []string{"../evil", "/tmp/evil", "..", ".", "a/b", `a\b`, "a:b", "a\nb", "\x1b[2J", ".zshrc", "-rf", "photo\u202egpj.exe", "a\u009b2J"} {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			t.Chdir(t.TempDir())
			ps, err := Load(ctx, mustSplit(t, []byte("x"), SplitOptions{Name: name, Total: 2, Required: 2}))
			if err != nil {
				t.Fatal(err)
			}
			defer ps.Close()
			u, err := ps.Unlock(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := u.Restore(ctx, "", true); err == nil {
				t.Fatal("unsafe name used")
			}
			if _, err := u.Restore(ctx, "chosen", false); err != nil {
				t.Fatalf("explicit name refused: %v", err)
			}
		})
	}
}

func TestNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	o := SplitOptions{Name: "f", Total: 3, Required: 2, Dir: dir, Label: "x"}
	paths := mustSplit(t, []byte("first"), o)
	before := read(t, paths[2])
	os.Remove(paths[0])
	if _, _, err := Split(ctx, strings.NewReader("second"), o); err == nil {
		t.Fatal("overwrote pieces")
	}
	if _, err := os.Stat(paths[0]); err == nil || !bytes.Equal(before, read(t, paths[2])) {
		t.Fatal("refused split still changed files")
	}
	o.Force = true
	if got, _, err := recoverFrom(t, mustSplit(t, []byte("second"), o)...); err != nil || string(got) != "second" {
		t.Fatal(err)
	}

	ps, _ := Load(ctx, []string{dir})
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out")
	write(t, dst, []byte("precious"))
	if _, err := u.Restore(ctx, dst, false); err == nil || string(read(t, dst)) != "precious" {
		t.Fatal("overwrote output")
	}
	if _, err := u.Restore(ctx, dst, true); err != nil || string(read(t, dst)) != "second" {
		t.Fatal("--force did not replace output")
	}
}

type failingReader struct{ left int }

func (f *failingReader) Read(b []byte) (int, error) {
	if f.left <= 0 {
		return 0, errors.New("disk on fire")
	}
	n := min(len(b), f.left)
	f.left -= n
	return n, nil
}

func TestFailedSplitLeavesNothing(t *testing.T) {
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, gz := range []bool{false, true} {
		dir := t.TempDir()
		o := SplitOptions{Name: "f", Total: 3, Required: 2, Dir: dir, Gzip: gz}
		if _, _, err := Split(ctx, &failingReader{3 * chunkSize}, o); err == nil {
			t.Fatal("read error ignored")
		}
		if _, _, err := Split(cancelled, strings.NewReader("x"), o); err == nil {
			t.Fatal("cancellation ignored")
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Fatalf("left behind: %v", left)
		}
	}
}

func TestBadCounts(t *testing.T) {
	for _, c := range [][2]int{{0, 0}, {1, 1}, {3, 1}, {2, 3}, {256, 2}, {3, -1}} {
		if _, _, err := Split(ctx, strings.NewReader("x"), SplitOptions{Name: "f", Total: c[0], Required: c[1], Dir: t.TempDir()}); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
}

// Stored pieces must stay restorable by later versions.
func TestStoredV3Pieces(t *testing.T) {
	want := read(t, "testdata/v3/diary.txt")
	for _, kind := range []string{"replicated", "striped", "direct"} {
		paths, _ := filepath.Glob("testdata/v3/" + kind + "_*.horcrux")
		if got, p, err := recoverFrom(t, paths...); err != nil || len(p) > 0 || !bytes.Equal(got, want) {
			t.Errorf("%s: %v %v", kind, err, p)
		}
	}
}

// These pieces were made by the original program and come from its repository.
func TestOriginalSample(t *testing.T) {
	paths, _ := filepath.Glob("testdata/legacy/*.horcrux")
	if len(paths) != 5 {
		t.Fatal("samples missing")
	}
	got, _, err := recoverFrom(t, paths...)
	if err != nil || !bytes.Equal(got, read(t, "testdata/legacy/diary.txt")) {
		t.Fatalf("wrong content: %v", err)
	}
	if _, _, err := recoverFrom(t, paths[:4]...); err == nil {
		t.Fatal("restored from too few")
	}
}

func legacyPieces(t *testing.T, content []byte, n, m int) []string {
	t.Helper()
	key := randomBytes(keySize)
	shares, err := shamir.Split(rand.Reader, key, n, m)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := ofb(bytes.NewReader(content), key)
	var body bytes.Buffer
	body.ReadFrom(r)
	dir := t.TempDir()
	var paths []string
	for i, s := range shares {
		h, _ := json.Marshal(legacyHeader{"../old.txt", 1645300558, i + 1, n, m, append(s, byte(i+1))})
		path := filepath.Join(dir, fmt.Sprintf("old_%d_of_%d.horcrux", i+1, n))
		write(t, path, append([]byte(legacyMagic+"\n# more\n\n-- HEADER --\n"+string(h)+"\n-- BODY --\n"), body.Bytes()...))
		paths = append(paths, path)
	}
	return paths
}

func TestLegacyReplicated(t *testing.T) {
	content := randomBytes(1000)
	paths := legacyPieces(t, content, 5, 3)
	for _, sel := range [][]string{paths, paths[2:]} {
		if got, _, err := recoverFrom(t, sel...); err != nil || !bytes.Equal(got, content) {
			t.Fatal(err)
		}
	}
	ps, _ := Load(ctx, paths)
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Restore(ctx, "", true); err == nil {
		t.Fatal("old piece escaped the folder")
	}
	b := read(t, paths[1])
	b[len(b)-1] ^= 1
	write(t, paths[1], b)
	if _, _, err := recoverFrom(t, paths[:3]...); err == nil {
		t.Fatal("differing copies not noticed")
	}
}

func FuzzOpenPiece(f *testing.F) {
	for _, g := range []string{"testdata/v3/*.horcrux", "testdata/legacy/*.horcrux"} {
		paths, _ := filepath.Glob(g)
		for _, p := range paths {
			b, _ := os.ReadFile(p)
			f.Add(b, false)
			if len(b) > 32 {
				f.Add(b[:len(b)-32], true)
			}
		}
	}
	f.Fuzz(func(t *testing.T, b []byte, fix bool) {
		if fix { // get past the checksum, to exercise the parser
			sum := sha256.Sum256(b)
			b = append(bytes.Clone(b), sum[:]...)
		}
		path := filepath.Join(t.TempDir(), "p.horcrux")
		write(t, path, b)
		ps, err := Load(ctx, []string{path})
		if err != nil {
			t.Fatal(err)
		}
		defer ps.Close()
		if _, err := ps.Unlock(ctx, ""); err == nil {
			t.Fatal("unlocked with a single piece")
		}
	})
}
