package horcrux

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"horcrux/internal/shamir"
)

// Each test here is an attack or failure found in the security review of 0.1.0.

// forgedSet makes pieces with the attacker's own key and content. They claim to
// belong to set, unless that is empty.
func forgedSet(t *testing.T, set, content string, n, m int, direct bool) []string {
	t.Helper()
	key := randomBytes(keySize)
	h := header{Total: n, Required: m, Mode: Replicated}
	if direct {
		h.Mode = Direct
	}
	h.Set = set
	if set == "" {
		h.Set, _ = setID(key, &h)
	}
	secret := key
	var body bytes.Buffer
	if direct {
		secret = packDirect(key, &h, "diary.txt", []byte(content))
	} else {
		h.Meta, _ = sealMeta(key, &h, metadata{Name: "diary.txt"})
		aead, _ := newAEAD(key, &h, "body")
		sealStream(strings.NewReader(content), aead, func(_ uint64, b []byte) error { body.Write(b); return nil })
	}
	shares, err := shamir.Split(rand.Reader, secret, n, m)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var paths []string
	for i, s := range shares {
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("0_%d.horcrux", i)))
		if err != nil {
			t.Fatal(err)
		}
		w := &pieceWriter{f: f, h: sha256.New()}
		h.Index, h.Share = i+1, s
		writeHeader(w, &h)
		w.Write(body.Bytes())
		if err := w.finish(); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, f.Name())
	}
	return paths
}

func setOf(t *testing.T, path string) string {
	t.Helper()
	p, err := OpenPiece(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	p.file.Close()
	return p.Set
}

func join(a ...[]string) (all []string) {
	for _, s := range a {
		all = append(all, s...)
	}
	return all
}

func TestForgedSetCannotReplaceContent(t *testing.T) {
	for _, direct := range []bool{false, true} {
		g := mustSplit(t, []byte("GENUINE"), SplitOptions{Total: 5, Required: 3, Direct: direct})
		set := setOf(t, g[0])

		// The helper's forgeries must be valid, or the test would prove nothing.
		if got, _, err := recoverFrom(t, forgedSet(t, "", "FORGED", 4, 2, direct)...); err != nil || string(got) != "FORGED" {
			t.Fatalf("test helper is broken: %q %v", got, err)
		}

		for _, forged := range [][]string{
			forgedSet(t, set, "FORGED", 6, 2, direct)[:4], // other counts
			forgedSet(t, set, "FORGED", 5, 3, direct),     // same counts
		} {
			got, problems, err := recoverFrom(t, join(forged, g[:3])...)
			if err != nil || string(got) != "GENUINE" {
				t.Errorf("direct=%v: got %q, %v", direct, got, err)
			}
			for _, p := range problems {
				for _, real := range g {
					if p.Path == real {
						t.Errorf("genuine piece blamed: %v", p)
					}
				}
			}
			if got, _, err := recoverFrom(t, join(forged, g[:2])...); err == nil {
				t.Errorf("direct=%v: %q restored without enough genuine pieces", direct, got)
			}
			if got, _, err := recoverFrom(t, forged...); err == nil {
				t.Errorf("direct=%v: forged set accepted under the genuine ID: %q", direct, got)
			}
		}

		// A forged set with its own ID needs a choice, and the recorded ID decides.
		ps, err := Load(ctx, join(forgedSet(t, "", "FORGED", 5, 3, direct), g))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ps.Unlock(ctx, ""); err == nil {
			t.Error("silently chose between two sets")
		}
		u, err := ps.Unlock(ctx, set)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := u.WriteTo(ctx, &b); err != nil || b.String() != "GENUINE" {
			t.Errorf("got %q, %v", b.String(), err)
		}
		ps.Close()
	}
}

func TestBadPiecesAreLeftOut(t *testing.T) {
	flip := func(at int) func(h *header, b []byte) []byte {
		return func(h *header, b []byte) []byte { h.Share[at%len(h.Share)] ^= 1; return b }
	}
	for _, c := range []struct{ n, m, bad int }{{16, 8, 1}, {20, 10, 5}, {60, 30, 15}, {255, 200, 27}, {5, 3, 2}, {7, 2, 5}} {
		for _, direct := range []bool{false, true} {
			if direct && c.n == 255 {
				continue // slow to split; the same code runs
			}
			paths := mustSplit(t, []byte("GENUINE"), SplitOptions{Total: c.n, Required: c.m, Direct: direct})
			for i := range c.bad {
				forge(t, paths[i], flip(i*31))
			}
			got, problems, err := recoverFrom(t, paths...)
			if err != nil || string(got) != "GENUINE" || len(problems) != c.bad {
				t.Errorf("%+v direct=%v: %q %v, %d complaints", c, direct, got, err, len(problems))
			}
		}
	}

	// Another share length must not disturb the comparison.
	paths := mustSplit(t, []byte("GENUINE"), SplitOptions{Total: 40, Required: 20, Direct: true})
	forge(t, paths[0], func(h *header, b []byte) []byte { h.Share = append(h.Share, 1); return b })
	if got, _, err := recoverFrom(t, paths...); err != nil || string(got) != "GENUINE" {
		t.Errorf("odd length: %v", err)
	}
}

func TestHopelessSearchIsBoundedAndCancellable(t *testing.T) {
	paths := mustSplit(t, []byte("x"), SplitOptions{Total: 60, Required: 40})
	for i := range 30 {
		forge(t, paths[i], func(h *header, b []byte) []byte { h.Share[i] ^= 1; return b })
	}
	ps, err := Load(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	defer func(d time.Duration) { searchTime = d }(searchTime)
	searchTime = time.Second
	start := time.Now()
	if _, err := ps.Unlock(ctx, ""); err == nil {
		t.Fatal("impossible restore succeeded")
	}
	full := time.Since(start)
	t.Logf("gave up after %v", full)
	if full > 10*time.Second {
		t.Error("search takes too long")
	}

	// Altering only the content of direct pieces makes each attempt expensive.
	paths = mustSplit(t, bytes.Repeat([]byte("x"), 4000), SplitOptions{Total: 40, Required: 20, Direct: true})
	for i := range 15 {
		forge(t, paths[i], func(h *header, b []byte) []byte { h.Share[100+i] ^= 1; return b })
	}
	direct, err := Load(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	start = time.Now()
	if _, err := direct.Unlock(ctx, ""); err == nil {
		t.Error("expected the search to give up")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("direct search took %v", d)
	}

	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ps.Unlock(c, ""); err != context.Canceled {
		t.Errorf("cancellation ignored: %v", err)
	}
}

func TestDirectHidesLengths(t *testing.T) {
	size := func(name, content string) int {
		return len(read(t, mustSplit(t, []byte(content), SplitOptions{Name: name, Total: 3, Required: 2, Direct: true})[0]))
	}
	want := size("secret", "")
	for _, c := range []string{"hunter2", "a-much-longer-password", strings.Repeat("x", 200)} {
		if got := size("secret", c); got != want {
			t.Errorf("a %d-byte secret gives a %d-byte piece, not %d", len(c), got, want)
		}
	}
	if size("a-longer-name.txt", "hunter2") != want {
		t.Error("the name's length shows")
	}
}

func TestFailedReplaceKeepsOldPieces(t *testing.T) {
	dir := t.TempDir()
	old := mustSplit(t, []byte("OLD"), SplitOptions{Total: 3, Required: 2, Dir: dir, Label: "x"})
	src := mustSplit(t, []byte("NEW"), SplitOptions{Total: 3, Required: 3, Dir: t.TempDir()})
	os.Remove(src[2]) // so publishing the last one fails
	if err := publishAll(src, old, true, ".replaced-test"); err == nil {
		t.Fatal("failure not reported")
	}
	if got, p, err := recoverFrom(t, dir); err != nil || len(p) > 0 || string(got) != "OLD" {
		t.Fatalf("old pieces lost: %q %v %v", got, err, p)
	}
	if left, _ := os.ReadDir(dir); len(left) != 3 {
		t.Fatalf("unexpected files: %v", left)
	}

	// Something that is not a file is refused before anything changes.
	os.Remove(old[2])
	os.Mkdir(old[2], 0o700)
	if _, _, err := Split(ctx, strings.NewReader("NEW"), SplitOptions{Name: "f", Total: 3, Required: 3, Dir: dir, Label: "x", Force: true}); err == nil {
		t.Fatal("replaced a directory")
	}
	if got, _, err := recoverFrom(t, old[0], old[1]); err != nil || string(got) != "OLD" {
		t.Fatalf("old pieces lost: %v", err)
	}
}

func TestVersion2IsExplained(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.horcrux")
	write(t, path, []byte("HORCRUX-PIECE 2\n{}\n"))
	if _, err := OpenPiece(ctx, path); err == nil || !strings.Contains(err.Error(), "0.1.0") {
		t.Fatalf("got %v", err)
	}
}
