package horcrux

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// Each test here covers a finding of the review of 0.2.0.

func TestPartialSetIDIsRefused(t *testing.T) {
	forged := forgedSet(t, "", "FORGED", 3, 2, false)
	id := setOf(t, forged[0])
	ps, err := Load(ctx, forged)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	for _, part := range []string{id[:1], id[:8], id[:31]} {
		if _, err := ps.Unlock(ctx, part); err == nil {
			t.Errorf("Unlock accepted %q", part)
		}
		if _, err := ParseSetID(part); err == nil {
			t.Errorf("ParseSetID accepted %q", part)
		}
	}
	for _, bad := range []string{"", " ", id + "00", strings.Repeat("g", 32)} {
		if _, err := ParseSetID(bad); err == nil {
			t.Errorf("ParseSetID accepted %q", bad)
		}
	}
	if got, err := ParseSetID(" " + strings.ToUpper(id) + "\n"); err != nil || got != id {
		t.Errorf("whole ID refused: %q %v", got, err)
	}
}

func TestStripedBadCopies(t *testing.T) {
	content := randomBytes(7*chunkSize + 10) // 8 chunks over 3 pieces
	edits := map[string]func(h *header, b []byte) []byte{
		"flip":     func(h *header, b []byte) []byte { b[len(b)/2] ^= 1; return b },
		"cut":      func(h *header, b []byte) []byte { return b[:sealedChunk] },
		"cut mid":  func(h *header, b []byte) []byte { return b[:sealedChunk+100] },
		"empty":    func(h *header, b []byte) []byte { return nil },
		"extended": func(h *header, b []byte) []byte { return append(b, b[:sealedChunk]...) },
	}
	for name, edit := range edits {
		for i := range 3 {
			paths := mustSplit(t, content, SplitOptions{Total: 3, Required: 3})
			bad := filepath.Join(t.TempDir(), "bad.horcrux")
			write(t, bad, read(t, paths[i]))
			forge(t, bad, edit)

			// Read first, the altered copy must not displace the genuine piece.
			got, problems, err := recoverFrom(t, append([]string{bad}, paths...)...)
			if err != nil || !bytes.Equal(got, content) {
				t.Errorf("%s of piece %d blocked the restore: %v", name, i+1, err)
			}
			if len(problems) != 1 || problems[0].Path != bad {
				t.Errorf("%s of piece %d: blamed %v", name, i+1, problems)
			}

			// Without the genuine piece it must fail and never blame another one.
			paths[i] = bad
			_, problems, err = recoverFrom(t, paths...)
			if err == nil {
				t.Errorf("%s of piece %d accepted", name, i+1)
			}
			for _, p := range problems {
				if p.Path != bad {
					t.Errorf("%s of piece %d: genuine piece blamed: %v", name, i+1, p)
				}
			}
			if (name == "flip" || name == "extended") && len(problems) != 1 {
				t.Errorf("%s of piece %d: culprit not named", name, i+1)
			}
		}
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errDiskFull }

var errDiskFull = &writeError{}

type writeError struct{}

func (*writeError) Error() string { return "disk full" }

// Trouble with the output must not be blamed on the pieces.
func TestOutputErrorsBlameNobody(t *testing.T) {
	ps, err := Load(ctx, mustSplit(t, []byte("x"), SplitOptions{Total: 3, Required: 2}))
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	err = u.withIntact(ctx, func(src int) error { return u.writeFrom(ctx, fullDisk{}, src) })
	if err != errDiskFull || len(u.Suspect) != 0 {
		t.Fatalf("err=%v suspect=%v", err, u.Suspect)
	}
}
