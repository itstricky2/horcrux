package horcrux

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Each test here covers a finding of the review of 0.2.1.

// Forged groups must not each get their own share of search time.
func TestManyForgedGroupsShareOneTimeLimit(t *testing.T) {
	defer func(d time.Duration) { searchTime = d }(searchTime)
	searchTime = 500 * time.Millisecond
	g := mustSplit(t, []byte("GENUINE"), SplitOptions{Total: 5, Required: 3})
	set := setOf(t, g[0])
	var forged []string
	for i := range 8 {
		f := forgedSet(t, set, "FORGED", 60+i, 30, false)
		for j, p := range f {
			forge(t, p, func(h *header, b []byte) []byte { h.Share[j%keySize] ^= byte(j + 1); return b })
		}
		forged = append(forged, f...)
	}
	start := time.Now()
	got, _, err := recoverFrom(t, append(forged, g...)...)
	if err != nil || string(got) != "GENUINE" {
		t.Errorf("got %q, %v", got, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

// The name comes from the pieces, so --force must not let it pick a victim.
func TestForceNeedsATrustedName(t *testing.T) {
	forged := forgedSet(t, "", "FORGED", 3, 2, false) // says it is diary.txt
	t.Chdir(t.TempDir())
	write(t, "diary.txt", []byte("precious"))
	ps, err := Load(ctx, forged)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Restore(ctx, "", true); err == nil || string(read(t, "diary.txt")) != "precious" {
		t.Error("unidentified pieces chose which file to replace")
	}
	if u, err = ps.Unlock(ctx, u.Set); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Restore(ctx, "", true); err != nil {
		t.Errorf("refused although the set was given: %v", err)
	}
}

func TestForceOnlyReplacesFiles(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err != nil {
		t.Skip()
	}
	ps, err := Load(ctx, mustSplit(t, []byte("x"), SplitOptions{Total: 2, Required: 2}))
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{"/dev/null", filepath.Join(dir, "d")} {
		if _, err := u.Restore(ctx, dst, true); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: %v", dst, err)
		}
	}
}
