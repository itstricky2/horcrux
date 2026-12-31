//go:build unix

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Running out of file handles must not be reported as bad pieces.
func TestFileLimitBlamesNoPiece(t *testing.T) {
	if os.Getenv("HORCRUX_TEST_LIMIT") != "" {
		if _, e, err := cli("", "verify", "p"); err == nil || strings.Contains(e, "bad piece") || !strings.Contains(err.Error(), "ulimit") {
			t.Fatalf("%v %q", err, e)
		}
		return
	}
	t.Chdir(t.TempDir())
	os.WriteFile("f", []byte("x"), 0o600)
	if _, _, err := cli("", "split", "-n", "100", "-m", "60", "-d", "p", "f"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", `ulimit -n 40 && exec "$0" -test.run '^TestFileLimitBlamesNoPiece$'`, os.Args[0])
	cmd.Env = append(os.Environ(), "HORCRUX_TEST_LIMIT=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
