package shamir

import (
	"bytes"
	"crypto/rand"
	"math/bits"
	"testing"
)

func TestField(t *testing.T) {
	if mul(0x57, 0x83) != 0xc1 { // FIPS 197, section 4.2
		t.Fatal("multiplication does not match the AES vector")
	}
	for a := 1; a < 256; a++ {
		if mul(byte(a), inv(byte(a))) != 1 {
			t.Fatalf("bad inverse for %d", a)
		}
	}
}

func TestEverySubset(t *testing.T) {
	secret := []byte("any three of these six will do")
	const n, m = 6, 3
	shares, err := Split(rand.Reader, secret, n, m)
	if err != nil {
		t.Fatal(err)
	}
	for mask := 1; mask < 1<<n; mask++ {
		var xs []byte
		var ys [][]byte
		for i := range n {
			if mask>>i&1 == 1 {
				xs, ys = append(xs, byte(i+1)), append(ys, shares[i])
			}
		}
		if len(xs) < 2 {
			continue
		}
		got, err := Interpolate(xs, ys, 0)
		if err != nil {
			t.Fatal(err)
		}
		if enough := bits.OnesCount(uint(mask)) >= m; bytes.Equal(got, secret) != enough {
			t.Fatalf("subset %06b: recovered=%v, want %v", mask, !enough, enough)
		}
		if len(xs) >= m {
			if s, _ := Interpolate(xs, ys, 6); !bytes.Equal(s, shares[5]) {
				t.Fatal("interpolating a share gave the wrong value")
			}
		}
	}
}

func TestMaximumShares(t *testing.T) {
	secret := []byte{0, 1, 255}
	shares, err := Split(rand.Reader, secret, 255, 255)
	if err != nil {
		t.Fatal(err)
	}
	xs := make([]byte, 255)
	for i := range xs {
		xs[i] = byte(i + 1)
	}
	if got, _ := Interpolate(xs, shares, 0); !bytes.Equal(got, secret) {
		t.Fatal("wrong secret")
	}
}

// With one share of a 2-of-n split, every secret must be equally possible:
// the share must be a bijection of the random coefficient.
func TestSingleShareRevealsNothing(t *testing.T) {
	for _, secret := range []byte{0, 1, 0xa7} {
		var seen [256]bool
		for c := range 256 {
			s, err := Split(bytes.NewReader([]byte{byte(c)}), []byte{secret}, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			if seen[s[0][0]] {
				t.Fatal("share distribution is not uniform")
			}
			seen[s[0][0]] = true
		}
	}
}

func TestRejects(t *testing.T) {
	for _, c := range [][2]int{{1, 1}, {5, 1}, {2, 3}, {256, 2}, {0, 0}} {
		if _, err := Split(rand.Reader, []byte("x"), c[0], c[1]); err == nil {
			t.Errorf("accepted n=%d m=%d", c[0], c[1])
		}
	}
	if _, err := Split(rand.Reader, nil, 3, 2); err == nil {
		t.Error("accepted empty secret")
	}
	if _, err := Split(bytes.NewReader(nil), []byte("x"), 3, 2); err == nil {
		t.Error("ignored failing random source")
	}
	a, b := []byte{1}, []byte{2}
	for _, xs := range [][]byte{{1, 1}, {0, 1}} {
		if _, err := Interpolate(xs, [][]byte{a, b}, 0); err == nil {
			t.Errorf("accepted coordinates %v", xs)
		}
	}
	if _, err := Interpolate([]byte{1, 2}, [][]byte{a, {1, 2}}, 0); err == nil {
		t.Error("accepted mismatched lengths")
	}
}

func TestOutliers(t *testing.T) {
	for _, c := range []struct{ n, m, bad int }{{5, 3, 1}, {9, 3, 3}, {16, 8, 4}, {40, 2, 19}, {255, 200, 27}, {5, 5, 0}, {6, 3, 0}} {
		shares, err := Split(rand.Reader, []byte("some secret bytes"), c.n, c.m)
		if err != nil {
			t.Fatal(err)
		}
		xs := make([]byte, c.n)
		for i := range xs {
			xs[i] = byte(i + 1)
		}
		for i := range c.bad {
			shares[i*c.n/c.bad][i%17] ^= byte(i + 1)
		}
		// Weights of 1 make detection certain here, so the test cannot flake.
		bad, ok, err := Outliers(bytes.NewReader(bytes.Repeat([]byte{1}, 17)), xs, shares, c.m)
		if err != nil || !ok {
			t.Fatalf("%+v: ok=%v err=%v", c, ok, err)
		}
		want := make([]bool, c.n)
		for i := range c.bad {
			want[i*c.n/c.bad] = true
		}
		for i := range bad {
			if bad[i] != want[i] {
				t.Errorf("%+v: share %d bad=%v", c, i, bad[i])
			}
		}
	}
}
