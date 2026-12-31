// Package shamir implements Shamir's Secret Sharing over GF(2^8), using the
// AES polynomial x^8+x^4+x^3+x+1. Field operations use no secret-dependent
// branches or table lookups.
package shamir

import (
	"errors"
	"fmt"
	"io"
)

func mul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= a & -(b & 1)
		a = a<<1 ^ 0x1b&-(a>>7)
		b >>= 1
	}
	return p
}

// inv returns a^254, the inverse of a for a != 0.
func inv(a byte) byte {
	r := byte(1)
	for range 7 {
		a = mul(a, a)
		r = mul(r, a)
	}
	return r
}

// Split divides secret into n shares, any m of which recover it. Share i of
// the result belongs to x-coordinate i+1. random must be a cryptographic source.
func Split(random io.Reader, secret []byte, n, m int) ([][]byte, error) {
	if m < 2 || n < m || n > 255 {
		return nil, fmt.Errorf("invalid share counts: need 2 <= required (%d) <= total (%d) <= 255", m, n)
	}
	if len(secret) == 0 {
		return nil, errors.New("cannot split an empty secret")
	}
	coeffs := make([]byte, len(secret)*(m-1))
	if _, err := io.ReadFull(random, coeffs); err != nil {
		return nil, fmt.Errorf("reading random data: %w", err)
	}
	shares := make([][]byte, n)
	for i := range shares {
		x := byte(i + 1)
		shares[i] = make([]byte, len(secret))
		for j, s := range secret {
			var y byte
			for _, c := range coeffs[j*(m-1) : (j+1)*(m-1)] {
				y = mul(y^c, x)
			}
			shares[i][j] = y ^ s
		}
	}
	return shares, nil
}

// Interpolate evaluates, at x-coordinate at, the polynomials passing through
// the given shares. at=0 yields the secret; another value yields that share.
// It cannot tell whether the shares are correct or sufficient.
func Interpolate(xs []byte, shares [][]byte, at byte) ([]byte, error) {
	if len(xs) < 2 || len(xs) != len(shares) {
		return nil, errors.New("at least two shares are required")
	}
	var seen [256]bool
	for i, x := range xs {
		if x == 0 || seen[x] {
			return nil, errors.New("share coordinates must be distinct and nonzero")
		}
		seen[x] = true
		if len(shares[i]) != len(shares[0]) {
			return nil, errors.New("shares have different lengths")
		}
	}
	out := make([]byte, len(shares[0]))
	for i, xi := range xs {
		basis := byte(1)
		for j, xj := range xs {
			if i != j {
				basis = mul(basis, mul(at^xj, inv(xi^xj)))
			}
		}
		for k, y := range shares[i] {
			out[k] ^= mul(y, basis)
		}
	}
	return out, nil
}
