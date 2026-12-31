package shamir

import (
	"errors"
	"io"
)

// Outliers reports which shares disagree with the polynomials of degree below m
// that most of them lie on, using the Berlekamp-Welch algorithm. With d distinct
// coordinates it copes with bad shares at up to (d-m)/2 of them. ok is false if
// there is no such solution.
//
// Shares are first folded into one byte each, using random weights that whoever
// altered a share cannot predict. A bad share escapes notice with probability
// 1/256, so callers should check the result and repeat if necessary. Unlike the
// rest of this package, the running time can depend on the folded share values.
func Outliers(random io.Reader, xs []byte, shares [][]byte, m int) (bad []bool, ok bool, err error) {
	if len(xs) == 0 || len(xs) != len(shares) || m < 1 {
		return nil, false, errors.New("invalid shares")
	}
	var seen [256]bool
	d := 0
	for i, x := range xs {
		if len(shares[i]) != len(shares[0]) {
			return nil, false, errors.New("shares have different lengths")
		}
		if !seen[x] {
			seen[x] = true
			d++
		}
	}
	if d < m {
		return nil, false, nil
	}
	weights := make([]byte, len(shares[0]))
	if _, err := io.ReadFull(random, weights); err != nil {
		return nil, false, err
	}
	ys := make([]byte, len(xs))
	for i, s := range shares {
		for j, v := range s {
			ys[i] ^= mul(v, weights[j])
		}
	}

	// Find Q of degree < m+e and monic E of degree e with Q(x) = y*E(x) for
	// every point. E is zero at bad points, and Q/E is the polynomial we want.
	e := (d - m) / 2
	nq := m + e
	unknowns := nq + e
	rows := make([][]byte, len(xs))
	for i, x := range xs {
		row := make([]byte, unknowns+1)
		p := byte(1)
		for j := range nq {
			row[j] = p
			p = mul(p, x)
		}
		p = ys[i]
		for j := range e {
			row[nq+j] = p
			p = mul(p, x)
		}
		row[unknowns] = p
		rows[i] = row
	}
	solution, ok := solve(rows, unknowns)
	if !ok {
		return nil, false, nil
	}
	q := solution[:nq]
	divisor := append(append([]byte(nil), solution[nq:]...), 1)

	// Divide q by the monic divisor.
	quotient := make([]byte, m)
	for i := m - 1; i >= 0; i-- {
		c := q[i+e]
		quotient[i] = c
		for j, v := range divisor {
			q[i+j] ^= mul(c, v)
		}
	}
	for _, r := range q {
		if r != 0 {
			return nil, false, nil
		}
	}
	bad = make([]bool, len(xs))
	for i, x := range xs {
		var y byte
		for j := m - 1; j >= 0; j-- {
			y = mul(y, x) ^ quotient[j]
		}
		bad[i] = y != ys[i]
	}
	return bad, true, nil
}

// solve finds a solution of a linear system whose rows end with the right-hand
// side, setting free unknowns to zero. It modifies rows.
func solve(rows [][]byte, unknowns int) ([]byte, bool) {
	var pivots []int
	r := 0
	for c := 0; c < unknowns && r < len(rows); c++ {
		p := r
		for p < len(rows) && rows[p][c] == 0 {
			p++
		}
		if p == len(rows) {
			continue
		}
		rows[r], rows[p] = rows[p], rows[r]
		k := inv(rows[r][c])
		for j := c; j <= unknowns; j++ {
			rows[r][j] = mul(rows[r][j], k)
		}
		for i := range rows {
			if f := rows[i][c]; i != r && f != 0 {
				for j := c; j <= unknowns; j++ {
					rows[i][j] ^= mul(f, rows[r][j])
				}
			}
		}
		pivots = append(pivots, c)
		r++
	}
	for _, row := range rows[r:] {
		if row[unknowns] != 0 {
			return nil, false
		}
	}
	x := make([]byte, unknowns)
	for i, c := range pivots {
		x[c] = rows[i][unknowns]
	}
	return x, true
}
