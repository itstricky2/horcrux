package horcrux

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"horcrux/internal/shamir"
)

// Unlocked is a set of pieces whose key has been recovered.
type Unlocked struct {
	Name     string // original file name; not yet checked for safety
	Set      string
	Total    int
	Required int
	Mode     Mode
	Legacy   bool      // old format: the content cannot be authenticated
	Used     []*Piece  // consistent pieces
	Suspect  []Problem // pieces that contradict the others, or hold bad content

	identified bool       // the caller named the set, so the name can be trusted
	copies     [][]*Piece // striped only: the pieces that fit each position
	key        []byte
	direct     []byte
	gzip       bool
}

// searchTime bounds the search for good pieces among many bad ones.
var searchTime = 5 * time.Second

// ParseSetID checks that s is a whole set ID. Part of one would not do, since
// forged pieces whose ID starts the same way are easy to make.
func ParseSetID(s string) (string, error) {
	if strings.HasPrefix(s, legacySetPrefix) {
		return s, nil
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if b, err := hex.DecodeString(s); err != nil || len(b) != setSize {
		return "", fmt.Errorf("give the whole set ID, which has %d digits (0-9, a-f)", 2*setSize)
	}
	return s, nil
}

func (u *Unlocked) suspect(p *Piece, err error) {
	for _, s := range u.Suspect {
		if s.Path == p.Path {
			return
		}
	}
	u.Suspect = append(u.Suspect, Problem{p.Path, err})
}

// Unlock picks a set and recovers its key. set is a whole set ID, or empty if the
// pieces all belong to one set.
func (ps *Pieces) Unlock(ctx context.Context, set string) (*Unlocked, error) {
	groups := map[string][]*Piece{}
	sets := map[string]int{}
	for _, p := range ps.Good {
		if set == "" || p.Set == set {
			groups[p.group()] = append(groups[p.group()], p)
			sets[p.Set]++
		}
	}
	if len(sets) == 0 {
		return nil, errors.New("no usable pieces found")
	}
	if len(sets) > 1 {
		var ids []string
		for s, n := range sets {
			ids = append(ids, fmt.Sprintf("%q (pieces found: %d)", s, n))
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("the pieces belong to different sets, and some may be forged; "+
			"choose the set ID you recorded when splitting, with --set: %s", strings.Join(ids, ", "))
	}

	// Since the set ID depends on the counts and mode, only one group can be real.
	var keys []string
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := len(groups[keys[i]]), len(groups[keys[j]])
		return a > b || a == b && keys[i] < keys[j]
	})
	var firstErr error
	deadline := time.Now().Add(searchTime) // for all groups together
	for _, k := range keys {
		u, err := unlockGroup(ctx, groups[k], deadline)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		u.identified = set != "" && !u.Legacy
		for _, other := range keys {
			if other != k {
				for _, p := range groups[other] {
					u.suspect(p, errors.New("altered: its header does not match the others"))
				}
			}
		}
		return u, nil
	}
	return nil, firstErr
}

func unlockGroup(ctx context.Context, ps []*Piece, deadline time.Time) (*Unlocked, error) {
	first := ps[0]
	distinct := map[byte]bool{}
	for _, p := range ps {
		distinct[p.x] = true
	}
	if len(distinct) < first.Required {
		return nil, fmt.Errorf("not enough usable pieces: %d required, %d found", first.Required, len(distinct))
	}
	u := &Unlocked{Set: first.Set, Total: first.Total, Required: first.Required, Mode: first.Mode, Legacy: first.Legacy}
	chosen, err := u.findKey(ctx, ps, deadline)
	if err != nil {
		return nil, err
	}
	var meta []byte
	if !u.Legacy && u.Mode != Direct {
		for _, p := range ps {
			if m, err := openMeta(u.key, &p.header); err == nil {
				u.Name, u.gzip, meta = m.Name, m.Gzip, p.Meta
				break
			}
		}
		if meta == nil {
			return nil, errAltered
		}
	}

	// The key is right, so every share can be checked against it.
	xs, shares := points(chosen)
	for _, p := range ps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		want, err := shamir.Interpolate(xs, shares, p.x)
		if err != nil {
			return nil, err
		}
		if len(p.Share) != len(want) || subtle.ConstantTimeCompare(want, p.Share) != 1 {
			if u.Legacy {
				return nil, errors.New("these old-format pieces contradict each other, and the format cannot show which is wrong")
			}
			u.suspect(p, errors.New("altered: its share does not match the others"))
			continue
		}
		if u.Mode == Striped && !u.Legacy {
			if u.copies == nil {
				u.copies = make([][]*Piece, u.Total)
			}
			u.copies[p.x-1] = append(u.copies[p.x-1], p)
		}
		if u.Legacy && u.Mode == Replicated && p.bodyDigest != chosen[0].bodyDigest {
			return nil, errors.New("these old-format pieces hold different content, and the format cannot show which is wrong")
		}
		if !bytes.Equal(p.Meta, meta) {
			u.suspect(p, errors.New("altered: its metadata does not match the others"))
			continue
		}
		u.Used = append(u.Used, p)
	}
	if u.Mode == Striped {
		u.Used = chosen // exactly one piece per position, in order
	}
	return u, nil
}

func points(ps []*Piece) (xs []byte, shares [][]byte) {
	for _, p := range ps {
		xs, shares = append(xs, p.x), append(shares, p.Share)
	}
	return xs, shares
}

// findKey recovers the key and returns the pieces that gave it: as many as are
// required, with distinct coordinates.
func (u *Unlocked) findKey(ctx context.Context, ps []*Piece, deadline time.Time) ([]*Piece, error) {
	// Normally all the pieces are genuine and any selection works.
	if c := pickDistinct(ps, u.Required); u.try(c) {
		return c, nil
	}

	// Otherwise find the odd ones out. This works, however many pieces there
	// are, if the good ones outnumber the bad ones by at least u.Required.
	rest := ps
	for range 8 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		xs, shares := points(rest)
		bad, ok, err := shamir.Outliers(rand.Reader, xs, shares, u.Required)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		var good []*Piece
		for i, p := range rest {
			if !bad[i] {
				good = append(good, p)
			}
		}
		rest = good
		c := pickDistinct(rest, u.Required)
		if c == nil {
			break
		}
		if u.try(c) {
			return c, nil
		}
	}

	// With more bad pieces, a search still works if there are not too many.
	tries := min(100_000, 20_000_000/(u.Required*u.Required))
	var found []*Piece
	combinations(ps, u.Required, func(c []*Piece) (done bool) {
		if tries--; tries < 0 || ctx.Err() != nil || time.Now().After(deadline) {
			return true
		}
		if u.try(c) {
			found = append(found, c...)
		}
		return found != nil
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, errors.New("the pieces do not fit together: some were altered or forged; try again without any you do not trust")
	}
	return found, nil
}

// pickDistinct returns the first k pieces with distinct coordinates, or nil.
func pickDistinct(ps []*Piece, k int) []*Piece {
	var used [256]bool
	var c []*Piece
	for _, p := range ps {
		if !used[p.x] {
			used[p.x] = true
			if c = append(c, p); len(c) == k {
				return c
			}
		}
	}
	return nil
}

// try recovers the key from exactly the required number of pieces, and reports
// whether it is right. For the old format it cannot tell.
func (u *Unlocked) try(ps []*Piece) bool {
	h := &ps[0].header
	xs, shares := points(ps)
	keyShares := make([][]byte, len(shares))
	for i, s := range shares {
		keyShares[i] = s[:keySize]
	}
	key, err := shamir.Interpolate(xs, keyShares, 0)
	if err != nil {
		return false
	}
	if u.Legacy {
		u.key, u.Name = key, ps[0].legacyName
		return true
	}
	if !matchesSet(key, h) {
		return false
	}
	if u.Mode == Direct {
		secret, err := shamir.Interpolate(xs, shares, 0)
		if err != nil {
			return false
		}
		var ok bool
		if u.Name, u.direct, ok = unpackDirect(secret, h); !ok {
			return false
		}
	}
	u.key = key
	return true
}

// combinations calls f with selections of k pieces that have distinct
// coordinates until f returns true.
func combinations(ps []*Piece, k int, f func([]*Piece) bool) {
	pick := make([]*Piece, 0, k)
	var used [256]bool
	var rec func(from int) bool
	rec = func(from int) bool {
		if len(pick) == k {
			return f(pick)
		}
		for i := from; i <= len(ps)-(k-len(pick)); i++ {
			x := ps[i].x
			if used[x] {
				continue
			}
			used[x] = true
			pick = append(pick, ps[i])
			if rec(i + 1) {
				return true
			}
			pick = pick[:len(pick)-1]
			used[x] = false
		}
		return false
	}
	rec(0)
}

// sources is the number of independent copies of the content.
func (u *Unlocked) sources() int {
	if u.Mode == Replicated {
		return len(u.Used)
	}
	return 1
}

// writeFrom decrypts copy src into w. On error w may hold partial content.
func (u *Unlocked) writeFrom(ctx context.Context, w io.Writer, src int) error {
	if u.Mode == Direct {
		_, err := w.Write(u.direct)
		return err
	}
	body := u.Used[src].body()
	var parts []io.Reader
	if u.Mode == Striped {
		for _, p := range u.Used {
			parts = append(parts, p.body())
		}
		s := &stripeReader{size: sealedChunk, parts: parts}
		if u.Legacy {
			s.size = 100
		}
		body = s
	}
	body = ctxReader{ctx, body}
	if u.Legacy {
		r, err := ofb(body, u.key)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, r)
		return err
	}
	aead, err := newAEAD(u.key, &u.Used[0].header, "body")
	if err != nil {
		return err
	}
	var r io.Reader = newOpenReader(body, aead)
	if u.gzip {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		r = zr
	}
	if _, err := io.Copy(w, r); err != nil {
		return err
	}
	for _, part := range parts { // nothing may follow the last chunk
		if n, _ := io.ReadFull(part, make([]byte, 1)); n > 0 {
			return errAltered
		}
	}
	return nil
}

type countWriter int64

func (c *countWriter) Write(b []byte) (int, error) { *c += countWriter(len(b)); return len(b), nil }

// withIntact calls do with one copy of the content after another until it
// succeeds. Copies that turn out to be bad are added to u.Suspect.
func (u *Unlocked) withIntact(ctx context.Context, do func(src int) error) error {
	var err error
	for i := range u.sources() {
		if err = do(i); err == nil || !errors.Is(err, errAltered) {
			return err // another copy would not help with, say, a full disk
		}
		if u.Mode == Replicated {
			u.suspect(u.Used[i], err)
		}
	}
	if u.copies != nil && errors.Is(err, errAltered) {
		if err := u.repairStriped(ctx); err != nil {
			return err
		}
		return do(0)
	}
	return err
}

// repairStriped checks the content of each piece on its own, to choose good ones
// where there are several for a position and to name the bad ones.
func (u *Unlocked) repairStriped(ctx context.Context) error {
	aead, err := newAEAD(u.key, &u.Used[0].header, "body")
	if err != nil {
		return err
	}
	n := len(u.copies)
	total := -1 // number of chunks in all, once the last one is found
	counts := map[*Piece]int{}
	for pos, copies := range u.copies {
		for _, p := range copies {
			count, last, err := checkStripe(ctx, p, aead, pos, n)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				u.suspect(p, err)
				continue
			}
			counts[p] = count
			if last {
				total = pos + (count-1)*n + 1
			}
		}
	}
	good := make([]*Piece, n)
	var missing []string
	for pos, copies := range u.copies {
		for _, p := range copies {
			count, ok := counts[p]
			if !ok {
				continue
			}
			if total >= 0 && count != (total-pos+n-1)/n {
				u.suspect(p, fmt.Errorf("%w: it was cut short", errAltered))
				continue
			}
			if good[pos] == nil {
				good[pos] = p
			}
		}
		if good[pos] == nil {
			missing = append(missing, strconv.Itoa(pos+1))
		}
	}
	if missing != nil {
		return fmt.Errorf("%w: every piece is needed, and there is no good copy of number %s", errAltered, strings.Join(missing, ", "))
	}
	if total < 0 {
		return fmt.Errorf("%w: a piece was cut short, but there is no telling which", errAltered)
	}
	u.Used = good
	return nil
}

// checkStripe authenticates the chunks in one striped piece. It returns their
// number and whether they include the last chunk of the content.
func checkStripe(ctx context.Context, p *Piece, aead cipher.AEAD, pos, n int) (count int, last bool, err error) {
	r := ctxReader{ctx, p.body()}
	buf, out := make([]byte, sealedChunk), make([]byte, 0, sealedChunk)
	for {
		k, err := io.ReadFull(r, buf)
		if err == io.EOF {
			return count, last, nil
		}
		if err != nil && err != io.ErrUnexpectedEOF || last {
			return 0, false, errAltered
		}
		i := uint64(count)*uint64(n) + uint64(pos)
		if _, err := aead.Open(out, chunkNonce(i, false), buf[:k], nil); err != nil {
			if _, err := aead.Open(out, chunkNonce(i, true), buf[:k], nil); err != nil {
				return 0, false, errAltered
			}
			last = true
		}
		count++
	}
}

// Verify decrypts every copy of the content without writing it anywhere, and
// returns the content's size. Bad copies are added to u.Suspect.
func (u *Unlocked) Verify(ctx context.Context) (int64, error) {
	size := int64(-1)
	check := func(src int) error {
		var c countWriter
		err := u.writeFrom(ctx, &c, src)
		if err == nil {
			size = int64(c)
		}
		return err
	}
	if u.Mode != Replicated {
		return size, u.withIntact(ctx, check)
	}
	var lastErr error
	for i, p := range u.Used {
		if err := check(i); err != nil {
			if !errors.Is(err, errAltered) {
				return 0, err
			}
			lastErr = err
			u.suspect(p, err)
		}
	}
	if size < 0 {
		return 0, lastErr
	}
	return size, nil
}

// WriteTo writes the content to w, having first verified all of it.
func (u *Unlocked) WriteTo(ctx context.Context, w io.Writer) error {
	good := 0
	err := u.withIntact(ctx, func(src int) error {
		good = src
		return u.writeFrom(ctx, io.Discard, src)
	})
	if err != nil {
		return err
	}
	return u.writeFrom(ctx, w, good)
}

// Restore writes the content to dst, or to the original name in the current
// directory if dst is empty, and returns the path. dst only appears once all
// the content has been verified.
func (u *Unlocked) Restore(ctx context.Context, dst string, force bool) (_ string, err error) {
	named := dst != ""
	if !named {
		if err := checkStored(u.Name); err != nil {
			return "", fmt.Errorf("stored file name %q: %w; choose a name with -o", u.Name, err)
		}
		dst = u.Name
	}
	if info, err := os.Lstat(dst); err == nil {
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return "", fmt.Errorf("%s is not a regular file", dst)
		}
		if !force {
			return "", fmt.Errorf("%s already exists; use --force to replace it or -o to choose another name", dst)
		}
		if !named && !u.identified {
			return "", fmt.Errorf("the pieces chose the name %s, which already exists; to replace it, confirm it with -o or give the set ID with --set", dst)
		}
	}
	f, err := os.CreateTemp(filepath.Dir(dst), tempPrefix+"*")
	if err != nil {
		return "", err
	}
	defer func() {
		f.Close()
		os.Remove(f.Name()) // fails harmlessly once published
	}()
	err = u.withIntact(ctx, func(src int) error {
		if err := f.Truncate(0); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return u.writeFrom(ctx, f, src)
	})
	if err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := publish(f.Name(), dst, force); err != nil {
		return "", err
	}
	syncDir(filepath.Dir(dst))
	return dst, nil
}

// checkPlain accepts only plain file names that are safe on all platforms.
func checkPlain(name string) error {
	if name == "" || len(name) > 255 || strings.ContainsAny(name, `/\:`) || !filepath.IsLocal(name) || name == "." {
		return errors.New("not a plain file name")
	}
	if !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return errors.New("contains invisible or control characters")
	}
	return nil
}

// checkStored is for names that come from pieces, whose maker may mean harm.
func checkStored(name string) error {
	if err := checkPlain(name); err != nil {
		return err
	}
	if name[0] == '.' {
		return errors.New("is a hidden file")
	}
	if name[0] == '-' {
		return errors.New("looks like a command option")
	}
	return nil
}
