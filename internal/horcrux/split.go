package horcrux

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"horcrux/internal/shamir"
)

// SplitOptions configures Split.
type SplitOptions struct {
	Name     string // original file name, stored encrypted
	Total    int
	Required int
	Dir      string // where to write pieces
	Label    string // start of the piece file names; default is derived from the set ID
	Direct   bool
	Gzip     bool
	Force    bool // overwrite existing pieces
}

// Split writes the pieces of src and returns their paths and set ID. Pieces only appear
// under their final names after a test restore of them has succeeded.
func Split(ctx context.Context, src io.Reader, o SplitOptions) (_ []string, set string, err error) {
	if o.Required < 2 || o.Total < o.Required || o.Total > 255 {
		return nil, "", errors.New("need at least 2 required pieces, and no more than the total, which can be up to 255")
	}
	if len(o.Name) > 1024 {
		return nil, "", errors.New("file name is too long")
	}
	if o.Direct && o.Gzip {
		return nil, "", errors.New("direct mode cannot be combined with compression")
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, "", err
	}
	h := header{Total: o.Total, Required: o.Required, Mode: Replicated}
	if o.Direct {
		h.Mode = Direct
	} else if o.Total == o.Required {
		h.Mode = Striped
	}
	if h.Set, err = setID(key, &h); err != nil {
		return nil, "", err
	}
	if o.Label == "" {
		o.Label = "horcrux-" + h.Set[:8]
	}
	if err := checkPlain(o.Label); err != nil {
		return nil, "", fmt.Errorf("label: %w", err)
	}

	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, "", err
	}
	final := make([]string, o.Total)
	for i := range final {
		final[i] = filepath.Join(o.Dir, fmt.Sprintf("%s_%d_of_%d%s", o.Label, i+1, o.Total, Extension))
		if info, err := os.Lstat(final[i]); err == nil {
			if !o.Force {
				return nil, "", fmt.Errorf("%s already exists", final[i])
			}
			if !info.Mode().IsRegular() {
				return nil, "", fmt.Errorf("%s is not a regular file, so it will not be replaced", final[i])
			}
		}
	}

	plain := sha256.New()
	src = io.TeeReader(ctxReader{ctx, src}, plain)
	secret := key
	if o.Direct {
		content, err := io.ReadAll(io.LimitReader(src, MaxDirect+1))
		if err != nil {
			return nil, "", err
		}
		if len(content) > MaxDirect {
			return nil, "", fmt.Errorf("direct mode is limited to %d bytes", MaxDirect)
		}
		secret = packDirect(key, &h, o.Name, content)
	} else {
		if h.Meta, err = sealMeta(key, &h, metadata{o.Name, o.Gzip}); err != nil {
			return nil, "", err
		}
	}
	shares, err := shamir.Split(rand.Reader, secret, o.Total, o.Required)
	if err != nil {
		return nil, "", err
	}

	outs := make([]*pieceWriter, 0, o.Total)
	defer func() {
		for _, w := range outs {
			w.f.Close()
			os.Remove(w.f.Name())
		}
	}()
	for i, share := range shares {
		f, err := os.CreateTemp(o.Dir, tempPrefix+"*")
		if err != nil {
			return nil, "", err
		}
		w := &pieceWriter{f: f, h: sha256.New()}
		outs = append(outs, w)
		ph := h
		ph.Index, ph.Share = i+1, share
		if err := writeHeader(w, &ph); err != nil {
			return nil, "", err
		}
	}

	if !o.Direct {
		if o.Gzip {
			pr := compress(src)
			defer pr.Close()
			src = pr
		}
		aead, err := newAEAD(key, &h, "body")
		if err != nil {
			return nil, "", err
		}
		err = sealStream(src, aead, func(i uint64, sealed []byte) error {
			if h.Mode == Striped {
				_, err := outs[i%uint64(len(outs))].Write(sealed)
				return err
			}
			for _, w := range outs {
				if _, err := w.Write(sealed); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, "", err
		}
	}

	temps := make([]string, len(outs))
	for i, w := range outs {
		if err := w.finish(); err != nil {
			return nil, "", err
		}
		temps[i] = w.f.Name()
	}
	if err := selfCheck(ctx, temps, plain.Sum(nil)); err != nil {
		return nil, "", fmt.Errorf("the new pieces failed their test restore: %w", err)
	}
	if err := publishAll(temps, final, o.Force, replacedMark+h.Set[:8]); err != nil {
		return nil, "", err
	}
	return final, h.Set, nil
}

// publishAll moves every temporary file to its final name, or changes nothing.
// With force, existing files are set aside under suffix until all are in place.
func publishAll(temps, final []string, force bool, suffix string) (err error) {
	var published, aside []string
	defer func() {
		if err == nil {
			for _, p := range aside {
				os.Remove(p + suffix)
			}
			return
		}
		for _, p := range published {
			os.Remove(p)
		}
		for _, p := range aside {
			if err2 := publish(p+suffix, p, false); err2 != nil {
				err = fmt.Errorf("%w; the old %s is still at %s: %w", err, p, p+suffix, err2)
			}
		}
	}()
	if force {
		for _, p := range final {
			if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err := publish(p, p+suffix, false); err != nil {
				return err
			}
			aside = append(aside, p)
		}
	}
	for i := range temps {
		if err := publish(temps[i], final[i], false); err != nil {
			return err
		}
		published = append(published, final[i])
	}
	syncDir(filepath.Dir(final[0]))
	return nil
}

// syncDir makes new names in dir survive a power failure, where supported.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

const (
	tempPrefix   = ".horcrux-tmp-"
	replacedMark = ".replaced-"
)

// Leftovers lists files in dir that a killed run left behind: temporary files,
// which can hold decrypted content, and old pieces that were being replaced.
func Leftovers(dir string) (temporary, replaced []string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			temporary = append(temporary, filepath.Join(dir, e.Name()))
		} else if strings.Contains(e.Name(), Extension+replacedMark) {
			replaced = append(replaced, filepath.Join(dir, e.Name()))
		}
	}
	return temporary, replaced
}

func selfCheck(ctx context.Context, paths []string, want []byte) error {
	ps, err := Load(ctx, paths)
	if err != nil {
		return err
	}
	defer ps.Close()
	if len(ps.Problems) > 0 {
		return ps.Problems[0].Err
	}
	u, err := ps.Unlock(ctx, "")
	if err != nil {
		return err
	}
	if len(u.Suspect) > 0 {
		return u.Suspect[0].Err
	}
	got := sha256.New()
	if err := u.writeFrom(ctx, got, 0); err != nil {
		return err
	}
	if !bytes.Equal(got.Sum(nil), want) {
		return errors.New("content differs")
	}
	return nil
}

func compress(src io.Reader) *io.PipeReader {
	pr, pw := io.Pipe()
	go func() {
		zw := gzip.NewWriter(pw)
		_, err := io.Copy(zw, src)
		if err == nil {
			err = zw.Close()
		}
		pw.CloseWithError(err)
	}()
	return pr
}

// pieceWriter hashes what it writes, to append the checksum at the end.
type pieceWriter struct {
	f *os.File
	h hash.Hash
}

func (w *pieceWriter) Write(b []byte) (int, error) {
	w.h.Write(b)
	return w.f.Write(b)
}

func (w *pieceWriter) finish() error {
	if _, err := w.f.Write(w.h.Sum(nil)); err != nil {
		return err
	}
	if err := w.f.Sync(); err != nil {
		return err
	}
	return w.f.Close()
}

// publish moves a finished temporary file to its final name.
func publish(tmp, dst string, force bool) error {
	if !force {
		// Unlike rename, link fails if dst exists.
		err := os.Link(tmp, dst)
		if err == nil {
			if err = os.Remove(tmp); err != nil {
				os.Remove(dst) // so that failing changes nothing
			}
			return err
		}
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists", dst)
		}
		// Some file systems have no hard links, such as exFAT.
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("%s already exists", dst)
		}
	}
	return os.Rename(tmp, dst)
}
