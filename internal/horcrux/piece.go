// Package horcrux splits files into pieces and restores them. FORMAT.md
// describes the on-disk format.
package horcrux

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const (
	magic       = "HORCRUX-PIECE 3"
	magicPrefix = "HORCRUX-PIECE "
	legacyMagic = "# THIS FILE IS A HORCRUX."

	legacySetPrefix = "old:"
	bodyMarker      = "-- BODY --"

	// Extension is the file extension of pieces.
	Extension = ".horcrux"

	maxLine = 64 << 10
)

// Mode says how the content is spread over the pieces.
type Mode string

const (
	Replicated Mode = "replicated" // every piece holds the whole ciphertext
	Striped    Mode = "striped"    // ciphertext is divided; all pieces needed
	Direct     Mode = "direct"     // small content is itself secret-shared
)

type header struct {
	Set      string `json:"set"`
	Index    int    `json:"index"`
	Total    int    `json:"total"`
	Required int    `json:"required"`
	Mode     Mode   `json:"mode"`
	Share    []byte `json:"share"`
	Meta     []byte `json:"meta,omitempty"`
}

// params encodes the parameters shared by a set. The set ID and all keys depend
// on them, so altering them makes the pieces useless rather than misleading.
func (h *header) params() string {
	return "horcrux v3\x00" + string([]byte{byte(h.Total), byte(h.Required)}) + string(h.Mode)
}

func (h *header) validate() error {
	set, err := hex.DecodeString(h.Set)
	if err != nil || len(set) != setSize {
		return errors.New("invalid set ID")
	}
	if h.Required < 2 || h.Total < h.Required || h.Total > 255 || h.Index < 1 || h.Index > h.Total {
		return errors.New("invalid piece numbers")
	}
	switch h.Mode {
	case Replicated, Striped:
		if (h.Mode == Striped) != (h.Total == h.Required) {
			return errors.New("mode does not match piece counts")
		}
		if len(h.Share) != keySize || len(h.Meta) == 0 {
			return errors.New("invalid key data")
		}
	case Direct:
		if len(h.Share) < 2*keySize+minDirectPad || len(h.Meta) != 0 {
			return errors.New("invalid share data")
		}
	default:
		return fmt.Errorf("unknown mode %q", h.Mode)
	}
	return nil
}

type legacyHeader struct {
	OriginalFilename string `json:"originalFilename"`
	Timestamp        int64  `json:"timestamp"`
	Index            int    `json:"index"`
	Total            int    `json:"total"`
	Threshold        int    `json:"threshold"`
	KeyFragment      []byte `json:"keyFragment"`
}

// Piece is an opened piece whose checksum (if the format has one) was correct.
type Piece struct {
	header
	Path   string
	Legacy bool

	x          byte // Shamir coordinate
	legacyName string
	digest     [32]byte // of the whole file, for spotting copies
	bodyDigest [32]byte // legacy only
	file       *os.File
	bodyStart  int64
	bodyLen    int64
}

func (p *Piece) body() io.Reader { return io.NewSectionReader(p.file, p.bodyStart, p.bodyLen) }

// group identifies pieces that belong together.
func (p *Piece) group() string {
	return fmt.Sprintf("%s/%d/%d/%s/%d", p.Set, p.Total, p.Required, p.Mode, len(p.Share))
}

// Problem is a file that could not be used, and why.
type Problem struct {
	Path string
	Err  error
}

func (p Problem) String() string { return fmt.Sprintf("%s: %v", p.Path, p.Err) }

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}

// OpenPiece reads and checks one piece.
func OpenPiece(ctx context.Context, path string) (_ *Piece, err error) {
	// Stat first: opening a named pipe would block.
	if info, err := os.Stat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	p := &Piece{Path: path, file: f}

	var offset int64
	br := bufio.NewReaderSize(ctxReader{ctx, io.NewSectionReader(f, 0, size)}, maxLine)
	next := func() (string, error) {
		b, err := br.ReadSlice('\n')
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", errors.New("damaged or not a horcrux piece")
		}
		offset += int64(len(b))
		return strings.TrimSuffix(string(b), "\n"), nil
	}

	first, err := next()
	if err != nil {
		return nil, err
	}
	if first == legacyMagic {
		return p, p.readLegacy(ctx, next, &offset, size)
	}
	if first != magic {
		if first == magicPrefix+"2" {
			return nil, errors.New("made by horcrux 0.1.0, which is needed to restore it")
		}
		if strings.HasPrefix(first, magicPrefix) {
			return nil, errors.New("unsupported format version; a newer horcrux may be needed")
		}
		return nil, errors.New("damaged or not a horcrux piece")
	}

	// Check integrity before trusting anything else in the file.
	if size < sha256.Size {
		return nil, errors.New("damaged: file is too short")
	}
	end := size - sha256.Size
	h := sha256.New()
	if _, err := io.Copy(h, ctxReader{ctx, io.NewSectionReader(f, 0, end)}); err != nil {
		return nil, err
	}
	h.Sum(p.digest[:0])
	var want [32]byte
	if _, err := f.ReadAt(want[:], end); err != nil {
		return nil, err
	}
	if want != p.digest {
		return nil, errors.New("damaged: checksum does not match")
	}

	line := "#"
	for strings.HasPrefix(line, "#") && offset < maxLine {
		if line, err = next(); err != nil {
			return nil, err
		}
	}
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p.header); err != nil {
		return nil, fmt.Errorf("invalid header: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("invalid header: %w", err)
	}
	if marker, err := next(); err != nil || marker != bodyMarker {
		return nil, errors.New("invalid header: body not found")
	}
	p.x = byte(p.Index)
	p.bodyStart, p.bodyLen = offset, end-offset
	if p.bodyLen < 0 || (p.Mode == Direct && p.bodyLen != 0) {
		return nil, errors.New("invalid body length")
	}
	return p, nil
}

// readLegacy parses a piece made by jesseduffield/horcrux.
func (p *Piece) readLegacy(ctx context.Context, next func() (string, error), offset *int64, size int64) error {
	bad := errors.New("damaged old-format piece")
	line := ""
	for line != "-- HEADER --" {
		if *offset > maxLine {
			return bad
		}
		var err error
		if line, err = next(); err != nil {
			return err
		}
	}
	line, err := next()
	if err != nil {
		return err
	}
	var h legacyHeader
	if json.Unmarshal([]byte(line), &h) != nil {
		return bad
	}
	if marker, err := next(); err != nil || marker != bodyMarker {
		return bad
	}
	if h.Threshold < 2 || h.Total < h.Threshold || h.Total > 255 || h.Index < 1 || h.Index > h.Total ||
		len(h.KeyFragment) != keySize+1 || h.KeyFragment[keySize] == 0 {
		return bad
	}
	mode := Replicated
	if h.Total == h.Threshold {
		mode = Striped
	}
	p.Legacy = true
	p.legacyName = h.OriginalFilename
	p.header = header{
		Set:   fmt.Sprintf(legacySetPrefix+"%d:%s", h.Timestamp, h.OriginalFilename),
		Index: h.Index, Total: h.Total, Required: h.Threshold,
		Mode: mode, Share: h.KeyFragment[:keySize],
	}
	p.x = h.KeyFragment[keySize]
	p.bodyStart, p.bodyLen = *offset, size-*offset

	d := sha256.New()
	if _, err := io.Copy(d, ctxReader{ctx, p.body()}); err != nil {
		return err
	}
	d.Sum(p.bodyDigest[:0])
	d.Reset()
	fmt.Fprintf(d, "%q %d %x %x", p.Set, h.Index, h.KeyFragment, p.bodyDigest)
	d.Sum(p.digest[:0])
	return nil
}

// Pieces is a collection of opened pieces.
type Pieces struct {
	Good     []*Piece
	Problems []Problem
}

// Close closes all the files.
func (ps *Pieces) Close() {
	for _, p := range ps.Good {
		p.file.Close()
	}
}

// Load opens pieces from files and directories. Directories contribute their
// *.horcrux files. Exact copies are ignored.
func Load(ctx context.Context, paths []string) (*Pieces, error) {
	ps := &Pieces{}
	var files []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && filepath.Ext(e.Name()) == Extension {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
	}
	seen := map[[32]byte]bool{}
	for _, path := range files {
		p, err := OpenPiece(ctx, path)
		if ctx.Err() != nil {
			if err == nil {
				p.file.Close()
			}
			ps.Close()
			return nil, ctx.Err()
		}
		if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
			ps.Close() // the pieces are not to blame
			return nil, fmt.Errorf("%w; raise the limit (ulimit -n) or give fewer pieces", err)
		}
		if err != nil {
			ps.Problems = append(ps.Problems, Problem{path, err})
			continue
		}
		if seen[p.digest] {
			p.file.Close()
			continue
		}
		seen[p.digest] = true
		ps.Good = append(ps.Good, p)
	}
	sort.SliceStable(ps.Good, func(i, j int) bool { return ps.Good[i].Index < ps.Good[j].Index })
	return ps, nil
}

// writeHeader writes everything that precedes the body.
func writeHeader(w io.Writer, h *header) error {
	line, err := json.Marshal(h)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `%s
# This file is piece %d of %d of a split file. Any %d of those pieces can restore it;
# fewer reveal nothing useful. Do not edit this file.
# To restore: put enough pieces in one folder and run "horcrux restore FOLDER".
# Method: Shamir's Secret Sharing over GF(256), HKDF-SHA256, AES-256-GCM.
`, magic, h.Index, h.Total, h.Required)
	b.Write(line)
	b.WriteString("\n" + bodyMarker + "\n")
	_, err = w.Write(b.Bytes())
	return err
}
