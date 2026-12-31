package horcrux

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	keySize     = 32
	setSize     = 16
	chunkSize   = 64 << 10
	tagSize     = 16
	sealedChunk = chunkSize + tagSize

	// MaxDirect is the largest content that Direct mode accepts.
	MaxDirect    = 4 << 10
	minDirectPad = 256
	metaPad      = 256
)

var errAltered = errors.New("content is damaged or was altered")

type metadata struct {
	Name string `json:"name"`
	Gzip bool   `json:"gzip,omitempty"`
}

// setID derives a set's ID from its key. Without knowing the key, nobody can
// make other pieces that fit the same ID.
func setID(key []byte, h *header) (string, error) {
	b, err := hkdf.Key(sha256.New, key, nil, "set\x00"+h.params(), setSize)
	return hex.EncodeToString(b), err
}

func matchesSet(key []byte, h *header) bool {
	id, err := setID(key, h)
	return err == nil && subtle.ConstantTimeCompare([]byte(id), []byte(h.Set)) == 1
}

func derive(key []byte, h *header, label string) ([]byte, error) {
	set, err := hex.DecodeString(h.Set)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, key, set, label+"\x00"+h.params(), keySize)
}

func newAEAD(key []byte, h *header, label string) (cipher.AEAD, error) {
	k, err := derive(key, h, label)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Every derived key encrypts one stream, so counter nonces never repeat.
// The last byte marks the final chunk, which makes truncation detectable.
func chunkNonce(i uint64, last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[3:], i)
	if last {
		n[11] = 1
	}
	return n
}

func sealMeta(key []byte, h *header, m metadata) ([]byte, error) {
	aead, err := newAEAD(key, h, "meta")
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	// Pad with JSON whitespace so that the size does not reveal the name's length.
	b = append(b, bytes.Repeat([]byte(" "), (metaPad-len(b)%metaPad)%metaPad)...)
	return aead.Seal(nil, make([]byte, 12), b, nil), nil
}

func openMeta(key []byte, h *header) (m metadata, err error) {
	aead, err := newAEAD(key, h, "meta")
	if err != nil {
		return m, err
	}
	b, err := aead.Open(nil, make([]byte, 12), h.Meta, nil)
	if err != nil {
		return m, errAltered
	}
	return m, json.Unmarshal(b, &m)
}

// sealStream encrypts r and passes each sealed chunk to emit, whose argument
// is only valid during the call.
func sealStream(r io.Reader, aead cipher.AEAD, emit func(i uint64, sealed []byte) error) error {
	cur, next := make([]byte, chunkSize), make([]byte, chunkSize)
	out := make([]byte, 0, sealedChunk)
	n, err := io.ReadFull(r, cur)
	for i := uint64(0); ; i++ {
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		last := err != nil
		var n2 int
		var err2 error
		if !last {
			n2, err2 = io.ReadFull(r, next)
			last = err2 == io.EOF
		}
		if err := emit(i, aead.Seal(out, chunkNonce(i, last), cur[:n], nil)); err != nil {
			return err
		}
		if last {
			return nil
		}
		cur, next, n, err = next, cur, n2, err2
	}
}

// openReader decrypts a chunk stream. It only returns authenticated bytes, and
// only returns io.EOF after seeing the final chunk.
type openReader struct {
	src   io.Reader
	aead  cipher.AEAD
	i     uint64
	cur   []byte
	next  []byte
	nextN int
	plain []byte
	begun bool
	err   error
}

func newOpenReader(src io.Reader, aead cipher.AEAD) *openReader {
	return &openReader{src: src, aead: aead, cur: make([]byte, sealedChunk), next: make([]byte, sealedChunk)}
}

func (o *openReader) fill() (int, error) {
	n, err := io.ReadFull(o.src, o.next)
	switch {
	case err == nil || err == io.EOF || err == io.ErrUnexpectedEOF:
		return n, nil
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return n, err
	}
	return n, fmt.Errorf("%w: %v", errAltered, err) // unreadable, so try another copy
}

func (o *openReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for len(o.plain) == 0 && o.err == nil {
		o.err = o.advance()
	}
	if len(o.plain) > 0 {
		n := copy(b, o.plain)
		o.plain = o.plain[n:]
		return n, nil
	}
	return 0, o.err
}

func (o *openReader) advance() (err error) {
	if !o.begun {
		o.begun = true
		if o.nextN, err = o.fill(); err != nil {
			return err
		}
	}
	n := o.nextN
	o.cur, o.next = o.next, o.cur
	o.nextN = 0
	if n == sealedChunk {
		if o.nextN, err = o.fill(); err != nil {
			return err
		}
	}
	last := o.nextN == 0
	plain, err := o.aead.Open(o.cur[:0], chunkNonce(o.i, last), o.cur[:n], nil)
	if err != nil {
		return errAltered
	}
	o.i++
	o.plain = plain
	if last {
		return io.EOF
	}
	return nil
}

// stripeReader joins data dealt out in turn, size bytes at a time.
type stripeReader struct {
	parts []io.Reader
	size  int
	i     int
	left  int
}

func (s *stripeReader) Read(b []byte) (int, error) {
	if s.left == 0 {
		s.left = s.size
	}
	if len(b) > s.left {
		b = b[:s.left]
	}
	n, err := s.parts[s.i].Read(b)
	s.left -= n
	if s.left == 0 {
		s.i = (s.i + 1) % len(s.parts)
		err = nil
	}
	return n, err
}

// Direct mode shares key || mac || body, where body holds the lengths of the name
// and content, then both, then zeros up to a power of two to hide the lengths.
// The MAC is inside the shared secret so that too few shares still reveal nothing.
func packDirect(key []byte, h *header, name string, content []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(name)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(content)))
	b = append(append(b, name...), content...)
	size := minDirectPad
	for size < len(b) {
		size *= 2
	}
	b = append(b, make([]byte, size-len(b))...)
	return append(append(bytes.Clone(key), directMAC(key, h, b)...), b...)
}

func directMAC(key []byte, h *header, b []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(h.params()))
	m.Write(b)
	return m.Sum(nil)
}

func unpackDirect(secret []byte, h *header) (name string, content []byte, ok bool) {
	if len(secret) < 2*keySize+minDirectPad {
		return "", nil, false
	}
	key, mac, b := secret[:keySize], secret[keySize:2*keySize], secret[2*keySize:]
	if !hmac.Equal(mac, directMAC(key, h, b)) {
		return "", nil, false
	}
	n, c := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
	b = b[4:]
	if n+c > len(b) {
		return "", nil, false
	}
	return string(b[:n]), b[n : n+c], true
}

// ofb is AES-OFB with a zero IV, needed only to read old pieces.
func ofb(r io.Reader, key []byte) (io.Reader, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &cipher.StreamReader{S: &ofbStream{block: block, used: aes.BlockSize}, R: r}, nil
}

type ofbStream struct {
	block cipher.Block
	state [aes.BlockSize]byte
	used  int
}

func (o *ofbStream) XORKeyStream(dst, src []byte) {
	for i, b := range src {
		if o.used == aes.BlockSize {
			o.block.Encrypt(o.state[:], o.state[:])
			o.used = 0
		}
		dst[i] = b ^ o.state[o.used]
		o.used++
	}
}
