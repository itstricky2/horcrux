# Piece format, version 3

A piece is, in order (lines end with `\n`):

1. The line `HORCRUX-PIECE 3`.
2. Comment lines starting with `#`, ignored by readers.
3. One line of JSON, the header.
4. The line `-- BODY --`.
5. The body, binary.
6. SHA-256 of everything above, 32 bytes. It catches accidents, not attackers.

## Header

| Field | Meaning |
|---|---|
| `set` | 16-byte set ID, in lowercase hex; derived from the key |
| `index` | Piece number from 1; also the Shamir x-coordinate |
| `total`, `required` | N and M, with 2 <= M <= N <= 255 |
| `mode` | `replicated` (M < N), `striped` (M = N) or `direct` |
| `share` | This piece's share, base64 |
| `meta` | Encrypted metadata, base64; not in `direct` |

## Secret sharing

Each byte is shared separately over GF(2^8) with polynomial 0x11b (as in AES). The
secret byte is the constant term of a random polynomial of degree M-1, evaluated at
x = `index`.

## Keys

The shared secret K is 32 random bytes, new for every split.

    params     = "horcrux v3" || 0x00 || N (1 byte) || M (1 byte) || mode
    set        = HKDF-SHA256(secret=K, salt=none, info="set" || 0x00 || params, length=16)
    key(label) = HKDF-SHA256(secret=K, salt=set, info=label || 0x00 || params, length=32)

- Readers must recompute `set` from the recovered K and compare. A mismatch means
  wrong, altered or forged pieces. Matching a given ID with another key would take
  about 2^128 attempts.
- `meta` = AES-256-GCM under key("meta"), with an all-zero nonce, of
  `{"name": ..., "gzip": true|absent}` padded with spaces to a multiple of 256 bytes.
- The content uses key("body").

## Body

The content (after gzip, if used) is divided into 64 KiB chunks. Only the last may be
shorter, and empty content gives one empty chunk. Each is sealed with AES-256-GCM,
adding 16 bytes. The nonce is 3 zero bytes, the chunk number from 0 as a big-endian
64-bit integer, and a byte that is 1 for the last chunk and 0 otherwise.

- `replicated`: every body holds all sealed chunks.
- `striped`: sealed chunk i goes to the piece with index (i mod N) + 1.

Readers must reject data after the last chunk, in any piece.

## Direct mode

The body is empty, and this is shared instead of K:

    K || HMAC-SHA256(K, params || rest) || rest
    rest = name length || content length || name || content || zeros

Lengths are 2 bytes, big-endian. The zeros bring `rest` to 256 bytes or the next
power of two. Content is limited to 4 KiB. The set ID depends on K, but K says nothing
about `rest`, so the content stays hidden even from someone who could invert HKDF.

## Version 2

Version 2, written only by 0.1.0, had a random set ID that forged pieces could copy.
It is not supported.
