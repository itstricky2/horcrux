# horcrux

Splits a file into encrypted pieces, some number of which restore it. A fork of
[jesseduffield/horcrux](https://github.com/jesseduffield/horcrux) with a new file
format that detects damage.

> **This is new security code that nobody independent has reviewed.** Keep a
> separate backup of anything irreplaceable.

## Use

Building needs Go 1.24 or newer and nothing else:

```bash
go build -o horcrux .
```

Make five pieces, any three of which restore the file:

```bash
./horcrux split -n 5 -m 3 diary.txt
```

Test them, then restore into the current folder:

```bash
./horcrux verify FOLDER
./horcrux restore FOLDER
```

For a password or key, read it from standard input and use `--direct`:

```bash
./horcrux split -n 5 -m 3 --direct -d pieces -
```

`split` prints a set ID. Record it somewhere other than with the pieces, and give it
when restoring pieces that other people have held:

```bash
./horcrux restore --set ID FOLDER
```

`./horcrux help` lists every option. Keep a copy of this program and its source
with your pieces.

## Changes from the original

- Restoring fails with an error if the content was damaged, altered or cut short.
- Every piece has a checksum, so accidental damage is traced to a piece. If enough
  good pieces remain, restoring carries on without the bad ones.
- Altered pieces are found and left out if the good ones outnumber them by at least
  the number required, and often with fewer. The search gives up after a few seconds.
- The set ID is derived from the key, so pieces made without the key cannot pass as
  part of your set.
- Files appear only once complete and verified, and are never overwritten without
  `--force`.
- Pieces no longer reveal the original file name, and a piece cannot make a restore
  write outside the current folder.
- `split` tests the new pieces before reporting success.
- New: `verify`, `query`, `-z` compression, and `--direct` for small secrets.
- Pieces made by the original can still be restored. That format has no integrity
  protection, so a warning is shown.

## Limits

- Anyone with enough pieces can restore the file.
- Pieces reveal the set they belong to, the piece counts and the approximate
  content size (exact in many cases). `-z` makes the size depend on the content.
- `--label` puts the text you choose in the piece file names.
- Someone who alters their own piece can fix up its checksum. Without enough spare
  pieces, restoring then fails and the culprit cannot be identified. Someone who adds
  many forged pieces can also make restoring fail; leave out pieces you do not trust.
- Pieces do not prove who made them. Without a recorded set ID, a folder holding only
  forged pieces restores the forger's content. `--set` needs the whole ID, because
  one that merely starts the same is easy to forge; the digits in piece file names
  prove nothing. An ID shown by `verify` or `query` comes from the pieces, so it is
  no substitute for the one you recorded. Anyone who has held enough pieces to restore can also forge the same set.
- `--direct` hides the content even from an attacker with unlimited computing power,
  provided the random generator is sound. The normal modes also rely on AES. It pads
  names and content together to 256 bytes, or the next power of two.
- Secrets are not wiped from memory.
- If a restore is killed outright or the power fails, partly decrypted content can
  stay behind in a hidden `.horcrux-tmp-*` file, readable only by you. Later runs in
  the same folder warn about it. Ctrl-C cleans up. A killed `split --force` can leave
  the old pieces with `.replaced-*` added to their names; later runs warn about these
  too.
- `restore --force` replaces a file under the name stored in the pieces only if you
  give `--set`. Otherwise name the file with `-o`.
- `restore -o -` shows only plain text on a terminal. Content sent to a pipe is not
  checked.
- Compressed content can grow a thousandfold. `verify` shows the size without
  writing anything, which is wise before restoring someone else's pieces.
- Restoring a hidden file such as `.env`, or a name with unusual characters, needs
  `-o`, since such names can be used to do harm.
- Restored files are readable only by you (mode 0600); original permissions and
  dates are not kept.

## Layout and license

- `main.go`: command line
- `internal/horcrux`: file format, splitting and restoring
- `internal/shamir`: secret sharing
- `FORMAT.md`: file format

MIT, see `LICENSE`. Compatible ideas came from pepa65/horcrux (query, compression)
and reidhoch/horcrux (direct sharing, testing approach); no code was copied from them.
