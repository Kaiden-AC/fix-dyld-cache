# fix_dyld_cache

[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)

Detect and repair ASLR-corrupted iOS `dyld` shared caches.

A cache copied out of a live (read-write) system volume can contain pointers
from the boot it was captured on. On the next boot those pointers are rebased
again, producing a cache that is structurally valid but full of pointers into
unrelated objects. `fix_dyld_cache` finds the damaged pages, recovers the old
slide, and restores the original pointers — using only information already in
the cache file.

No reference cache is required, and the repair is verified page by page
against the embedded code signature.

---

## The problem

Starting with iOS 4.3, the `dyld` shared cache is position-independent: it is
mapped at a randomised base (the *slide*), and every pointer that points inside
the cache has that slide added to it. The set of locations that must be
adjusted is described by a `dyld_cache_slide_info` table.

The cache is normally mapped read-only. When it is mapped read-write, the
kernel and `dyld` rebase the writable data pages **in place, lazily, the first
time each page is faulted in**. If the file is copied while those pages are
dirty, the rebased pointers are flushed back into the file.

The result looks like a normal cache: the header, mappings, images, slide info
and code signature are all intact. Only a subset of `__DATA` pages changed, and
every changed pointer was shifted by one constant page-aligned amount. Loading
the cache again applies a *new* slide on top of the old one, so the affected
pointers end up pointing into the middle of unrelated code or data.

Because the damage is a constant offset on a known subset of locations, it can
be undone exactly.

## What it does

1. **Finds the damaged pages** by checking every page against the per-page
   hashes in the embedded CodeDirectory.
2. **Recovers the slide** without a known-good copy, by intersecting the
   constraints from real in-cache pointers and confirming the result against a
   page hash.
3. **Repairs the pages**:
   - slide-info v1: subtract the slide from every marked 32-bit word;
   - slide-info v2: rediscover every rebase slot, re-sort them and re-encode
     the delta chains that the kernel destroyed.
4. **Verifies the whole file** against the code signature before writing it.

## Supported caches

| Slide info | Architectures | Typical range |
| --- | --- | --- |
| Version 1 (bitmap) | armv7, armv7s, arm64 | iOS 4.3 – iOS 8 |
| Version 2 (delta chains) | arm64 | iOS 9 – iOS 11 |

Other formats (v3 and later, including split caches) are not supported; the
tool exits with a clear error instead of guessing.

## Requirements

- Python 3.8 or newer
- No third-party packages

## Usage

Repair it in place, recovering the slide automatically (the default):

```bash
python3 fix_dyld_cache.py --input dyld_shared_cache_arm64.slid
```

Without `--output` the repaired cache is written back over the input file.
The write goes through the existing file rather than replacing it, so its
permissions, ownership, ACLs, extended attributes and hard links are
preserved — only the contents change. Nothing is written unless the repair
has been verified against the code signature first (see below).

Repair it to a separate file instead, leaving the input untouched:

```bash
python3 fix_dyld_cache.py \
    --input dyld_shared_cache_arm64.slid \
    --output dyld_shared_cache_arm64.fixed
```

Analyse a cache without modifying it:

```bash
python3 fix_dyld_cache.py --input dyld_shared_cache_arm64.slid --report
```

If you already know the slide:

```bash
python3 fix_dyld_cache.py \
    --input dyld_shared_cache_arm64.slid \
    --output dyld_shared_cache_arm64.fixed \
    --slide 0x1000000
```

Cross-check the result against a known-good copy:

```bash
python3 fix_dyld_cache.py \
    --input cache.slid \
    --output cache.fixed \
    --reference cache.working
```

### Options

| Option | Description |
| --- | --- |
| `-i`, `--input` | Cache to read (required). |
| `-o`, `--output` | Write the repaired cache here. Without it, the repaired cache overwrites the input file in place (preserving its metadata; see below). |
| `--report` | Analyse and recover the slide, then stop before repairing or writing anything — this overrides the default in-place write. |
| `--slide` | Use this slide instead of recovering it. It is still validated against the signature. |
| `--max-slide` | Upper bound for the fallback slide scan. |
| `--reference` | Compare the repaired output with a known-good cache. |

By default the input file *is* the output: a verified repair overwrites it
in place. That overwrite rewrites the file through its existing inode
instead of creating and renaming a new file over it, so permissions,
ownership, ACLs, extended attributes and hard links are left exactly as
they were (the modification time still updates, as the contents changed).
Pass `--output` to write a separate file and leave the input untouched, or
`--report` to only analyse. Running the tool on a cache that is already
intact reports `Nothing to do`, exits successfully, and leaves the file
untouched either way.

## How it works

### 1. Finding damaged pages

The embedded code signature contains a CodeDirectory with a SHA-1 or SHA-256
hash for every 4 KiB page. The tool hashes each page and reports the ones that
do not match. This is both the damage detector and the final verification
oracle.

### 2. Recovering the slide

A rebase slot contains `pointer + value_add + slide`. Since every pointer must
land inside one of the cache's mappings, each slot bounds the slide to an
interval:

```
slide ∈ [value − mapping_end + 1, value − mapping_start]
```

Intersecting these bounds over many slots narrows the slide to a small set of
page-aligned candidates. The tool then rebuilds one damaged page with each
candidate and compares its hash with the CodeDirectory. A SHA-256 match is
effectively unique.

For v2, the first slot of each page's chain is used as the sample: it is still
a real pointer, and its offset is recorded in `page_starts` even after the
chain itself has been flattened.

### 3. Repairing version-1 pages

V1 uses a bitmap with one bit per 32-bit word. The kernel adds the slide to
each marked word with a 32-bit add. On arm64 this is done per 32-bit half, and
a few marked words are *high* halves of 64-bit pointers, so the repair
subtracts the slide from every marked 32-bit word — even and odd bits alike.

### 4. Repairing version-2 pages

V2 replaces the bitmap with a linked list per page. Each slot stores the
distance to the next slot in address bits that a pointer never uses:

```
delta_shift = ctz(delta_mask) - 2
next_slot   = slot_offset + ((slot >> delta_shift) & 0xFFFF)
```

When the kernel rebases a page it writes:

```c
new_value = (value & ~delta_mask) + value_add + slide;
```

That clears the delta field. The pointers survive, but the chain linkage is
gone. The chain *starts* are still recorded in `page_starts` (and, on pages
with several chains, in `page_extras`).

The repair therefore:

1. scans the page at 4-byte granularity for 8-byte values that become in-cache
   pointers once `slide + value_add` is subtracted;
2. handles tagged pointers (the top byte is masked for the range check and
   preserved in the output) and slots at the very end of a page that read into
   the next page;
3. sorts the rediscovered slots and re-encodes the delta to the next slot,
   writing zero at the end of each chain;
4. verifies the rebuilt page against its CodeDirectory hash.

If a plain constant on the page merely *looks* like a pointer, the rebuild
fails its hash. The tool then removes one suspicious slot at a time and tries
again; the correct layout is confirmed by the hash.

### 5. Verification

After repairing, every page in the file is hashed again and compared with the
signature. The output — `--output` if given, otherwise the input file itself
— is only written if all pages match. With `--reference`
the tool additionally reports whether the result is byte-for-byte identical to
the supplied good copy.

See [docs/format-notes.md](docs/format-notes.md) for the on-disk structures
and the full algorithm.

## Performance

There are no external dependencies and no reference cache is read. A version-1
repair typically completes in seconds. A large version-2 arm64 cache can take
tens of seconds, most of which is the slide search and the final full-file
verification.

## Limitations

- **Version 2 is implemented for 64-bit (arm64) caches only.** A 32-bit v2
  cache is rejected rather than repaired incorrectly.
- `value_add != 0` is implemented but has not been exercised by a real sample.
- `page_extras` (multiple chains per page) follows the documented format, but
  all caches tested so far had no extras.
- The tool can only repair pages inside the writable mapping. Any other
  signature failure is reported as incomplete.
- The header, mappings, slide info and code signature must still be readable.
  The tool repairs rebased data pages; it cannot reconstruct a truncated or
  structurally damaged cache.
- Split caches and slide-info versions 3 and later are not supported.

## Safety

Note that the default (no `--output`) overwrites the input file in place —
the tool makes no backup of its own. If you need the damaged original kept,
either work on a copy or pass `--output`. Preview what would happen first
with `--report`, and verify the result with `--reference` before relying on
it. An in-place overwrite preserves the file's permissions, ownership,
ACLs and other metadata (see [Usage](#usage)), but it does replace the
contents; if the input is read-only, the write fails and the file is left
unchanged.

This project contains no Apple code. Use it only with caches you own or are
otherwise authorised to modify.

## AI usage

Parts of this project were written with the assistance of **DeepSeek V4.1
Flash**. The script has been tested against known-good caches and verified to
reproduce them correctly.

## License

Copyright (C) 2026 KaidenAC.

Licensed under the GNU General Public License, version 3 or later. See
[LICENSE](LICENSE) for the full text.
