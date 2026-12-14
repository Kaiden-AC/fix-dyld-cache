# Format and repair notes

This document describes the on-disk structures `fix_dyld_cache` relies on and
the reasoning behind each repair step. It intentionally avoids fixed addresses:
everything is derived from the cache being repaired.

## 1. Header fields

`dyld_cache_header` begins every shared cache. The tool only needs a handful of
fields:

| Field | Use |
| --- | --- |
| `magic` | Sanity check (`dyld_v1 ...`) |
| `mappingOffset`, `mappingCount` | Locate the mapping table |
| `imagesOffset`, `imagesCount` | Optional: attribute damaged pages to images |
| `codeSignatureOffset`, `codeSignatureSize` | Locate the embedded signature |
| `slideInfoOffset`, `slideInfoSize` | Locate the slide-info table |

Each mapping record is 32 bytes: `address`, `size`, `fileOffset`, `maxProt`,
`initProt`. The writable mapping (the one whose `initProt` has
`VM_PROT_WRITE`) contains the pages the kernel rebases in place. Its file
offset and size define the page index used by the slide-info table.

## 2. The code signature as an oracle

The signature is a big-endian superblob (`CSMAGIC_EMBEDDED_SIGNATURE`). Its
index lists typed blobs; type `0` is the CodeDirectory
(`CSMAGIC_CODEDIRECTORY`).

The CodeDirectory provides:

- `hashOffset` — start of the page-hash array,
- `nCodeSlots` — number of pages covered,
- `hashSize` and `hashType` — digest size and algorithm (SHA-1 or SHA-256),
- `pageSizeLog2` — page size as a power of two (4 KiB in practice).

Page *i* is hashed over `[i * page_size, (i + 1) * page_size)`. Comparing the
computed digest with slot *i* gives an exact, offline damage report. The same
check is repeated after repair, so a page is only accepted when it matches the
original signed content.

The signature is *not* recomputed or modified. The repaired pages return to
the bytes the signature was generated over, so the cache becomes valid again
without re-signing.

## 3. Slide-info version 1

```c
struct dyld_cache_slide_info {
    uint32_t version;         // 1
    uint32_t toc_offset;      // relative to the start of this struct
    uint32_t toc_count;       // pages in the writable mapping
    uint32_t entries_offset;
    uint32_t entries_count;
    uint32_t entries_size;    // 128 bytes: one bit per 32-bit word
};
```

- `toc[page] == 0` means the page has no rebase locations.
- Otherwise `toc[page]` selects a 128-byte bitmap from the entries area.
- Bit *i* of that bitmap marks the 32-bit word at byte offset `4 * i`.

The kernel performs a **32-bit** add of the slide at every marked word. On
arm64 most marked words are the low halves of 64-bit pointers, but some are
high halves. Subtracting the slide from each marked 32-bit word reproduces the
kernel's operation exactly, independent of architecture.

A single word can therefore be repaired without knowing anything else about
the page, which is why v1 repair is cheap.

## 4. Slide-info version 2

```c
struct dyld_cache_slide_info2 {
    uint32_t version;             // 2
    uint32_t page_size;           // normally 4096
    uint32_t page_starts_offset;  // relative to the start of this struct
    uint32_t page_starts_count;
    uint32_t page_extras_offset;
    uint32_t page_extras_count;
    uint64_t delta_mask;
    uint64_t value_add;
};
```

### 4.1 Chain starts

`page_starts[]` describes where the rebase chains of each writable page begin.
The flags depend on the value:

| Bits | Meaning |
| --- | --- |
| `0x4000` | Page has no rebase locations. |
| `0x8000` | The low 14 bits index `page_extras[]` (multiple chains). |
| otherwise | The low 14 bits are a byte offset divided by 4. |

Each `page_extras[]` entry uses bit `0x8000` to mark the last entry for that
page and the low 14 bits as a byte offset divided by 4. Every listed offset is
the first slot of a chain.

### 4.2 Delta encoding

The distance from one slot to the next is stored in pointer bits that are
never part of a valid address. For arm64 this is the 16-bit field at bits
40–55 (`delta_mask == 0x00FFFF0000000000`), but the code uses the mask from the
header rather than assuming that layout:

```
delta_shift = ctz(delta_mask) - 2
delta_bytes = (slot & delta_mask) >> delta_shift
next_slot   = current_offset + delta_bytes
```

The `- 2` is what lets the encoded field represent a byte count while still
being shifted into address-bit positions. The final slot of a chain stores a
delta of zero.

`value_add` is an additional constant added to every rebased pointer:

```c
new_value = (value & ~delta_mask) + value_add + slide;
```

The kernel applies this to every slot in every chain when the page is first
faulted in. It clears the delta field, so the pointers remain in the file but
the chain linkage is destroyed.

`delta_mask` is expected to be nonzero and to leave at least two low bits
free; the tool rejects a header where that is not true.

### 4.3 Reconstructing the slots

After a page has been rebased, a slot contains:

```
slot = pointer + value_add + slide
```

with the delta field zero. Therefore, for a known slide, any 8-byte value on
the page whose transformed value is an in-cache pointer is a candidate slot:

```
p = (slot - (slide + value_add)) mod 2^64
slot if lo <= (p & TAG_MASK) < hi
```

where `[lo, hi)` spans all cache mappings and `TAG_MASK` strips the top-byte
pointer tag used by arm64 user space. The tag itself is left untouched in the
output; it is only removed for the range check.

Two details matter:

- **4-byte granularity.** Rebase slots are not guaranteed to be 8-byte aligned
  (unaligned pointer arrays exist), so the scan steps by four bytes.
- **Page-boundary slots.** An 8-byte value starting at `page_size - 4` extends
  into the next page. The rebuild buffer is therefore `page_size + 8` bytes
  long, and the extra bytes are never written back.

### 4.4 Re-encoding the chains

The original chains are fully determined by the set of slot offsets: a chain
visits its slots in increasing address order and ends where the next chain
begins. Given the sorted slot offsets `O` and the set of chain starts `S`
(from `page_starts` and `page_extras`):

```
for each index i in O:
    if i is the last slot, or O[i+1] is in S:
        delta = 0
    else:
        delta = O[i+1] - O[i]
    write (p & ~delta_mask) | (delta << delta_shift)
```

This restores both the pointer value and the linkage. The chain starts are the
only structural information the kernel did not destroy, which is why v2 repair
is still deterministic.

### 4.5 Pointer-like constants

Rarely, a plain integer on a page satisfies the in-cache range test and is
mistaken for a slot. Encoding it as a slot produces the wrong bytes, and the
page hash fails.

The tool exploits the hash as a discriminator: it removes one candidate at a
time, rebuilds the page, and accepts the first result that matches the signed
hash. Removing a *real* slot cannot produce the correct hash, so the match
identifies the false positive unambiguously. If no single removal works, the
page is reported as unresolved instead of being written out.

## 5. Slide recovery

Every slot and every chain start contains a real pointer plus a constant:

```
value = pointer + value_add + slide
```

Requiring the pointer to lie in `[lo, hi)` gives, for each sample:

```
lo <= value - value_add - slide < hi
```

which rearranges to:

```
value - value_add - hi < slide <= value - value_add - lo
```

Slides are page-aligned, and intersecting the intervals from many samples
leaves a small candidate set. The tool validates candidates by rebuilding one
damaged page and comparing its digest with the CodeDirectory; a SHA-256 match
is unique for practical purposes.

For v2, the samples are taken from the first slot of each damaged page's first
chain, whose offset is recorded in `page_starts`. This avoids depending on
slot discovery before the slide is known.

Percentiles are used when forming the intersection so that an unrelated value
on one page cannot exclude the true slide. If that narrowed range does not
produce a match, the tool retries with the absolute minimum and maximum before
falling back to a bounded scan (`--max-slide`).

No reference cache is used at any point. `--reference` only compares the
finished output afterwards.

## 6. What is (and is not) touched

- Only pages that fail the signature **and** fall inside the writable mapping
  are rewritten.
- Pages that were never faulted already match the signature and are copied
  unchanged.
- The output is written only after a full-file verification pass; a partial or
  unverified repair is never saved.
- The input file is read into memory. A verified repair is written to
  `--output` if given, otherwise back over the input file in place: the
  existing file is rewritten through its inode (`r+b` from offset 0), not
  replaced, so its permissions, ownership, ACLs and other metadata are
  preserved. With `--report` nothing is written at all.

## 7. References

- `dyld_cache_format.h` (Apple open source):
  <https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/dyld_cache_format.h>
- Code signing blob structures (`cs_blobs.h`, Apple open source):
  <https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h>
