#!/usr/bin/env python3
"""
fix_dyld_cache.py -- detect and repair an ASLR-corrupted dyld shared cache.

Supports the 32-bit (armv7/armv7s) and the 64-bit (arm64) caches used by
iOS 4.3 through iOS 8 (slide-info version 1), plus the arm64 caches used by
iOS 9 through iOS 11 (slide-info version 2).

Background
----------
Starting with iOS 4.3 the dyld shared cache is position-independent: it is
mapped at a randomised base ("slide") and every pointer that points *inside*
the cache has that slide added to it.  The set of slots that must be adjusted
is described by the `dyld_cache_slide_info` table that lives in the read-only
__LINKEDIT mapping.

On a device the shared cache file is memory-mapped read/write.  The kernel /
dyld rebases a writable (__DATA) page **in place, lazily, the first time the
page is faulted in**, and every slot marked in the slide-info table gets the
slide added.  If the system partition is mounted read-write when the file is
copied (or the file is read out of a live system image), those dirtied pages
are flushed back into the cache file.  The file then contains pointers with one
particular boot's slide baked in.

On the next boot the cache is rebased *again* with a fresh slide, so every
already-rebased slot ends up off by (old_slide + new_slide).  Those pointers
point into the middle of unrelated objects/code, which crashes or hangs early
boot.

The file is still structurally intact and even "loads fine" in IDA, because
only a fraction of the words changed and they are all shifted by one constant
(page-aligned) amount.

Slide-info version 1: 32-bit *word* granularity
-----------------------------------------------
The v1 table is a per-page bitmap with one bit per 32-bit word:

    toc[page] == 0        -> page has no rebase slots
    toc[page] == N        -> bitmap N describes the page
    bit i set             -> 32-bit word at (page + 4*i) is a rebase slot

The kernel performs a 32-bit add of the slide at every marked word.  This is
true on arm64 as well:

  * Most bits are even: word 4*i is the low half of a 64-bit pointer, so the
    32-bit add is equivalent to a 64-bit add as long as it does not carry.
  * A few bits are odd: word 4*i is the *high* half of some 64-bit slot and
    the kernel still adds the slide to that 32-bit word.

So the repair is architecture-independent: subtract the slide from the 32-bit
word at every marked bit (even and odd).

Slide-info version 2: per-page linked lists of 64-bit slots
-----------------------------------------------------------
iOS 9 replaced the bitmap with a compressed format.  Each page has a linked
list of rebase locations; every slot holds the (unslid) pointer with a small
"delta to the next slot" stored in address bits that are never used by a
pointer (for arm64, bits 40..55):

    deltaShift = ctz(delta_mask) - 2
    delta      = (slot >> deltaShift) & 0xFFFF
    next_slot  = slot_offset + delta        (delta is a byte count)

The kernel rebases such a page by replacing every slot with
`(slot & ~delta_mask) + value_add + slide`.  That clears the delta bits, so a
slid page has lost its chains -- the pointers are still there, but the
linkage is gone.

Repair
------
For version 1, every damaged __DATA page is fixed by subtracting the slide
from every marked 32-bit word.

For version 2 a page has to be rebuilt: find every rebase slot on the page
(any 8-byte value that becomes an in-cache pointer once the slide is
subtracted), sort the slots, and re-encode the delta to the next slot.  The
chain layout is fully determined by the sorted slot addresses, which is what
makes the repair possible without the original file.  The chain *starts* are
still recorded in page_starts (including pages with several chains), so the
only information the kernel destroyed is the delta from each slot to the next.
Version 2 is implemented for 64-bit (arm64) caches.

Pages that were never faulted are untouched and must be left alone.

This tool needs two self-describing pieces of the cache:

  * `dyld_cache_slide_info` -> which words/slots are rebase locations (v1), or
    at least where each page's rebase chains start (v2).
  * the embedded code signature (CodeDirectory) -> a SHA-1/SHA-256 per 4 KiB
    page.  It tells us precisely which pages were dirtied and lets us *recover
    the unknown slide* by brute force: rebuild a damaged page with a candidate
    slide, hash it, compare with the recorded hash.  It also identifies the odd
    value that merely looks like a pointer, which is needed to get a v2 page
    byte-exact.

The candidate slides are narrowed down first: every un-slid pointer must fall
inside one of the cache's mappings, which bounds the slide to a small interval.

Neither step needs a known-good reference file.

Usage
-----
  python3 fix_dyld_cache.py --input dyld_shared_cache_arm64.slid
      # repair in place (the default when --output is omitted)

  python3 fix_dyld_cache.py --input dyld_shared_cache_arm64.slid \
                            --output dyld_shared_cache_arm64.fixed

  python3 fix_dyld_cache.py --input cache.slid --report          # analyse only
  python3 fix_dyld_cache.py --input cache.slid --slide 0x1000000  # known slide
  python3 fix_dyld_cache.py --input cache.slid --reference good  # cross-check

Without --output the repaired cache is written back over the input file.
That write goes through the existing file (no create/truncate-by-rename),
so the inode -- and with it permissions, ownership, ACLs and extended
attributes -- is preserved.  Use --report to analyse a cache without
modifying it, or --output to write the repair to a different file.
"""

# Copyright (C) 2026 KaidenAC
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
# more details.
#
# You should have received a copy of the GNU General Public License along
# with this program.  If not, see <https://www.gnu.org/licenses/>.

import argparse
import hashlib
import os
import struct
import sys
from collections import Counter

PAGE = 0x1000

# VM protection bits
VM_PROT_WRITE = 0x2

# Mach-O magics
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF

# Code signing magics (big endian)
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0

# Slot types in the codesign hash array
HASH_NAMES = {1: "sha1", 2: "sha256"}

# dyld_cache_slide_info2 page_starts / page_extras flags
SLIDE2_ATTR_EXTRA = 0x8000
SLIDE2_ATTR_NO_REBASE = 0x4000
SLIDE2_ATTR_END = 0x8000
SLIDE2_ATTR_INDEX = 0x3FFF

MASK64 = 0xFFFFFFFFFFFFFFFF
# arm64 user-space tags live in the top byte; strip it when range-checking.
TAG_MASK = 0x00FFFFFFFFFFFFFF


class CacheError(Exception):
    pass


# --------------------------------------------------------------------------
# dyld cache parsing
# --------------------------------------------------------------------------

class DyldCache:
    """Minimal parser for the pre-iOS-9 dyld cache header."""

    def __init__(self, data):
        self.data = data
        magic = bytes(data[:16]).rstrip(b"\0")
        if not magic.startswith(b"dyld_v1"):
            raise CacheError("not a dyld shared cache (magic %r)" % magic)
        self.magic = magic.decode("latin-1")
        self.is_64bit = b"64" in magic

        # Header layout for this generation:
        #   char     magic[16]
        #   uint32_t mappingOffset, mappingCount, imagesOffset, imagesCount
        #   uint64_t dyldBaseAddress
        #   uint64_t codeSignatureOffset, codeSignatureSize
        #   uint64_t slideInfoOffset, slideInfoSize
        #   uint64_t localSymbolsOffset, localSymbolsSize
        #   uint8_t  uuid[16]
        (self.mapping_off, self.mapping_count,
         self.images_off, self.images_count) = struct.unpack_from("<4I", data, 0x10)
        (self.dyld_base, self.sig_off, self.sig_size,
         self.slide_off, self.slide_size) = struct.unpack_from("<5Q", data, 0x20)

        self.mappings = []
        for i in range(self.mapping_count):
            o = self.mapping_off + i * 32
            vmaddr, size, fileoff = struct.unpack_from("<QQQ", data, o)
            maxprot, initprot = struct.unpack_from("<II", data, o + 24)
            self.mappings.append({
                "index": i, "vmaddr": vmaddr, "size": size, "fileoff": fileoff,
                "maxprot": maxprot, "initprot": initprot,
            })

        # A signature size of 0 means "to end of file" (per dyld_cache_format.h)
        if self.sig_off and not self.sig_size:
            self.sig_size = len(data) - self.sig_off

    # -- mappings ---------------------------------------------------------
    def writable_mapping(self):
        for m in self.mappings:
            if m["initprot"] & VM_PROT_WRITE:
                return m
        raise CacheError("no writable mapping found")

    def vm_ranges(self):
        return [(m["vmaddr"], m["vmaddr"] + m["size"]) for m in self.mappings]

    def vm_in_cache(self, vm):
        return any(lo <= vm < hi for lo, hi in self.vm_ranges())

    def vm_to_file(self, vm):
        for m in self.mappings:
            if m["vmaddr"] <= vm < m["vmaddr"] + m["size"]:
                return m["fileoff"] + (vm - m["vmaddr"])
        return None

    def images(self):
        """Return [(vmaddr, path)] from the unmodified image table."""
        out = []
        for i in range(self.images_count):
            o = self.images_off + i * 32
            addr, _mod, _ino, path_off = struct.unpack_from("<QQQI", self.data, o)
            end = self.data.index(b"\0", path_off)
            out.append((addr, self.data[path_off:end].decode("latin-1")))
        return out

    # -- slide info -------------------------------------------------------
    def slide_info(self):
        if not self.slide_off:
            raise CacheError("cache has no slide info (built before ASLR?)")
        o = self.slide_off
        version = struct.unpack_from("<I", self.data, o)[0]
        if version == 1:
            _, toc_off, toc_cnt, ent_off, ent_cnt, ent_size = \
                struct.unpack_from("<6I", self.data, o)
            return SlideInfoV1(self.data, o, toc_off, toc_cnt,
                               ent_off, ent_cnt, ent_size)
        if version == 2:
            (_, page_size, starts_off, starts_cnt,
             extras_off, extras_cnt, delta_mask, value_add) = \
                struct.unpack_from("<6I2Q", self.data, o)
            return SlideInfoV2(self.data, o, page_size, starts_off, starts_cnt,
                               extras_off, extras_cnt, delta_mask, value_add)
        raise CacheError(
            "slide_info version %d; this tool implements versions 1 and 2 "
            "(iOS 4.3 - iOS 11). Newer caches use v3/v4/v5." % version)


class SlideInfoV1:
    """
    dyld_cache_slide_info version 1 (iOS 4.3 - 8, 32-bit and 64-bit):

        uint32_t version;        // 1
        uint32_t toc_offset;     // offset from start of this struct
        uint32_t toc_count;      // == number of pages in the writable mapping
        uint32_t entries_offset;
        uint32_t entries_count;
        uint32_t entries_size;   // 128 bytes = 4096/(8*4) -> one bit per word

    One bit per 32-bit word.  The kernel adds the slide to the 32-bit word at
    every marked offset, even on arm64 where such a word may be the low or the
    high half of a 64-bit slot.
    """

    def __init__(self, data, base, toc_off, toc_cnt, ent_off, ent_cnt, ent_size):
        self.data = data
        self.base = base
        self.toc = struct.unpack_from("<%dH" % toc_cnt, data, base + toc_off)
        self.toc_count = toc_cnt
        self.entries_base = base + ent_off
        self.entries_count = ent_cnt
        self.entries_size = ent_size
        if ent_size != 128:
            raise CacheError("unexpected slide-info entry size %d" % ent_size)

    def bitmap(self, page_index):
        """Return the 128-byte bitmap for a page, or None if the page is clean."""
        entry = self.toc[page_index]
        if entry == 0:
            return None
        o = self.entries_base + entry * self.entries_size
        return self.data[o:o + self.entries_size]

    def word_offsets(self, page_index):
        """Byte offsets (within the page) of all marked 32-bit words."""
        bm = self.bitmap(page_index)
        if bm is None:
            return ()
        return [i * 4 for i in range(PAGE // 4) if (bm[i >> 3] >> (i & 7)) & 1]


class SlideInfoV2:
    """
    dyld_cache_slide_info version 2 (iOS 9 - 11):

        uint32_t version;             // 2
        uint32_t page_size;           // 4096
        uint32_t page_starts_offset;
        uint32_t page_starts_count;
        uint32_t page_extras_offset;
        uint32_t page_extras_count;
        uint64_t delta_mask;          // bits holding the delta to the next slot
        uint64_t value_add;           // added together with the slide

    Only the *start* of each page's rebase chain(s) is recorded here.  The
    chain itself lives in the page's slot values, and is destroyed when the
    page is rebased, so the repair has to rediscover the slots by value.
    """

    def __init__(self, data, base, page_size, starts_off, starts_cnt,
                 extras_off, extras_cnt, delta_mask, value_add):
        if page_size & (page_size - 1):
            raise CacheError("slide-info page size %d is not a power of two"
                             % page_size)
        if delta_mask == 0:
            raise CacheError("slide-info v2 has an empty delta mask")
        self.data = data
        self.base = base
        self.page_size = page_size
        self.delta_mask = delta_mask
        self.value_add = value_add
        # ctz(delta_mask) - 2: the delta is stored pre-shifted by two so that
        # the decoded value is already a byte count.
        self.delta_shift = (delta_mask & -delta_mask).bit_length() - 1 - 2
        if self.delta_shift < 0:
            raise CacheError("slide-info v2 delta mask 0x%x is not usable"
                             % delta_mask)
        self.page_starts = struct.unpack_from(
            "<%dH" % starts_cnt, data, base + starts_off)
        self.page_count = starts_cnt
        self.page_extras = ()
        if extras_cnt:
            self.page_extras = struct.unpack_from(
                "<%dH" % extras_cnt, data, base + extras_off)

    def chain_starts(self, page_index):
        """Byte offsets (within the page) of each rebase chain's first slot."""
        if page_index < 0 or page_index >= self.page_count:
            return ()
        start = self.page_starts[page_index]
        if start & SLIDE2_ATTR_NO_REBASE:
            return ()
        if not start & SLIDE2_ATTR_EXTRA:
            return (start * 4,)
        if not self.page_extras:
            raise CacheError("page %d uses slide-info extras but the cache has "
                             "none" % page_index)
        out = []
        i = start & SLIDE2_ATTR_INDEX
        while True:
            if i >= len(self.page_extras):
                raise CacheError("slide-info extras chain runs off the end")
            entry = self.page_extras[i]
            out.append((entry & SLIDE2_ATTR_INDEX) * 4)
            if entry & SLIDE2_ATTR_END:
                break
            i += 1
        return tuple(out)


# --------------------------------------------------------------------------
# Code signature (page hash oracle)
# --------------------------------------------------------------------------

class CodeSignature:
    def __init__(self, data, sig_off, sig_size):
        self.data = data
        self.off = sig_off
        self.size = sig_size
        magic, length, count = struct.unpack_from(">III", data, sig_off)
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            raise CacheError("no embedded code signature at 0x%x (magic 0x%08x)"
                             % (sig_off, magic))
        cd_off = None
        for i in range(count):
            slot_type, slot_off = struct.unpack_from(">II", data, sig_off + 12 + i * 8)
            if slot_type == CSSLOT_CODEDIRECTORY:
                cd_off = sig_off + slot_off
        if cd_off is None:
            raise CacheError("code signature has no CodeDirectory")

        self.cd_off = cd_off
        magic, self.cd_length, self.version, self.flags = \
            struct.unpack_from(">4I", data, cd_off)
        if magic != CSMAGIC_CODEDIRECTORY:
            raise CacheError("bad CodeDirectory magic 0x%08x" % magic)
        (self.hash_offset, self.ident_offset,
         self.n_special, self.n_code, self.code_limit) = \
            struct.unpack_from(">5I", data, cd_off + 16)
        (self.hash_size, self.hash_type, self.platform,
         page_log2) = struct.unpack_from(">4B", data, cd_off + 36)
        self.page_size = 1 << page_log2
        self.page_log2 = page_log2

        if self.hash_type not in HASH_NAMES:
            raise CacheError("unsupported code hash type %d" % self.hash_type)
        self._hashname = HASH_NAMES[self.hash_type]

    def page_hash(self, page_index):
        o = self.cd_off + self.hash_offset + page_index * self.hash_size
        return self.data[o:o + self.hash_size]

    def compute(self, page_bytes):
        h = hashlib.new(self._hashname)
        h.update(page_bytes)
        return h.digest()

    def bad_pages(self):
        bad = []
        for i in range(self.n_code):
            page = self.data[i * self.page_size:(i + 1) * self.page_size]
            if self.compute(page) != self.page_hash(i):
                bad.append(i)
        return bad


# --------------------------------------------------------------------------
# Repair engine
# --------------------------------------------------------------------------

def _unslide_page(page, word_offsets, slide):
    """Subtract the slide from the 32-bit word at every marked offset."""
    p = bytearray(page)
    for w in word_offsets:
        v = struct.unpack_from("<I", p, w)[0]
        struct.pack_into("<I", p, w, (v - slide) & 0xFFFFFFFF)
    return p


def _page_slots(cache, slide_info, sig, file_page):
    """Return (data_page_index, list of slot offsets) for a file page."""
    ma = cache.writable_mapping()
    if not (ma["fileoff"] <= file_page * sig.page_size
            < ma["fileoff"] + ma["size"]):
        return None, ()
    data_page = (file_page * sig.page_size - ma["fileoff"]) // sig.page_size
    if data_page < 0 or data_page >= slide_info.toc_count:
        return None, ()
    return data_page, slide_info.word_offsets(data_page)


def page_matches(cache, slide_info, sig, file_page, slide):
    data_page, words = _page_slots(cache, slide_info, sig, file_page)
    if data_page is None:
        return False
    start = file_page * sig.page_size
    page = cache.data[start:start + sig.page_size]
    return sig.compute(_unslide_page(page, words, slide)) == sig.page_hash(file_page)


def _collect_pointer_values(cache, slide_info, sig, bad_pages):
    """
    Gather slid pointer values from damaged pages, used to bound the slide.

    32-bit: every marked word is a whole pointer.  Zero slots are stored as the
    slide itself, so values below the cache base are ignored.

    64-bit: only even bit positions are considered (they mark the low half of a
    64-bit slot).  The high half is unchanged and must match the cache base's
    top 32 bits for the value to be a real, untagged pointer.
    """
    lo = min(m["vmaddr"] for m in cache.mappings)
    hi = max(m["vmaddr"] + m["size"] for m in cache.mappings)
    vals = []
    for fp in bad_pages:
        data_page, words = _page_slots(cache, slide_info, sig, fp)
        if data_page is None:
            continue
        base = fp * sig.page_size
        d = cache.data
        if cache.is_64bit:
            for w in words:
                if w % 8:
                    continue  # odd bit = high half, not a pointer
                low, = struct.unpack_from("<I", d, base + w)
                high, = struct.unpack_from("<I", d, base + w + 4)
                if high == (lo >> 32):
                    vals.append((high << 32) | low)
        else:
            for w in words:
                v, = struct.unpack_from("<I", d, base + w)
                if v >= lo:
                    vals.append(v)
    return vals, lo, hi


def find_slide(cache, slide_info, sig, bad_pages, max_slide, verbose=True):
    """
    Recover the baked-in slide using the code signature as an oracle.

    First bound the slide: all genuine un-slid pointers must lie in the cache's
    mappings, so for slid values in [min_v, max_v]:
        max_v - cache_hi + 1  <=  slide  <=  min_v - cache_lo
    Then un-slide a damaged page with each page-aligned candidate and compare
    its hash with the recorded CodeDirectory hash.
    """
    if not bad_pages:
        return None

    # Try pages with the most slots first: more evidence, and less chance of a
    # page whose slots are all zero.
    ordered = sorted(
        bad_pages,
        key=lambda fp: len(_page_slots(cache, slide_info, sig, fp)[1]),
        reverse=True)

    vals, lo, hi = _collect_pointer_values(cache, slide_info, sig, bad_pages)

    candidates = []
    if vals:
        s_lo = max(PAGE, max(vals) - hi + 1)
        s_hi = min(vals) - lo
        s_lo = ((s_lo + PAGE - 1) // PAGE) * PAGE
        if s_lo <= s_hi:
            candidates = range(s_lo, s_hi + 1, PAGE)
            if verbose:
                print("  slide bounded to [0x%x, 0x%x] (%d candidates)"
                      % (s_lo, s_hi, len(candidates)))

    phases = []
    if candidates:
        phases.append(candidates)
    # Fallback in case the interval was thrown off by a bogus pointer value.
    phases.append(range(PAGE, max_slide + 1, PAGE))

    for phase_index, phase in enumerate(phases):
        for file_page in ordered[:16]:
            data_page, words = _page_slots(cache, slide_info, sig, file_page)
            if not words:
                continue
            page = cache.data[file_page * sig.page_size:
                              (file_page + 1) * sig.page_size]
            want = sig.page_hash(file_page)
            if verbose:
                print("  trying to recover slide from file page %d (vm 0x%x, "
                      "%d slots)" % (file_page,
                                     cache.writable_mapping()["vmaddr"]
                                     + data_page * sig.page_size,
                                     len(words)))
            for slide in phase:
                if sig.compute(_unslide_page(page, words, slide)) == want:
                    return slide
        if phase_index == 0 and candidates:
            if verbose:
                print("  interval search failed; falling back to full scan")
    return None


def repair(data, cache, slide_info, sig, bad_pages, slide):
    """Un-slide every damaged page in place."""
    out = bytearray(data)
    for page_index in bad_pages:
        data_page, words = _page_slots(cache, slide_info, sig, page_index)
        if data_page is None:
            continue
        base = page_index * sig.page_size
        for w in words:
            v = struct.unpack_from("<I", out, base + w)[0]
            struct.pack_into("<I", out, base + w, (v - slide) & 0xFFFFFFFF)
    return out


# --------------------------------------------------------------------------
# Repair engine, slide-info v2
# --------------------------------------------------------------------------

def _v2_region(cache, slide_info, sig, file_page):
    """Return (data page index, file offset) if the page is in __DATA."""
    ma = cache.writable_mapping()
    start = file_page * sig.page_size
    if not (ma["fileoff"] <= start < ma["fileoff"] + ma["size"]):
        return None, None
    data_page = (start - ma["fileoff"]) // sig.page_size
    if data_page < 0 or data_page >= slide_info.page_count:
        return None, None
    return data_page, start


def _v2_slot_offsets(data, start, slide, slide_info, lo, hi):
    """
    Find every rebase slot on a slid page.

    The chain is gone, but every slot is now `pointer + value_add + slide`, so
    a slot is any 8-byte value that lands inside the cache once that amount is
    subtracted.  Slots can be at 4-byte granularity (unaligned pointer arrays
    exist), and a slot at offset 0xffc reads into the next page.
    """
    amount = slide + slide_info.value_add
    out = []
    for off in range(0, slide_info.page_size, 4):
        v, = struct.unpack_from("<Q", data, start + off)
        p = (v - amount) & MASK64
        if lo <= (p & TAG_MASK) < hi:
            out.append(off)
    return out


def _v2_rebuild(data, start, offsets, slide, slide_info, chain_starts):
    """Un-slide a page's slots and re-encode the delta chain."""
    size = slide_info.page_size
    # +8 lets a slot at size-4 borrow the next page's first word (as dyld does).
    page = bytearray(data[start:start + size + 8])
    if len(page) < size + 8:
        page.extend(b"\0" * (size + 8 - len(page)))
    amount = slide + slide_info.value_add
    starts = set(chain_starts)
    mask = slide_info.delta_mask
    shift = slide_info.delta_shift
    for i, off in enumerate(offsets):
        delta = 0
        if i + 1 < len(offsets):
            nxt = offsets[i + 1]
            if nxt not in starts:       # end of a chain -> delta 0
                delta = nxt - off
        v, = struct.unpack_from("<Q", page, off)
        p = (v - amount) & MASK64
        struct.pack_into("<Q", page, off,
                         (p & ~mask & MASK64) | (delta << shift))
    return page


def page_matches_v2(cache, slide_info, sig, file_page, slide):
    data_page, start = _v2_region(cache, slide_info, sig, file_page)
    if data_page is None:
        return False
    lo = min(m["vmaddr"] for m in cache.mappings)
    hi = max(m["vmaddr"] + m["size"] for m in cache.mappings)
    offsets = _v2_slot_offsets(cache.data, start, slide, slide_info, lo, hi)
    page = _v2_rebuild(cache.data, start, offsets, slide, slide_info,
                       slide_info.chain_starts(data_page))
    return sig.compute(page[:sig.page_size]) == sig.page_hash(file_page)


def find_slide_v2(cache, slide_info, sig, bad_pages, max_slide, verbose=True):
    """
    Recover the slide for a version-2 cache.

    Every damaged page's chain start (from page_starts) holds a real pointer,
    so its value bounds the slide exactly like a v1 slot does.  A few
    percentiles are used instead of the raw min/max so that a page damaged by
    something other than rebasing cannot throw the interval off.
    """
    lo = min(m["vmaddr"] for m in cache.mappings)
    hi = max(m["vmaddr"] + m["size"] for m in cache.mappings)
    vals = []
    usable = []
    for fp in bad_pages:
        data_page, start = _v2_region(cache, slide_info, sig, fp)
        if data_page is None:
            continue
        starts = slide_info.chain_starts(data_page)
        if not starts:
            continue
        v, = struct.unpack_from("<Q", cache.data, start + starts[0])
        p = ((v & TAG_MASK) - slide_info.value_add) & MASK64
        if p >= lo:
            vals.append(p)
            usable.append(fp)
    if not vals:
        raise CacheError("no rebase chains found on the damaged pages")

    vals.sort()
    k = max(1, len(vals) // 1000)

    def bounds(low, high):
        r_lo = max(PAGE, low - hi + 1)
        r_lo = ((r_lo + PAGE - 1) // PAGE) * PAGE
        r_hi = high - lo
        if r_lo > r_hi:
            return None
        return range(r_lo, r_hi + 1, PAGE)

    # Percentiles keep a stray value on one page from widening the search.
    robust = bounds(vals[-1 - k], vals[k])
    # Fall back to the absolute min/max in case the real slide sat at an edge.
    full = bounds(vals[-1], vals[0])
    ranges = []
    for r in (robust, full):
        if r is not None and all(r != seen for seen in ranges):
            ranges.append(r)
    if not ranges:
        if verbose:
            print("  slide interval is empty; scanning up to 0x%x" % max_slide)
        ranges = [range(PAGE, max_slide + 1, PAGE)]
    elif verbose:
        print("  slide bounded to [0x%x, 0x%x] (%d candidates, up to %d on "
              "fallback)" % (ranges[0][0], ranges[0][-1], len(ranges[0]),
                             len(ranges[-1])))

    for file_page in usable[:8]:
        data_page, start = _v2_region(cache, slide_info, sig, file_page)
        starts = slide_info.chain_starts(data_page)
        want = sig.page_hash(file_page)
        if verbose:
            print("  testing candidates on file page %d (vm 0x%x, chain at "
                  "0x%x)" % (file_page,
                             cache.writable_mapping()["vmaddr"]
                             + data_page * sig.page_size, starts[0]))
        for candidate_range in ranges:
            for slide in candidate_range:
                offsets = _v2_slot_offsets(cache.data, start, slide,
                                           slide_info, lo, hi)
                page = _v2_rebuild(cache.data, start, offsets, slide,
                                   slide_info, starts)
                if sig.compute(page[:sig.page_size]) == want:
                    return slide
    return None


def repair_v2(data, cache, slide_info, sig, bad_pages, slide, verbose=True):
    """
    Rebuild every damaged page.  The page hash confirms each rebuild; if a
    plain value on the page merely *looks* like a pointer, the offending slot
    is removed and the page is tried again.
    """
    lo = min(m["vmaddr"] for m in cache.mappings)
    hi = max(m["vmaddr"] + m["size"] for m in cache.mappings)
    out = bytearray(data)
    unresolved = []
    guessed = 0
    for fp in bad_pages:
        data_page, start = _v2_region(cache, slide_info, sig, fp)
        if data_page is None:
            continue
        starts = slide_info.chain_starts(data_page)
        want = sig.page_hash(fp)
        offsets = _v2_slot_offsets(data, start, slide, slide_info, lo, hi)
        page = _v2_rebuild(data, start, offsets, slide, slide_info, starts)
        if sig.compute(page[:sig.page_size]) != want:
            fixed = None
            for skip in range(len(offsets)):
                alt = offsets[:skip] + offsets[skip + 1:]
                candidate = _v2_rebuild(data, start, alt, slide, slide_info,
                                        starts)
                if sig.compute(candidate[:sig.page_size]) == want:
                    fixed = candidate
                    break
            if fixed is None:
                unresolved.append(fp)
                continue
            page = fixed
            guessed += 1
        out[start:start + sig.page_size] = page[:sig.page_size]
    if guessed and verbose:
        print("  resolved %d page(s) that contained a pointer-like constant"
              % guessed)
    if unresolved and verbose:
        print("  WARNING: %d page(s) could not be rebuilt exactly: %s"
              % (len(unresolved),
                 " ".join(str(p) for p in unresolved[:10])))
    return out, unresolved


def damaged_by_image(cache, sig, bad_pages):
    """Map damaged file pages to the image that owns each __DATA page."""
    ma = cache.writable_mapping()
    data_ranges = []
    for addr, path in cache.images():
        o = cache.vm_to_file(addr)
        if o is None or o + 28 > len(cache.data):
            continue
        magic = struct.unpack_from("<I", cache.data, o)[0]
        if magic == MH_MAGIC:
            is64 = False
            ncmds = struct.unpack_from("<I", cache.data, o + 16)[0]
            p = o + 28
        elif magic == MH_MAGIC_64:
            is64 = True
            ncmds = struct.unpack_from("<I", cache.data, o + 16)[0]
            p = o + 32
        else:
            continue
        for _ in range(ncmds):
            cmd, sz = struct.unpack_from("<II", cache.data, p)
            if cmd == 0x1:  # LC_SEGMENT
                name = cache.data[p + 8:p + 24].rstrip(b"\0").decode("latin-1")
                vmaddr, vmsize = struct.unpack_from("<II", cache.data, p + 24)
                if name == "__DATA":
                    data_ranges.append((vmaddr, vmaddr + vmsize, path))
            elif cmd == 0x19:  # LC_SEGMENT_64
                name = cache.data[p + 8:p + 24].rstrip(b"\0").decode("latin-1")
                vmaddr, vmsize = struct.unpack_from("<QQ", cache.data, p + 24)
                if name == "__DATA":
                    data_ranges.append((vmaddr, vmaddr + vmsize, path))
            if cmd == 0 or sz == 0:
                break
            p += sz
    counts = Counter()
    for page_index in bad_pages:
        vm = ma["vmaddr"] + (page_index * sig.page_size - ma["fileoff"])
        for lo, hi, path in data_ranges:
            if lo <= vm < hi:
                counts[path] += 1
                break
        else:
            counts["<unknown>"] += 1
    return counts


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _is_same_file(path_a, path_b):
    """True if both paths name the same file (handles links and ``./`` etc.)."""
    try:
        return os.path.samefile(path_a, path_b)
    except OSError:
        # One of them does not exist (yet); fall back to comparing the
        # canonicalised paths.
        return os.path.realpath(path_a) == os.path.realpath(path_b)


def _write_output(path, data, in_place):
    """
    Write the repaired cache to ``path``.

    When ``in_place`` is set the existing file is rewritten through its
    current inode: it is opened ``r+b`` (no ``O_CREAT``, no replacement via
    rename) and overwritten from offset 0.  That leaves the inode untouched,
    so permissions, ownership, ACLs, extended attributes and hard links are
    all preserved exactly -- only the contents (and hence the mtime) change.
    """
    if in_place:
        with open(path, "r+b") as f:
            f.seek(0)
            f.write(data)
            f.truncate(len(data))
            f.flush()
            os.fsync(f.fileno())
    else:
        with open(path, "wb") as f:
            f.write(data)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--input", "-i", required=True, help="damaged cache")
    ap.add_argument("--output", "-o",
                    help="write repaired cache here (default: overwrite "
                         "the input file in place, preserving its "
                         "permissions, ownership, ACLs and other metadata; "
                         "use --report for analyse-only)")
    ap.add_argument("--report", action="store_true",
                    help="analyse only, do not write output")
    ap.add_argument("--slide", type=lambda s: int(s, 0),
                    help="use this slide instead of recovering it")
    ap.add_argument("--max-slide", type=lambda s: int(s, 0), default=None,
                    help="upper bound for the fallback slide scan")
    ap.add_argument("--reference", help="known-good cache, for cross-checking")
    args = ap.parse_args(argv)

    if not args.report and not args.output:
        print("no --output given: the repaired cache will be written back "
              "to the input file in place: %s" % args.input)

    data = bytearray(open(args.input, "rb").read())
    print("cache : %s (%d bytes, %.1f MiB)"
          % (args.input, len(data), len(data) / 1048576.0))

    cache = DyldCache(data)
    print("header: %s, %s, %d mappings, %d images"
          % (cache.magic, "64-bit" if cache.is_64bit else "32-bit",
             cache.mapping_count, cache.images_count))
    for m in cache.mappings:
        print("  map%d vm=0x%x-0x%x file=0x%x prot=%d/%d"
              % (m["index"], m["vmaddr"], m["vmaddr"] + m["size"],
                 m["fileoff"], m["maxprot"], m["initprot"]))
    print("slide info @ 0x%x (%d bytes), code signature @ 0x%x (%d bytes)"
          % (cache.slide_off, cache.slide_size, cache.sig_off, cache.sig_size))

    slide_info = cache.slide_info()
    ma = cache.writable_mapping()
    is_v2 = isinstance(slide_info, SlideInfoV2)
    if is_v2 and not cache.is_64bit:
        raise CacheError("slide-info version 2 on a 32-bit cache is not "
                         "supported (v2 is implemented for arm64 only)")
    page_size = slide_info.page_size if is_v2 else PAGE
    expected = ma["size"] // page_size

    if is_v2:
        print("slide info: version 2, page size %d, %d pages, "
              "delta mask 0x%x, value add 0x%x"
              % (page_size, slide_info.page_count, slide_info.delta_mask,
                 slide_info.value_add))
        if slide_info.page_count != expected:
            raise CacheError("slide-info page count %d != writable mapping "
                             "pages %d" % (slide_info.page_count, expected))
    else:
        print("slide info: version 1, page size %d, %d pages"
              % (page_size, slide_info.toc_count))
        if slide_info.toc_count != expected:
            raise CacheError("slide-info page count %d != writable mapping "
                             "pages %d" % (slide_info.toc_count, expected))

    sig = CodeSignature(data, cache.sig_off, cache.sig_size)
    print("signature: %s, %d pages, page size %d"
          % (HASH_NAMES[sig.hash_type], sig.n_code, sig.page_size))
    if sig.page_size != page_size:
        raise CacheError("signature page size %d != slide-info page size %d"
                         % (sig.page_size, page_size))

    bad = sig.bad_pages()
    print("\npages failing the embedded signature: %d / %d" % (len(bad), sig.n_code))
    if not bad:
        print("Nothing to do: cache is intact.")
        return 0

    counts = damaged_by_image(cache, sig, bad)
    print("damaged pages by image:")
    for path, n in counts.most_common(15):
        print("  %4d  %s" % (n, path))

    # Recover or take the slide.
    if args.slide is not None:
        slide = args.slide
        print("\nslide supplied on command line: 0x%x" % slide)
        matched = False
        for fp in bad[:16]:
            if is_v2:
                matched = page_matches_v2(cache, slide_info, sig, fp, slide)
            else:
                matched = page_matches(cache, slide_info, sig, fp, slide)
            if matched:
                break
        if not matched:
            raise CacheError("slide 0x%x does not reproduce any signed page" % slide)
        print("slide validated against the code signature")
    else:
        max_slide = args.max_slide
        if max_slide is None:
            if is_v2:
                max_slide = 0x40000000
            else:
                max_slide = 0x100000000 if cache.is_64bit else 0x40000000
        print("\nrecovering slide from code signature...")
        if is_v2:
            slide = find_slide_v2(cache, slide_info, sig, bad, max_slide)
        else:
            slide = find_slide(cache, slide_info, sig, bad, max_slide)
        if slide is None:
            raise CacheError("could not recover the slide (try --max-slide "
                             "or pass --slide)")
        print("recovered slide: 0x%x" % slide)

    if args.report:
        return 0

    print("\nrepairing %d pages..." % len(bad))
    if is_v2:
        fixed, _unresolved = repair_v2(data, cache, slide_info, sig, bad, slide)
    else:
        fixed = repair(data, cache, slide_info, sig, bad, slide)

    # Verify every page against the signature.
    still_bad = []
    for i in range(sig.n_code):
        page = bytes(fixed[i * sig.page_size:(i + 1) * sig.page_size])
        if sig.compute(page) != sig.page_hash(i):
            still_bad.append(i)
    print("pages still failing after repair: %d" % len(still_bad))
    if still_bad:
        raise CacheError("repair incomplete")

    if args.reference:
        ref = open(args.reference, "rb").read()
        same = bytes(fixed) == ref
        print("identical to reference %s: %s" % (args.reference, same))
        if not same:
            n = sum(1 for a, b in zip(fixed, ref) if a != b)
            print("  differing bytes: %d" % n)

    # --report returned above, so reaching here means we should write:
    # to --output if given, otherwise back over the input file in place.
    output_path = args.output if args.output else args.input
    in_place = _is_same_file(args.input, output_path)
    try:
        _write_output(output_path, fixed, in_place=in_place)
    except OSError as exc:
        raise CacheError("could not write %s: %s" % (output_path, exc))
    if in_place:
        print("wrote %s (in place)" % output_path)
    else:
        print("wrote %s" % output_path)
    print("OK: all %d pages now match the embedded code signature." % sig.n_code)
    return 0


if __name__ == "__main__":
    sys.exit(main())
