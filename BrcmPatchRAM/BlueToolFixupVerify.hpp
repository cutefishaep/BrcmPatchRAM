//
//  BlueToolFixupVerify.hpp
//  BlueToolFixup
//
//  APFS compressed-file integrity rescue and Code Signature revalidation rescue
//  for in-memory patched /usr/sbin/bluetoothd and /usr/sbin/BlueTool pages.
//
//  Based on the APFS _apfs_vnop_verify + _cs_validate_page revalidation mechanism
//  pioneered by retropineaple/ForbiddenItlwm (BTLEAdvFixup, issue #62 / #121).
//

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace BtlfxVerify {

static constexpr size_t kVerifyPage = 4096;
static constexpr size_t kMaxPatchedPages = 32;

struct PatchedPage {
    uint64_t offset;                  // file offset of the page (multiple of 4096)
    uint8_t original[kVerifyPage];    // original bytes before BlueToolFixup patched it
    uint8_t patched[kVerifyPage];     // bytes after BlueToolFixup patched it
};

struct PatchedPages {
    PatchedPage page[kMaxPatchedPages];
    size_t count;
    uint32_t full;                    // pages not recorded because table was full
};

inline bool recordPatchedPage(PatchedPages &pages, uint64_t offset, const uint8_t *before, const uint8_t *after) {
    if (!before || !after || (offset % kVerifyPage) != 0 || memcmp(before, after, kVerifyPage) == 0)
        return false;
    size_t i = 0;
    while (i < pages.count && pages.page[i].offset != offset)
        i++;
    if (i == pages.count) {
        if (pages.count == kMaxPatchedPages) {
            pages.full++;
            return false;
        }
        pages.count++;
    }
    pages.page[i].offset = offset;
    memcpy(pages.page[i].original, before, kVerifyPage);
    memcpy(pages.page[i].patched, after, kVerifyPage);
    return true;
}

struct Overlap {
    size_t bufferStart;
    size_t pageStart;
    size_t length;
};

inline bool overlapOf(const PatchedPage &p, uint64_t foffset, size_t size, Overlap &o) {
    const uint64_t start = p.offset > foffset ? p.offset : foffset;
    const uint64_t pageEnd = p.offset + kVerifyPage;
    const uint64_t bufferEnd = foffset + size;
    const uint64_t end = pageEnd < bufferEnd ? pageEnd : bufferEnd;
    if (size == 0 || bufferEnd < foffset || start >= end)
        return false;
    o.bufferStart = static_cast<size_t>(start - foffset);
    o.pageStart = static_cast<size_t>(start - p.offset);
    o.length = static_cast<size_t>(end - start);
    return true;
}

inline bool holdsPatchedBytes(const PatchedPages &pages, uint64_t foffset, const uint8_t *buf, size_t size) {
    if (!buf)
        return false;
    for (size_t i = 0; i < pages.count; i++) {
        Overlap o {};
        const PatchedPage &p = pages.page[i];
        if (overlapOf(p, foffset, size, o) &&
            memcmp(p.original + o.pageStart, p.patched + o.pageStart, o.length) != 0 &&
            memcmp(buf + o.bufferStart, p.patched + o.pageStart, o.length) == 0) {
            return true;
        }
    }
    return false;
}

inline const PatchedPage *patchedPageAt(const PatchedPages &pages, uint64_t offset, const uint8_t *data) {
    if (!data)
        return nullptr;
    for (size_t i = 0; i < pages.count; i++) {
        const PatchedPage &p = pages.page[i];
        if (p.offset == offset &&
            memcmp(p.original, p.patched, kVerifyPage) != 0 &&
            memcmp(data, p.patched, kVerifyPage) == 0) {
            return &p;
        }
    }
    return nullptr;
}

inline size_t restoreOriginalBytes(const PatchedPages &pages, uint64_t foffset, uint8_t *copy, size_t size) {
    size_t restored = 0;
    if (!copy)
        return 0;
    for (size_t i = 0; i < pages.count; i++) {
        Overlap o {};
        const PatchedPage &p = pages.page[i];
        if (overlapOf(p, foffset, size, o) &&
            memcmp(p.original + o.pageStart, p.patched + o.pageStart, o.length) != 0 &&
            memcmp(copy + o.bufferStart, p.patched + o.pageStart, o.length) == 0) {
            memcpy(copy + o.bufferStart, p.original + o.pageStart, o.length);
            restored++;
        }
    }
    return restored;
}

// Early Boot Kernel Collection symbol lookup (safe before XNU jettisons __LINKEDIT).
typedef const uint8_t *(*KcReader)(void *ctx, uint64_t addr, uint64_t len);

enum KcLookup : uint32_t {
    KcFound = 1,
    KcNoHeader,
    KcNoEntry,
    KcBadEntry,
    KcNoSymtab,
    KcBadSymtab,
    KcNoSymbol,
    KcBadSymbol,
};

static constexpr uint32_t kKcMagic64 = 0xfeedfacfU;
static constexpr uint32_t kKcFileset = 0xcU;
static constexpr uint32_t kKcKextBundle = 0xbU;
static constexpr uint32_t kKcSegment64 = 0x19U;
static constexpr uint32_t kKcSymtab = 0x2U;
static constexpr uint32_t kKcFilesetEntry = 0x80000035U;
static constexpr uint32_t kKcMaxCommandBytes = 1u << 20;
static constexpr uint32_t kKcMaxSymbols = 4u << 20;

namespace kcdetail {

inline uint32_t rd32(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

struct Commands {
    const uint8_t *p;
    uint32_t n;
    uint32_t size;
};

template <typename F>
inline bool eachCommand(const Commands &c, F f) {
    uint32_t off = 0;
    for (uint32_t i = 0; i < c.n; i++) {
        if (off + 8 > c.size)
            return false;
        const uint32_t cmd = rd32(c.p + off);
        const uint32_t cmdsize = rd32(c.p + off + 4);
        if (cmdsize < 8 || cmdsize > c.size - off)
            return false;
        if (!f(cmd, c.p + off, cmdsize))
            return true;
        off += cmdsize;
    }
    return true;
}

inline bool readCommands(void *ctx, KcReader read, uint64_t headerAddr, uint32_t expectedType, Commands &out) {
    const uint8_t *h = read(ctx, headerAddr, 32);
    if (!h || rd32(h) != kKcMagic64 || rd32(h + 12) != expectedType)
        return false;
    const uint32_t ncmds = rd32(h + 16);
    const uint32_t sizeofcmds = rd32(h + 20);
    if (sizeofcmds == 0 || sizeofcmds > kKcMaxCommandBytes)
        return false;
    const uint8_t *cmds = read(ctx, headerAddr + 32, sizeofcmds);
    if (!cmds)
        return false;
    out.p = cmds;
    out.n = ncmds;
    out.size = sizeofcmds;
    return eachCommand(out, [](uint32_t, const uint8_t *, uint32_t) { return true; });
}

inline bool inSegment(const Commands &c, uint64_t start, uint64_t len, bool code) {
    if (start + len < start)
        return false;
    bool inside = false;
    eachCommand(c, [&](uint32_t cmd, const uint8_t *p, uint32_t cmdsize) {
        if (cmd != kKcSegment64 || cmdsize < 72)
            return true;
        const uint64_t vm = rd64(p + 24);
        const uint64_t size = rd64(p + 32);
        if (code && ((rd32(p + 60) & 4U) == 0 || memcmp(p + 8, "__LINKEDIT\0", 11) == 0))
            return true;
        if (vm + size >= vm && start >= vm && start + len <= vm + size) {
            inside = true;
            return false;
        }
        return true;
    });
    return inside;
}

} // namespace kcdetail

inline uint32_t kcFindSymbol(void *ctx, KcReader read, uint64_t kcHeader, const char *entryId, const char *symbol, uint64_t &value) {
    using namespace kcdetail;
    value = 0;
    Commands kc {};
    if (!readCommands(ctx, read, kcHeader, kKcFileset, kc))
        return KcNoHeader;

    uint64_t entry = 0;
    const size_t idLen = strlen(entryId);
    eachCommand(kc, [&](uint32_t cmd, const uint8_t *c, uint32_t cmdsize) {
        if (cmd != kKcFilesetEntry || cmdsize < 32)
            return true;
        const uint32_t idOff = rd32(c + 24);
        if (idOff >= 32 && idOff < cmdsize && cmdsize - idOff > idLen && memcmp(c + idOff, entryId, idLen + 1) == 0) {
            entry = rd64(c + 8);
            return false;
        }
        return true;
    });
    if (entry == 0)
        return KcNoEntry;
    if (!inSegment(kc, entry, 32, false))
        return KcBadEntry;

    const uint8_t *kh = read(ctx, entry, 32);
    if (!kh || rd32(kh) != kKcMagic64 || rd32(kh + 12) != kKcKextBundle ||
        !inSegment(kc, entry, 32 + static_cast<uint64_t>(rd32(kh + 20)), false)) {
        return KcBadEntry;
    }

    Commands kext {};
    if (!readCommands(ctx, read, entry, kKcKextBundle, kext))
        return KcBadEntry;

    bool haveLinkedit = false;
    bool haveSymtab = false;
    uint64_t leVm = 0, leSize = 0, leFile = 0;
    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;

    eachCommand(kext, [&](uint32_t cmd, const uint8_t *c, uint32_t cmdsize) {
        if (cmd == kKcSegment64 && cmdsize >= 72 && !haveLinkedit && memcmp(c + 8, "__LINKEDIT\0", 11) == 0) {
            haveLinkedit = true;
            leVm = rd64(c + 24);
            leSize = rd64(c + 32);
            leFile = rd64(c + 40);
        } else if (cmd == kKcSymtab && cmdsize >= 24 && !haveSymtab) {
            haveSymtab = true;
            symoff = rd32(c + 8);
            nsyms = rd32(c + 12);
            stroff = rd32(c + 16);
            strsize = rd32(c + 20);
        }
        return true;
    });

    if (!haveLinkedit || !haveSymtab || nsyms == 0 || strsize == 0)
        return KcNoSymtab;

    const uint64_t symBytes = static_cast<uint64_t>(nsyms) * 16;
    if (nsyms > kKcMaxSymbols || symoff < leFile || stroff < leFile ||
        symoff - leFile > leSize || symBytes > leSize - (symoff - leFile) ||
        stroff - leFile > leSize || strsize > leSize - (stroff - leFile)) {
        return KcBadSymtab;
    }

    const uint64_t symAddr = leVm + (symoff - leFile);
    const uint64_t strAddr = leVm + (stroff - leFile);
    if (!inSegment(kc, symAddr, symBytes, false) || !inSegment(kc, strAddr, strsize, false))
        return KcBadSymtab;

    const uint8_t *syms = read(ctx, symAddr, symBytes);
    const uint8_t *strs = read(ctx, strAddr, strsize);
    if (!syms || !strs)
        return KcBadSymtab;

    const size_t symLen = strlen(symbol);
    for (uint32_t i = 0; i < nsyms; i++) {
        const uint8_t *s = syms + static_cast<uint64_t>(i) * 16;
        const uint32_t strx = rd32(s);
        const uint8_t type = s[4];
        if ((type & 0xe0U) != 0 || (type & 0x0eU) != 0x0eU)
            continue;
        if (strx >= strsize || strsize - strx <= symLen || memcmp(strs + strx, symbol, symLen + 1) != 0)
            continue;
        const uint64_t v = rd64(s + 8);
        if (!inSegment(kext, v, 1, true))
            return KcBadSymbol;
        value = v;
        return KcFound;
    }
    return KcNoSymbol;
}

} // namespace BtlfxVerify
