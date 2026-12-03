//
//  BlueToolFixup.cpp
//  BrcmPatchRAM
//
//  Created by Dhinak G on 6/11/21.
//  APFS _apfs_vnop_verify & _cs_validate_page revalidation rescue added for macOS 14-26
//  (based on retropineaple/ForbiddenItlwm BTLEAdvFixup #62 / #121).
//  Opt-in Fast-Connect A2DP Read Clock workaround (-btlfxa2dpcheck) from acidanthera/BrcmPatchRAM#38.
//


#include <Headers/plugin_start.hpp>
#include <Headers/kern_api.hpp>
#include <Headers/kern_user.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/kern_version.hpp>
#include <Headers/kern_devinfo.hpp>
#include <Headers/kern_mach.hpp>
#include <IOKit/IOLocks.h>
#include <kern/thread_call.h>
#include <sys/vnode.h>

#include "BlueToolFixupVerify.hpp"


#define MODULE_SHORT "btlfx"


class EXPORT BlueToolFixup : public IOService {
    OSDeclareDefaultStructors(BlueToolFixup)
public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(BlueToolFixup, IOService)


IOService *BlueToolFixup::probe(IOService *provider, SInt32 *score) {
    return ADDPR(startSuccess) ? IOService::probe(provider, score) : nullptr;
}

bool BlueToolFixup::start(IOService *provider) {
    if (!IOService::start(provider)) {
        SYSLOG("init", "failed to start the parent");
        return false;
    }
    setProperty("VersionInfo", kextVersion);
    registerService();
    
    return true;
}


#pragma mark - Patches

static const uint8_t kSkipUpdateFilePathOriginal[] = "/etc/bluetool/SkipBluetoothAutomaticFirmwareUpdate";
static const uint8_t kSkipUpdateFilePathPatched[]  = "/System/Library/CoreServices/boot.efi";


// Workaround 12.4 Beta 3+ bug where macOS may detect the Bluetooth chipset twice
// Once as internal, and second as an external dongle:
// 'ERROR -- Third Party Dongle has the same address as the internal module'
// Mainly applicable for BCM2046 and BCM2070 chipsets (BT2.1)
static const uint8_t kSkipAddressCheckOriginal[] =
{
    0x48, 0x89, 0xF3,             // mov    rbx, rsi
    0xE8, 0x00, 0x00, 0x00, 0x00, // call   <somewhere>
    0x85, 0xC0,                   // test   eax, eax
    0x74, 0x1D,                   // je
};

static const uint8_t kSkipAddressCheckPatched[] =
{
    0x48, 0x89, 0xF3,             // mov        rbx, rsi
    0xE8, 0x00, 0x00, 0x00, 0x00, // call       <somewhere>
    0x85, 0xC0,                   // test       eax, eax
    0x72, 0x1D,                   // jb short
};

static const uint8_t kSkipAddressCheckMask[] =
{
    0xFF, 0xFF, 0xFF,
    0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF,
    0xFF, 0xFF,
};

static const uint8_t kVendorCheckOriginal[] =
{
    0x81, 0xFA,              // cmp edx
    0x5C, 0x0A, 0x00, 0x00,  // Vendor BRCM,
    0x74                     // jnz short
};

static const uint8_t kVendorCheckPatched[] =
{
    0x81, 0xFA,              // cmp edx
    0x5C, 0x0A, 0x00, 0x00,  // Vendor BRCM,
    0xEB                     // jmp short
};

// Workaround for bugged chipset range check that
// doesn't consider 0 "THIRD_PARTY_DONGLE" as valid.
// This patch allows bluetooth to turn back on after the first power cycle.
// See https://github.com/acidanthera/BrcmPatchRAM/pull/18 for more details.
static const uint8_t kBadChipsetCheckOriginal[] =
{
    0x81, 0xF9,              // cmp ecx
    0xCF, 0x07, 0x00, 0x00,  // int 1999
    0x72                     // jb short
};

static const uint8_t kBadChipsetCheckPatched[] =
{
    0x81, 0xF9,              // cmp ecx
    0xCF, 0x07, 0x00, 0x00,  // int 1999
    0xEB                     // jmp short
};

static const uint8_t kBadChipsetCheckOriginal13_3[] =
{
    0x81, 0xF9,              // cmp ecx
    0x9E, 0x0F, 0x00, 0x00,  // int 3998
    0x77, 0x1A               // ja short
};

static const uint8_t kBadChipsetCheckPatched13_3[] =
{
    0x90, 0x90,
    0x90, 0x90, 0x90, 0x90,
    0x90, 0x90
};

static const uint8_t kSkipInternalControllerNVRAMCheck13_3[] =
{
    0x41, 0x80, 0x00, 0x01, // xor     r15b, 1
    0x75, 0x00,             // jnz     short
    0x84, 0xDB,             // test    bl, bl
    0x75, 0x00              // jnz     short
};

static const uint8_t kSkipInternalControllerNVRAMCheckMask13_3[] =
{
    0xFF, 0xFF, 0x00, 0xFF,
    0xFF, 0x00,
    0xFF, 0xFF,
    0xFF, 0x00
};

static const uint8_t kSkipInternalControllerNVRAMCheckPatched13_3[] =
{
    0x90, 0x90, 0x90, 0x90,
    0x90, 0x90,
    0x90, 0x90,
    0x90, 0x90
};

static const uint8_t kBadChipsetCheckOriginal15_4[] =
{
    0x81, 0xF9,              // cmp ecx
    0x6F, 0x17, 0x00, 0x00,  // int 5999
    0x77, 0x30               // ja short
};

static const uint8_t kBadChipsetCheckPatched15_4[] =
{
    0x90, 0x90,
    0x90, 0x90, 0x90, 0x90,
    0x90, 0x90
};

// Optional Fast-Connect A2DP Read Clock gate workaround (-btlfxa2dpcheck).
// Replaces "test r14d, r14d; je" with "xor r14d, r14d; jmp" on macOS 14+.
static const uint8_t kFastConnectA2DPGateOriginal14_0[] =
{
    0x45, 0x85, 0xF6,
    0x74, 0x25,
    0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x8B, 0x18
};

static const uint8_t kFastConnectA2DPGatePatched14_0[] =
{
    0x45, 0x31, 0xF6,
    0xEB, 0x25,
    0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x8B, 0x18
};

static const uint8_t kFastConnectA2DPGateMask14_0[] =
{
    0xFF, 0xFF, 0xFF,
    0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF
};

static const uint8_t kFastConnectA2DPGateOriginal12_0[] =
{
    0x85, 0xDB,
    0x74, 0x25,
    0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x8B, 0x18
};

static const uint8_t kFastConnectA2DPGatePatched12_0[] =
{
    0x31, 0xDB,
    0xEB, 0x25,
    0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x8B, 0x18
};

static const uint8_t kFastConnectA2DPGateMask12_0[] =
{
    0xFF, 0xFF,
    0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF
};

static bool shouldPatchBoardId = false;
static bool shouldPatchAddress = false;
static bool shouldPatchNvramCheck = false;
static bool shouldPatchA2DPCheck = false;

static constexpr size_t kBoardIdSize = sizeof("Mac-F60DEB81FF30ACF6");
static constexpr size_t kBoardIdSizeLegacy = sizeof("Mac-F22586C8");

static const char boardIdsWithUSBBluetooth[][kBoardIdSize] = {
    "Mac-F60DEB81FF30ACF6",
    "Mac-9F18E312C5C2BF0B",
    "Mac-937CB26E2E02BB01",
    "Mac-E43C1C25D4880AD6",
    "Mac-06F11FD93F0323C5",
    "Mac-06F11F11946D27C5",
    "Mac-A369DDC4E67F1C45",
    "Mac-FFE5EF870D7BA81A",
    "Mac-DB15BD556843C820",
    "Mac-B809C3757DA9BB8D",
    "Mac-65CE76090165799A",
    "Mac-4B682C642B45593E",
    "Mac-77F17D7DA9285301",
    "Mac-BE088AF8C5EB4FA2"
};

static mach_vm_address_t orig_cs_validate {};

#pragma mark - APFS Integrity & CS Revalidation Rescue

static constexpr size_t kTargetCount = 2; // 0 = bluetoothd, 1 = BlueTool

struct TrackedBinary {
    vnode_t vnode;
    uint32_t vid;
    BtlfxVerify::PatchedPages pages;
};

// Struct layout of struct vnop_verify_args (sys/vnode_if.h)
struct VerifyArgs14 {
    void *desc;
    vnode_t vp;
    off_t foffset;
    uint8_t *buf;
    size_t bufsize;
    size_t *verifyBlockSize;
    void **verifyContext;
    uint32_t flags;
    vfs_context_t context;
};

struct VerifyArgs26 {
    void *desc;
    vnode_t vp;
    off_t foffset;
    uint8_t *buf;
    size_t bufsize;
    size_t *verifyBlockSize;
    void **verifyContext;
    uint32_t flags;
    vfs_context_t context;
    void *verifyKind; // added in macOS 26 (Tahoe)
};

static TrackedBinary *tracked {};
static uint8_t *pageScratch {};
static IOLock *pagesLock {};
static thread_call_t publishCall {};

static mach_vm_address_t orig_apfs_verify {};
static mach_vm_address_t apfsVerifyAddress {};
static bool apfsHookWanted = false;
static bool keepSymbols = false;

static uint32_t verifyRescues = 0;
static uint32_t verifyRevalidations = 0;
static uint32_t verifyRescueFailures = 0;

static const char *apfsPaths[] {
    "/System/Library/Extensions/apfs.kext/Contents/MacOS/apfs"
};
static KernelPatcher::KextInfo apfsInfo {
    "com.apple.filesystems.apfs", apfsPaths, 1, {true}, {}, KernelPatcher::KextInfo::Unloaded
};

static void noteRegistryProp(const char *key, uint32_t value) {
    if (IORegistryEntry *root = IORegistryEntry::getRegistryRoot())
        root->setProperty(key, value, 32);
}

static void publishVerifyStats(thread_call_param_t, thread_call_param_t) {
    if (!pagesLock || !tracked)
        return;
    uint32_t count = 0;
    uint32_t full = 0;
    IOLockLock(pagesLock);
    for (size_t i = 0; i < kTargetCount; i++) {
        count += static_cast<uint32_t>(tracked[i].pages.count);
        full += tracked[i].pages.full;
    }
    IOLockUnlock(pagesLock);
    noteRegistryProp("BlueToolFixupPatchedPages", count);
    noteRegistryProp("BlueToolFixupPatchedPagesFull", full);
    noteRegistryProp("BlueToolFixupVerifyRescues", __atomic_load_n(&verifyRescues, __ATOMIC_RELAXED));
    noteRegistryProp("BlueToolFixupVerifyRevalidations", __atomic_load_n(&verifyRevalidations, __ATOMIC_RELAXED));
    noteRegistryProp("BlueToolFixupVerifyRescueFailures", __atomic_load_n(&verifyRescueFailures, __ATOMIC_RELAXED));
}

static const uint8_t *readRunningKC(void *, uint64_t addr, uint64_t) {
    return reinterpret_cast<const uint8_t *>(addr);
}

static void findApfsVerify() {
    uint32_t result = BtlfxVerify::KcNoHeader;
    MachInfo *kc = MachInfo::create();
    if (kc) {
        const mach_vm_address_t base = kc->findKernelBase();
        MachInfo::deleter(kc);
        uint64_t value = 0;
        if (base)
            result = BtlfxVerify::kcFindSymbol(nullptr, readRunningKC, base, "com.apple.filesystems.apfs", "_apfs_vnop_verify", value);
        if (result == BtlfxVerify::KcFound)
            apfsVerifyAddress = value;
    }
    if (result != BtlfxVerify::KcFound)
        SYSLOG(MODULE_SHORT, "apfs verify: _apfs_vnop_verify not found in Boot KC (%u)", result);
    noteRegistryProp("BlueToolFixupVerifyLookup", result);
}

static int patched_apfs_verify(void *rawArgs) {
    auto *args = static_cast<VerifyArgs14 *>(rawArgs);
    if (LIKELY(!args || !tracked || !pagesLock))
        return FunctionCast(patched_apfs_verify, orig_apfs_verify)(rawArgs);

    vnode_t vp = args->vp;
    vnode_t v0 = __atomic_load_n(&tracked[0].vnode, __ATOMIC_RELAXED);
    vnode_t v1 = __atomic_load_n(&tracked[1].vnode, __ATOMIC_RELAXED);
    if (LIKELY(vp == nullptr || (vp != v0 && vp != v1)))
        return FunctionCast(patched_apfs_verify, orig_apfs_verify)(rawArgs);

    // Only file-data verification calls (VNODE_VERIFY_DEFAULT = 0, VNODE_VERIFY_WITH_CONTEXT = 2).
    if (!args->buf || args->bufsize == 0 || args->foffset < 0 || (args->flags & ~2U) != 0)
        return FunctionCast(patched_apfs_verify, orig_apfs_verify)(rawArgs);

    int matchIdx = -1;
    IOLockLock(pagesLock);
    const uint32_t vid = vnode_vid(vp);
    for (size_t i = 0; i < kTargetCount; i++) {
        if (tracked[i].vnode == vp && tracked[i].vid == vid &&
            BtlfxVerify::holdsPatchedBytes(tracked[i].pages, static_cast<uint64_t>(args->foffset), args->buf, args->bufsize)) {
            matchIdx = static_cast<int>(i);
            break;
        }
    }
    IOLockUnlock(pagesLock);

    if (matchIdx < 0)
        return FunctionCast(patched_apfs_verify, orig_apfs_verify)(rawArgs);

    uint8_t *copy = static_cast<uint8_t *>(IOMalloc(args->bufsize));
    int error = 0;
    if (copy) {
        memcpy(copy, args->buf, args->bufsize);
        IOLockLock(pagesLock);
        if (tracked[matchIdx].vnode == vp && tracked[matchIdx].vid == vid)
            BtlfxVerify::restoreOriginalBytes(tracked[matchIdx].pages, static_cast<uint64_t>(args->foffset), copy, args->bufsize);
        IOLockUnlock(pagesLock);

        if (getKernelVersion() >= KernelVersion::Tahoe) {
            VerifyArgs26 copied = *static_cast<const VerifyArgs26 *>(rawArgs);
            copied.buf = copy;
            error = FunctionCast(patched_apfs_verify, orig_apfs_verify)(&copied);
        } else {
            VerifyArgs14 copied = *args;
            copied.buf = copy;
            error = FunctionCast(patched_apfs_verify, orig_apfs_verify)(&copied);
        }
        IOFree(copy, args->bufsize);
    } else {
        error = FunctionCast(patched_apfs_verify, orig_apfs_verify)(rawArgs);
    }

    if (copy && error == 0)
        __atomic_add_fetch(&verifyRescues, 1, __ATOMIC_RELAXED);
    else
        __atomic_add_fetch(&verifyRescueFailures, 1, __ATOMIC_RELAXED);

    if (publishCall)
        thread_call_enter(publishCall);

    return error;
}

#pragma mark - Kernel patching code

static inline void searchAndPatch(const void *haystack, size_t haystackSize, const char *path, const void *needle, size_t findSize, const void *patch, size_t replaceSize) {
    if (KernelPatcher::findAndReplace(const_cast<void *>(haystack), haystackSize, needle, findSize, patch, replaceSize))
        DBGLOG(MODULE_SHORT, "found string to patch at %s!", path);
}

template <size_t findSize, size_t replaceSize, typename T>
static inline void searchAndPatch(const void *haystack, size_t haystackSize, const char *path, const T (&needle)[findSize], const T (&patch)[replaceSize]) {
    searchAndPatch(haystack, haystackSize, path, needle, findSize * sizeof(T), patch, replaceSize * sizeof(T));
}

static inline void searchAndPatchWithMask(const void *haystack, size_t haystackSize, const char *path, const void *needle, size_t findSize, const void *findMask, size_t findMaskSize, const void *patch, size_t replaceSize, const void *patchMask, size_t replaceMaskSize) {
    if (KernelPatcher::findAndReplaceWithMask(const_cast<void *>(haystack), haystackSize, needle, findSize, findMask, findMaskSize, patch, replaceSize, patchMask, replaceMaskSize))
        DBGLOG(MODULE_SHORT, "found string to patch at %s!", path);
}

template <size_t findSize, size_t findMaskSize, size_t replaceSize, size_t replaceMaskSize, typename T>
static inline void searchAndPatchWithMask(const void *haystack, size_t haystackSize, const char *path, const T (&needle)[findSize], const T (&findMask)[findMaskSize], const T (&patch)[replaceSize], const T (&patchMask)[replaceMaskSize]) {
    searchAndPatchWithMask(haystack, haystackSize, path, needle, findSize * sizeof(T), findMask, findMaskSize * sizeof(T), patch, replaceSize * sizeof(T), patchMask, replaceSize * sizeof(T));
}

static void applyBinaryPatches(int targetIdx, const void *data, const char *path) {
    if (targetIdx == 1) {
        // /usr/sbin/BlueTool
        searchAndPatch(data, PAGE_SIZE, path, kSkipUpdateFilePathOriginal, kSkipUpdateFilePathPatched);
        if (shouldPatchBoardId)
            searchAndPatch(data, PAGE_SIZE, path, boardIdsWithUSBBluetooth[0], kBoardIdSize, BaseDeviceInfo::get().boardIdentifier, kBoardIdSize);
    } else if (targetIdx == 0) {
        // /usr/sbin/bluetoothd
        searchAndPatch(data, PAGE_SIZE, path, kVendorCheckOriginal, kVendorCheckPatched);
        searchAndPatch(data, PAGE_SIZE, path, kBadChipsetCheckOriginal, kBadChipsetCheckPatched);
        if (getKernelVersion() >= KernelVersion::Ventura && getKernelVersion() < KernelVersion::Sequoia)
            searchAndPatch(data, PAGE_SIZE, path, kBadChipsetCheckOriginal13_3, kBadChipsetCheckPatched13_3);
        if (getKernelVersion() >= KernelVersion::Sequoia)
            searchAndPatch(data, PAGE_SIZE, path, kBadChipsetCheckOriginal15_4, kBadChipsetCheckPatched15_4);
        if (shouldPatchNvramCheck)
            searchAndPatchWithMask(data, PAGE_SIZE, path, kSkipInternalControllerNVRAMCheck13_3, sizeof(kSkipInternalControllerNVRAMCheck13_3), kSkipInternalControllerNVRAMCheckMask13_3, sizeof(kSkipInternalControllerNVRAMCheckMask13_3), kSkipInternalControllerNVRAMCheckPatched13_3, sizeof(kSkipInternalControllerNVRAMCheckPatched13_3), nullptr, 0);
        if (shouldPatchBoardId)
            searchAndPatch(data, PAGE_SIZE, path, boardIdsWithUSBBluetooth[0], kBoardIdSize, BaseDeviceInfo::get().boardIdentifier, kBoardIdSize);
        if (shouldPatchAddress)
            searchAndPatchWithMask(data, PAGE_SIZE, path, kSkipAddressCheckOriginal, kSkipAddressCheckMask, kSkipAddressCheckPatched, kSkipAddressCheckMask);
        if (shouldPatchA2DPCheck) {
            if (getKernelVersion() >= KernelVersion::Sonoma)
                searchAndPatchWithMask(data, PAGE_SIZE, path, kFastConnectA2DPGateOriginal14_0, kFastConnectA2DPGateMask14_0, kFastConnectA2DPGatePatched14_0, kFastConnectA2DPGateMask14_0);
            else if (getKernelVersion() >= KernelVersion::Monterey)
                searchAndPatchWithMask(data, PAGE_SIZE, path, kFastConnectA2DPGateOriginal12_0, kFastConnectA2DPGateMask12_0, kFastConnectA2DPGatePatched12_0, kFastConnectA2DPGateMask12_0);
        }
    }
}


#pragma mark - Patched functions

static void patched_cs_validate_page(vnode_t vp, memory_object_t pager, memory_object_offset_t page_offset, const void *data, int *validated_p, int *tainted_p, int *nx_p) {
    char path[PATH_MAX];
    int pathlen = PATH_MAX;
    static constexpr size_t dirLength = sizeof("/usr/sbin/") - 1;
    int targetIdx = -1;
    if (vp && vn_getpath(vp, path, &pathlen) == 0 && UNLIKELY(strncmp(path, "/usr/sbin/", dirLength) == 0)) {
        if (strcmp(path + dirLength, "bluetoothd") == 0)
            targetIdx = 0;
        else if (strcmp(path + dirLength, "BlueTool") == 0)
            targetIdx = 1;
    }

    if (LIKELY(targetIdx < 0)) {
        FunctionCast(patched_cs_validate_page, orig_cs_validate)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);
        return;
    }

    const bool keep = data && tracked && pageScratch && pagesLock;
    const BtlfxVerify::PatchedPage *again = nullptr;
    if (keep) {
        IOLockLock(pagesLock);
        TrackedBinary &tb = tracked[targetIdx];
        const uint32_t vid = vnode_vid(vp);
        if (tb.vnode == vp && tb.vid == vid)
            again = BtlfxVerify::patchedPageAt(tb.pages, static_cast<uint64_t>(page_offset), static_cast<const uint8_t *>(data));
        if (again) {
            memcpy(const_cast<void *>(data), again->original, PAGE_SIZE);
            __atomic_add_fetch(&verifyRevalidations, 1, __ATOMIC_RELAXED);
        }
        memcpy(pageScratch, data, PAGE_SIZE);
    }

    FunctionCast(patched_cs_validate_page, orig_cs_validate)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);

    if (data) {
        if (again) {
            // Restore patched bytes only if revalidation succeeded.
            if (validated_p && *validated_p && !(tainted_p && *tainted_p))
                memcpy(const_cast<void *>(data), again->patched, PAGE_SIZE);
        } else {
            applyBinaryPatches(targetIdx, data, path);
        }
    }

    if (!keep)
        return;

    TrackedBinary &tb = tracked[targetIdx];
    const uint32_t vid = vnode_vid(vp);
    if (tb.vnode != vp || tb.vid != vid) {
        tb.pages.count = 0;
        __atomic_store_n(&tb.vnode, vp, __ATOMIC_RELAXED);
        tb.vid = vid;
    }
    const bool added = BtlfxVerify::recordPatchedPage(tb.pages, static_cast<uint64_t>(page_offset), pageScratch, static_cast<const uint8_t *>(data));
    const bool shouldPublish = added || (again != nullptr);
    IOLockUnlock(pagesLock);

    if (shouldPublish && publishCall)
        thread_call_enter(publishCall);
}


#pragma mark - Patches on start/stop

static void pluginStart() {
    SYSLOG(MODULE_SHORT, "start");
    // There is no point in routing cs_validate_range, because this kext should only be running on Monterey+
    if (getKernelVersion() < KernelVersion::Monterey)
        return;

    const bool noApfs = checkKernelArgument("-btlfxnoapfs");
    if (getKernelVersion() >= KernelVersion::Sonoma) {
        pagesLock = IOLockAlloc();
        tracked = static_cast<TrackedBinary *>(IOMalloc(sizeof(TrackedBinary) * kTargetCount));
        pageScratch = static_cast<uint8_t *>(IOMalloc(PAGE_SIZE));
        if (tracked)
            memset(tracked, 0, sizeof(TrackedBinary) * kTargetCount);
        if (pagesLock && tracked && pageScratch)
            publishCall = thread_call_allocate(publishVerifyStats, nullptr);
        if (!pagesLock || !tracked || !pageScratch || !publishCall) {
            SYSLOG(MODULE_SHORT, "apfs verify: failed to allocate state, rescue disabled");
            if (tracked)
                IOFree(tracked, sizeof(TrackedBinary) * kTargetCount);
            if (pageScratch)
                IOFree(pageScratch, PAGE_SIZE);
            if (pagesLock)
                IOLockFree(pagesLock);
            tracked = nullptr;
            pageScratch = nullptr;
            pagesLock = nullptr;
            publishCall = nullptr;
        }
        apfsHookWanted = (pagesLock != nullptr) && !noApfs;
        int keep = 0;
        keepSymbols = PE_parse_boot_argn("keepsyms", &keep, sizeof(keep)) && keep != 0;
    }

    lilu.onPatcherLoadForce([](void *user, KernelPatcher &patcher) {
        if (apfsHookWanted)
            findApfsVerify();
        if (getKernelVersion() >= KernelVersion::Sonoma) {
            shouldPatchBoardId = checkKernelArgument("-btlfxboardid");
        } else {
            auto boardId = BaseDeviceInfo::get().boardIdentifier;
            auto boardIdSize = strlen(boardId) + 1;
            shouldPatchBoardId = boardIdSize == kBoardIdSize || boardIdSize == kBoardIdSizeLegacy;
            if (shouldPatchBoardId)
                for (size_t i = 0; i < arrsize(boardIdsWithUSBBluetooth); i++)
                    if (strcmp(boardIdsWithUSBBluetooth[i], boardId) == 0) {
                        shouldPatchBoardId = false;
                        break;
                    }
        }
        if ((getKernelVersion() == KernelVersion::Monterey && getKernelMinorVersion() >= 5) || getKernelVersion() > KernelVersion::Monterey)
            // 12.4 Beta 3+, XNU 21.5
            shouldPatchAddress = checkKernelArgument("-btlfxallowanyaddr");
        if (getKernelVersion() <= KernelVersion::Sonoma)
            shouldPatchNvramCheck = checkKernelArgument("-btlfxnvramcheck");
        shouldPatchA2DPCheck = checkKernelArgument("-btlfxa2dpcheck");

        KernelPatcher::RouteRequest csRoute = KernelPatcher::RouteRequest("_cs_validate_page", patched_cs_validate_page, orig_cs_validate);
        if (!patcher.routeMultipleLong(KernelPatcher::KernelID, &csRoute, 1))
            SYSLOG(MODULE_SHORT, "failed to route cs validation pages");
    });

    if (noApfs) {
        SYSLOG(MODULE_SHORT, "-btlfxnoapfs: APFS integrity check hook skipped");
        noteRegistryProp("BlueToolFixupVerifyHook", 2);
    } else if (apfsHookWanted) {
        lilu.onKextLoadForce(&apfsInfo, 1, [](void *, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
            if (index != apfsInfo.loadIndex)
                return;
            mach_vm_address_t from = apfsVerifyAddress;
            if (from && size && (from < address || from - address >= size))
                from = 0;
            if (keepSymbols) {
                const mach_vm_address_t byName = patcher.solveSymbol(index, "_apfs_vnop_verify", address, size);
                patcher.clearError();
                if (from)
                    noteRegistryProp("BlueToolFixupVerifyLookupMatch", byName == from ? 1 : 0);
                if (byName)
                    from = byName;
            }
            uint32_t state = 3;
            if (from) {
                patcher.clearError();
                KernelPatcher::RouteRequest apfsRoute(nullptr, patched_apfs_verify, orig_apfs_verify);
                apfsRoute.from = from;
                const bool ok = patcher.routeMultipleLong(index, &apfsRoute, 1, address, size) &&
                                orig_apfs_verify != 0 &&
                                orig_apfs_verify != static_cast<mach_vm_address_t>(EINVAL);
                if (!ok) {
                    orig_apfs_verify = 0;
                    SYSLOG(MODULE_SHORT, "apfs verify: failed to route _apfs_vnop_verify");
                    patcher.clearError();
                }
                state = ok ? 1 : 0;
            } else {
                SYSLOG(MODULE_SHORT, "apfs verify: skipped (no early address and no keepsyms=1)");
            }
            noteRegistryProp("BlueToolFixupVerifyHook", state);
        });
    }
}

// Boot args.
static const char *bootargOff[] {
    "-btlfxoff"
};
static const char *bootargDebug[] {
    "-btlfxdbg"
};
static const char *bootargBeta[] {
    "-btlfxbeta"
};

// Plugin configuration.
PluginConfiguration ADDPR(config) {
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
    bootargOff,
    arrsize(bootargOff),
    bootargDebug,
    arrsize(bootargDebug),
    bootargBeta,
    arrsize(bootargBeta),
    KernelVersion::Monterey,
    KernelVersion::Tahoe,
    pluginStart
};
