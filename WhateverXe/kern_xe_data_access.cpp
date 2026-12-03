// Copyright (c) 2026 b00t0x. BSD-3-Clause.
#include "kern_xe_data_access.hpp"
#include "kern_xe_data_policy.hpp"
#include <Headers/kern_api.hpp>
#include <Headers/kern_file.hpp>
#include <Headers/kern_user.hpp>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IOLib.h>
#include <libkern/OSAtomic.h>

namespace {
const char *paths[] {"/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox"};
KernelPatcher::KextInfo sandbox {"com.apple.security.sandbox", paths, arrsize(paths), {true}, {},
    KernelPatcher::KextInfo::Unloaded};
void *(*currentProcess)();
void *(*executableVnode)(void *);
void *(*fileVnode)(void *);
int (*getPath)(void *, char *, int *);
int (*putVnode)(void *);
const char *(*signingIdentity)(void *);
int (*platformBinary)(void *);
int (*signatureValid)(void *);
using Open = int (*)(void *, void *, void *, int);
using Map = int (*)(void *, void *, void *, int, int, uint64_t, int *);
Open originalOpen;
Map originalMap;
bool enabled, ready;
volatile SInt32 readGrants, mapGrants;

bool knownOS() {
    const auto v = getKernelVersion();
    return v >= KernelVersion::BigSur && v <= KernelVersion::Tahoe;
}
bool allowed(void *vnode, bool executable) {
    if (!ready || !vnode) return false;
    char path[1024];
    int length = sizeof(path);
    // vn_getpath does not enter the filesystem; never reopen a path in a MAC hook.
    if (getPath(vnode, path, &length)) return false;
    const auto client = XeDataPolicy::clientForFile(path, executable);
    if (client == XeDataPolicy::Client::None) return false;
    auto process = currentProcess();
    if (!process) return false;
    if (client == XeDataPolicy::Client::WebKitGPU) {
        // Current process lifetime covers these kernel queries; do not cache by
        // PID/path (exec and PID reuse would invalidate such a cache).
        return signingIdentity && platformBinary && signatureValid &&
            XeDataPolicy::webKitGPU(signingIdentity(process),
                platformBinary(process) != 0, signatureValid(process) != 0);
    }
    // The native compiler exception is only needed on Sonoma and later.
    if (getKernelVersion() < KernelVersion::Sonoma) return false;
    auto image = executableVnode(process);
    if (!image) return false;
    length = sizeof(path);
    const auto error = getPath(image, path, &length);
    putVnode(image); // proc_getexecutablevnode returns an iocount.
    return !error && XeDataPolicy::service(path, client);
}
int checkOpen(void *cred, void *vnode, void *label, int mode) {
    const int result = originalOpen(cred, vnode, label, mode);
    if (result == 1 && XeDataPolicy::readOnly(mode) && allowed(vnode, false)) {
        if (OSIncrementAtomic(&readGrants) < 4) SYSLOG("wex", "GPU Data read admitted");
        return 0;
    }
    return result;
}
int checkMap(void *cred, void *file, void *label, int prot, int flags, uint64_t offset, int *maxprot) {
    const int result = originalMap(cred, file, label, prot, flags, offset, maxprot);
    if (result == 1 && XeDataPolicy::executeOnly(prot, flags) && allowed(fileVnode(file), true)) {
        if (OSIncrementAtomic(&mapGrants) < 4) SYSLOG("wex", "GPU Data executable map admitted");
        return 0;
    }
    return result; // Preserve maxprot and every other MAC policy, including AMFI.
}

mach_vm_address_t orgCsValidatePage {};
int (*fpGetPath)(void *, char *, int *) {};
volatile SInt32 fpPatchedCount {};

void wrapCsValidatePage(struct vnode *vp, memory_object_t pager, memory_object_offset_t page_offset,
    const void *data, int *validated_p, int *tainted_p, int *nx_p) {
    FunctionCast(wrapCsValidatePage, orgCsValidatePage)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);
    if (!vp || !data || !fpGetPath) return;
    char path[1024];
    int pathlen = sizeof(path);
    if (fpGetPath(vp, path, &pathlen) != 0 || !UserPatcher::matchSharedCachePath(path)) return;
    static const uint8_t find[18] {
        'b', 'o', 'a', 'r', 'd', '-', 'i', 'd', 0, 'h', 'w', '.', 'm', 'o', 'd', 'e', 'l', 0
    };
    static const uint8_t repl[18] {
        'h', 'w', 'g', 'v', 'a', '-', 'i', 'd', 0, 'h', 'w', '.', 'm', 'o', 'd', 'e', 'l', 0
    };
    if (UNLIKELY(KernelPatcher::findAndReplace(const_cast<void *>(data), PAGE_SIZE, find, sizeof(find), repl, sizeof(repl)))) {
        if (OSIncrementAtomic(&fpPatchedCount) < 4) SYSLOG("wex", "FairPlay soft KE: patched board-id -> hwgva-id");
    }
}

void setupSoftFairPlay(KernelPatcher &p) {
    fpGetPath = reinterpret_cast<decltype(fpGetPath)>(p.solveSymbol(KernelPatcher::KernelID, "_vn_getpath"));
    p.clearError();
    bool routed = false;
    if (fpGetPath) {
        KernelPatcher::RouteRequest csRoute("_cs_validate_page", wrapCsValidatePage, orgCsValidatePage);
        routed = p.routeMultipleLong(KernelPatcher::KernelID, &csRoute, 1);
        p.clearError();
    }
    bool propSet = false;
    if (auto *entry = IORegistryEntry::fromPath("/", gIODTPlane)) {
        static char kSoftGvaId[] = "Mac-0000000000000000";
        propSet = entry->setProperty("hwgva-id", kSoftGvaId, static_cast<uint32_t>(sizeof(kSoftGvaId)));
        entry->release();
    }
    const bool fpSoftActive = routed && propSet;
    IORegistryEntry::getRegistryRoot()->setProperty("WhateverXeSoftFairPlay", fpSoftActive);
    SYSLOG("wex", "FairPlay soft KE active=%d (routed=%d prop=%d)", fpSoftActive, routed, propSet);
}

struct PalEfiRegisters {
    uint64_t rcx;
    uint64_t rdx;
    uint64_t r8;
    uint64_t r9;
    uint64_t rax;
};

using PalEfiCall64 = kern_return_t (*)(uint64_t, PalEfiRegisters *, void *, size_t, uint64_t *);

mach_vm_address_t orgHaltAllCpus {};
mach_vm_address_t orgPEHaltRestartInternal {};
void **efiRuntimeServicesPtr {};
PalEfiCall64 palEfiCall64 {};
bool rebootPreferEfi {};

inline void outbPort(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

void triggerHardwareReboot() {
    if (rebootPreferEfi && efiRuntimeServicesPtr && palEfiCall64) {
        auto *rt = static_cast<const uint8_t *>(*efiRuntimeServicesPtr);
        if (rt) {
            uint64_t sig = 0, resetFn = 0;
            memcpy(&sig, rt, sizeof(sig));
            memcpy(&resetFn, rt + 0x68, sizeof(resetFn));
            if (sig == 0x56524553544E5552ULL && resetFn) {
                PalEfiRegisters reg {};
                uint64_t stack[4] {};
                uint64_t status = 0;
                // EfiResetCold = 0, EFI_SUCCESS = 0, DataSize = 0, ResetData = NULL
                palEfiCall64(resetFn, &reg, stack, sizeof(stack), &status);
            }
        }
    }
    // Fallback / -wex-reboot-cf9: Intel PCH 0xCF9 full reset (0x0A -> 0x0E), then hard reset (0x06), then KBC (0x64 -> 0xFE)
    outbPort(0xCF9, 0x0A);
    IODelay(10000);
    outbPort(0xCF9, 0x0E);
    IODelay(500000);
    outbPort(0xCF9, 0x02);
    IODelay(10000);
    outbPort(0xCF9, 0x06);
    IODelay(500000);
    outbPort(0x64, 0xFE);
    IODelay(500000);
}

void wrapHaltAllCpus(int reboot) {
    if (reboot != 0) triggerHardwareReboot();
    FunctionCast(wrapHaltAllCpus, orgHaltAllCpus)(reboot);
}

int wrapPEHaltRestartInternal(unsigned int type, uint32_t details) {
    // kPERestartCPU == 1 (IOPlatformExpert.h)
    if (type == 1) triggerHardwareReboot();
    return FunctionCast(wrapPEHaltRestartInternal, orgPEHaltRestartInternal)(type, details);
}

void setupRebootFix(KernelPatcher &p, bool preferEfi) {
    rebootPreferEfi = preferEfi;
    efiRuntimeServicesPtr = reinterpret_cast<void **>(p.solveSymbol(KernelPatcher::KernelID, "_gPEEFIRuntimeServices"));
    p.clearError();
    palEfiCall64 = reinterpret_cast<PalEfiCall64>(p.solveSymbol(KernelPatcher::KernelID, "_pal_efi_call_in_64bit_mode"));
    p.clearError();

    KernelPatcher::RouteRequest haltRoute("_halt_all_cpus", wrapHaltAllCpus, orgHaltAllCpus);
    const bool haltRouted = p.routeMultipleLong(KernelPatcher::KernelID, &haltRoute, 1);
    p.clearError();

    bool peRouted = false;
    if (!haltRouted) {
        KernelPatcher::RouteRequest peRoute("_PEHaltRestartInternal", wrapPEHaltRestartInternal, orgPEHaltRestartInternal);
        peRouted = p.routeMultipleLong(KernelPatcher::KernelID, &peRoute, 1);
        p.clearError();
    }

    bool efiReady = false;
    if (efiRuntimeServicesPtr && *efiRuntimeServicesPtr && palEfiCall64) {
        uint64_t sig = 0, resetFn = 0;
        const auto *rt = static_cast<const uint8_t *>(*efiRuntimeServicesPtr);
        memcpy(&sig, rt, sizeof(sig));
        memcpy(&resetFn, rt + 0x68, sizeof(resetFn));
        efiReady = (sig == 0x56524553544E5552ULL && resetFn != 0);
    }

    const uint32_t mode = preferEfi ? (efiReady ? 1 : 3) : 2;
    const uint32_t state = haltRouted ? (10 + mode) : (peRouted ? (20 + mode) : 0);
    IORegistryEntry::getRegistryRoot()->setProperty("WhateverXeRebootFix", state, 32);
    SYSLOG("wex", "Reboot fix state=%u (halt=%d pe=%d preferEfi=%d efiReady=%d)", state, haltRouted, peRouted, preferEfi, efiReady);
}
}

void XeDataAccess::init() {
    if (knownOS()) lilu.onKextLoadForce(&sandbox);
    if ((lilu.getRunMode() & LiluAPI::RunningNormal) && checkKernelArgument("-wex-fp-soft")) {
        lilu.onPatcherLoadForce([](void *, KernelPatcher &p) {
            setupSoftFairPlay(p);
        }, nullptr);
    }
    const bool rebootEfi = checkKernelArgument("-wex-reboot-efi");
    const bool rebootCf9 = checkKernelArgument("-wex-reboot-cf9");
    if ((lilu.getRunMode() & LiluAPI::RunningNormal) && (rebootEfi || rebootCf9)) {
        lilu.onPatcherLoadForce([](void *user, KernelPatcher &p) {
            setupRebootFix(p, user != nullptr);
        }, rebootEfi ? reinterpret_cast<void *>(1) : nullptr);
    }
}
KernelPatcher::KextInfo &XeDataAccess::dependency() { return sandbox; }
void XeDataAccess::processKernel(KernelPatcher &p) {
    if (!knownOS()) return;
    currentProcess = reinterpret_cast<decltype(currentProcess)>(p.solveSymbol(KernelPatcher::KernelID, "_current_proc"));
    p.clearError();
    executableVnode = reinterpret_cast<decltype(executableVnode)>(p.solveSymbol(KernelPatcher::KernelID, "_proc_getexecutablevnode"));
    p.clearError();
    fileVnode = reinterpret_cast<decltype(fileVnode)>(p.solveSymbol(KernelPatcher::KernelID, "_fg_get_vnode"));
    p.clearError();
    getPath = reinterpret_cast<decltype(getPath)>(p.solveSymbol(KernelPatcher::KernelID, "_vn_getpath"));
    p.clearError();
    putVnode = reinterpret_cast<decltype(putVnode)>(p.solveSymbol(KernelPatcher::KernelID, "_vnode_put"));
    p.clearError();
    signingIdentity = reinterpret_cast<decltype(signingIdentity)>(p.solveSymbol(KernelPatcher::KernelID, "_csproc_get_identity"));
    p.clearError();
    platformBinary = reinterpret_cast<decltype(platformBinary)>(p.solveSymbol(KernelPatcher::KernelID, "_csproc_get_platform_binary"));
    p.clearError();
    signatureValid = reinterpret_cast<decltype(signatureValid)>(p.solveSymbol(KernelPatcher::KernelID, "_cs_valid"));
    p.clearError();
    IORegistryEntry::getRegistryRoot()->setProperty("WhateverXeWebKitIdentitySymbols",
        signingIdentity && platformBinary && signatureValid);
    enabled = currentProcess && executableVnode && fileVnode && getPath && putVnode;
    IORegistryEntry::getRegistryRoot()->setProperty("WhateverXeDataAccessSymbols", enabled);
}
bool XeDataAccess::processKext(KernelPatcher &p, size_t index, mach_vm_address_t address, size_t size) {
    if (index != sandbox.loadIndex) return false;
    if (!enabled) return true;
    const auto open = p.solveSymbol<mach_vm_address_t>(index, "_hook_vnode_check_open", address, size);
    p.clearError();
    const auto map = p.solveSymbol<mach_vm_address_t>(index, "_hook_file_check_mmap", address, size);
    p.clearError();
    // Both native prologues are position independent through a long-jump span.
    // Do not let Lilu relocate a CALL/RIP-relative instruction into a trampoline.
    const uint8_t openPrefix[] {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x81,0xec};
    const uint8_t mapPrefix[] {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x81,0xec};
    const bool known = size >= 32 && open >= address && map >= address &&
        open-address <= size-32 && map-address <= size-32 &&
        !memcmp(reinterpret_cast<void *>(open), openPrefix, sizeof(openPrefix)) &&
        !memcmp(reinterpret_cast<void *>(map), mapPrefix, sizeof(mapPrefix));
    if (known) {
        KernelPatcher::RouteRequest routes[] {
            {"_hook_vnode_check_open", checkOpen, originalOpen},
            {"_hook_file_check_mmap", checkMap, originalMap}
        };
        ready = p.routeMultiple(index, routes, arrsize(routes), address, size);
        p.clearError();
    }
    IORegistryEntry::getRegistryRoot()->setProperty("WhateverXeDataAccess", ready);
    SYSLOG("wex", "GPU Data access ready=%d", ready);
    return true;
}
