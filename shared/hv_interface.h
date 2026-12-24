/**
 * @file hv_interface.h
 * @brief Combined hypercall interface for both kernel-mode (/hv) and user-mode (/um).
 *
 * Provides inline C/C++ wrappers over HvAsmVmmcall (shared/hv_vmmcall.asm)
 * using the ABI definitions in shared/shared.h.
 */
#pragma once

#include "shared.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Low-level VMMCALL transport implemented in shared/hv_vmmcall.asm.
 *
 * @param Rcx    Encoded HV_HYPERCALL_REQUEST.Value.
 * @param Rdx    Pointer to hypercall parameter struct, or NULL.
 * @param OutRdx Optional pointer to receive output RDX register, or NULL.
 * @return       HV_STATUS_* returned in RAX.
 */
extern UINT32 HvAsmVmmcall(UINT64 Rcx, PVOID Rdx, UINT64* OutRdx);

#ifdef __cplusplus
}
#endif

#ifndef HV_INLINE
#ifdef _MSC_VER
#define HV_INLINE static __forceinline
#else
#define HV_INLINE static inline
#endif
#endif

/**
 * Constructs an encoded HV_HYPERCALL_REQUEST value.
 */
HV_INLINE
HV_HYPERCALL_REQUEST
HvMakeHypercallRequest(
    _In_ HV_HYPERCALL_CODE Code
    )
{
    HV_HYPERCALL_REQUEST Req;
    Req.Value = 0;
    Req.Code  = (UINT32)Code;
    Req.Magic = HV_HYPERCALL_MAGIC;
    return Req;
}

/**
 * Returns a human-readable string for an HV_STATUS_* code.
 */
HV_INLINE
const char*
HvStatusToString(
    _In_ UINT32 Status
    )
{
    switch (Status)
    {
    case HV_STATUS_SUCCESS:           return "HV_STATUS_SUCCESS";
    case HV_STATUS_INVALID_HYPERCALL: return "HV_STATUS_INVALID_HYPERCALL";
    case HV_STATUS_INVALID_PARAMETER: return "HV_STATUS_INVALID_PARAMETER";
    case HV_STATUS_ACCESS_DENIED:     return "HV_STATUS_ACCESS_DENIED";
    case HV_STATUS_NOT_SUPPORTED:     return "HV_STATUS_NOT_SUPPORTED";
    default:                          return "HV_STATUS_UNKNOWN";
    }
}

/**
 * Dispatches any hypercall by code with an optional parameter block and RDX output.
 */
HV_INLINE
UINT32
HvCall(
    _In_      HV_HYPERCALL_CODE Code,
    _Inout_opt_ PVOID           Param,
    _Out_opt_ UINT64*           OutRdx
    )
{
    HV_HYPERCALL_REQUEST Req = HvMakeHypercallRequest(Code);
    return HvAsmVmmcall(Req.Value, Param, OutRdx);
}

/**
 * HvCallPing (0x0001)
 * Verifies hypervisor presence; first call triggers deferred driver image hiding.
 */
HV_INLINE
UINT32
HvPing(
    VOID
    )
{
    return HvCall(HvCallPing, NULL, NULL);
}

/**
 * HvCallDevirtualize (0x0002)
 * Devirtualizes the calling logical processor.
 */
HV_INLINE
UINT32
HvDevirtualize(
    VOID
    )
{
    return HvCall(HvCallDevirtualize, NULL, NULL);
}

/**
 * HvCallReadVirtualMemory (0x0003)
 * Copies Size bytes from SourceAddress (in TargetCr3) into caller's DestAddress.
 */
HV_INLINE
UINT32
HvReadVirtualMemory(
    _In_      UINT64  TargetCr3,
    _In_      UINT64  SourceAddress,
    _Out_     PVOID   DestAddress,
    _In_      UINT64  Size,
    _Out_opt_ UINT64* OutBytesTransferred
    )
{
    HV_RW_MEMORY_REQUEST Req;
    UINT32 Status;

    Req.TargetCr3     = TargetCr3;
    Req.SourceAddress = SourceAddress;
    Req.DestAddress   = (UINT64)(ULONG_PTR)DestAddress;
    Req.Size          = Size;

    Status = HvCall(HvCallReadVirtualMemory, &Req, NULL);
    if (OutBytesTransferred != NULL)
    {
        *OutBytesTransferred = Req.Size;
    }
    return Status;
}

/**
 * HvCallWriteVirtualMemory (0x0004)
 * Copies Size bytes from caller's SourceAddress into DestAddress (in TargetCr3).
 */
HV_INLINE
UINT32
HvWriteVirtualMemory(
    _In_      UINT64  TargetCr3,
    _In_      PVOID   SourceAddress,
    _In_      UINT64  DestAddress,
    _In_      UINT64  Size,
    _Out_opt_ UINT64* OutBytesTransferred
    )
{
    HV_RW_MEMORY_REQUEST Req;
    UINT32 Status;

    Req.TargetCr3     = TargetCr3;
    Req.SourceAddress = (UINT64)(ULONG_PTR)SourceAddress;
    Req.DestAddress   = DestAddress;
    Req.Size          = Size;

    Status = HvCall(HvCallWriteVirtualMemory, &Req, NULL);
    if (OutBytesTransferred != NULL)
    {
        *OutBytesTransferred = Req.Size;
    }
    return Status;
}

/**
 * HvCallGetEprocess (0x0005)
 * Resolves a PID to its kernel EPROCESS pointer.
 */
HV_INLINE
UINT32
HvGetEprocess(
    _In_  UINT32  ProcessId,
    _Out_ UINT64* OutEprocess
    )
{
    HV_GET_EPROCESS_REQUEST Req;
    UINT32 Status;

    Req.ProcessId = ProcessId;
    Req._Pad      = 0;
    Req.Eprocess  = 0;

    Status = HvCall(HvCallGetEprocess, &Req, NULL);
    if (OutEprocess != NULL)
    {
        *OutEprocess = Req.Eprocess;
    }
    return Status;
}

/**
 * HvCallGetCr3 (0x0006)
 * Resolves an EPROCESS pointer to its DirectoryTableBase (CR3).
 */
HV_INLINE
UINT32
HvGetCr3(
    _In_  UINT64  Eprocess,
    _Out_ UINT64* OutCr3
    )
{
    HV_GET_CR3_REQUEST Req;
    UINT32 Status;

    Req.Eprocess = Eprocess;
    Req.Cr3      = 0;

    Status = HvCall(HvCallGetCr3, &Req, NULL);
    if (OutCr3 != NULL)
    {
        *OutCr3 = Req.Cr3;
    }
    return Status;
}

/**
 * HvCallInstallNptHook (0x0007)
 * Installs a page-level NPT shadow hook at TargetAddress in TargetCr3.
 */
HV_INLINE
UINT32
HvInstallNptHook(
    _In_     UINT64      TargetCr3,
    _In_     UINT64      TargetAddress,
    _In_opt_ const VOID* PatchBuffer,
    _In_     UINT32      PatchLength,
    _In_     UINT32      PatchOffset
    )
{
    HV_NPT_HOOK_REQUEST Req;

    Req.TargetCr3     = TargetCr3;
    Req.TargetAddress = TargetAddress;
    Req.PatchBuffer   = (UINT64)(ULONG_PTR)PatchBuffer;
    Req.PatchLength   = PatchLength;
    Req.PatchOffset   = PatchOffset;

    return HvCall(HvCallInstallNptHook, &Req, NULL);
}

/**
 * HvCallRemoveNptHook (0x0008)
 * Removes an NPT hook from TargetAddress in TargetCr3.
 */
HV_INLINE
UINT32
HvRemoveNptHook(
    _In_ UINT64 TargetCr3,
    _In_ UINT64 TargetAddress
    )
{
    HV_NPT_UNHOOK_REQUEST Req;

    Req.TargetCr3     = TargetCr3;
    Req.TargetAddress = TargetAddress;

    return HvCall(HvCallRemoveNptHook, &Req, NULL);
}

/**
 * HvCallHideMemory (0x0009)
 * Hides a guest virtual memory range from reads while preserving execution.
 */
HV_INLINE
UINT32
HvHideMemory(
    _In_      UINT64  BaseAddress,
    _In_      UINT64  Size,
    _Out_opt_ UINT32* OutPagesHidden
    )
{
    HV_HIDE_MEMORY_REQUEST Req;
    UINT32 Status;

    Req.BaseAddress = BaseAddress;
    Req.Size        = Size;
    Req.PagesHidden = 0;
    Req._Pad        = 0;

    Status = HvCall(HvCallHideMemory, &Req, NULL);
    if (OutPagesHidden != NULL)
    {
        *OutPagesHidden = Req.PagesHidden;
    }
    return Status;
}

/**
 * HvCallHideProcessMemory (0x000A)
 * Hides a process virtual memory range via TargetCr3 guest page table walk.
 */
HV_INLINE
UINT32
HvHideProcessMemory(
    _In_      UINT64  TargetCr3,
    _In_      UINT64  VirtualBase,
    _In_      UINT64  VirtualSize,
    _Out_opt_ UINT32* OutPagesHidden
    )
{
    HV_HIDE_PROCESS_MEMORY_REQUEST Req;
    UINT32 Status;

    Req.TargetCr3   = TargetCr3;
    Req.VirtualBase = VirtualBase;
    Req.VirtualSize = VirtualSize;
    Req.PagesHidden = 0;
    Req._Pad        = 0;

    Status = HvCall(HvCallHideProcessMemory, &Req, NULL);
    if (OutPagesHidden != NULL)
    {
        *OutPagesHidden = Req.PagesHidden;
    }
    return Status;
}

/**
 * HvCallHideHypervisor (0x000B)
 * Hides hypervisor allocations in NPT and returns the number of hidden pages.
 */
HV_INLINE
UINT32
HvHideHypervisor(
    _Out_opt_ UINT32* OutPagesHidden
    )
{
    UINT64 RdxOut = 0;
    UINT32 Status = HvCall(HvCallHideHypervisor, NULL, &RdxOut);
    if (OutPagesHidden != NULL)
    {
        *OutPagesHidden = (UINT32)RdxOut;
    }
    return Status;
}

/**
 * HvCallUnload (0x000C)
 * Devirtualizes the calling logical processor and clears HV state when all
 * cores have exited virtualization.
 */
HV_INLINE
UINT32
HvUnload(
    VOID
    )
{
    return HvCall(HvCallUnload, NULL, NULL);
}
