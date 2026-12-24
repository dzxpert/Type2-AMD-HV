/**
 * @file main.c
 * @brief Usermode test suite exercising the shared hypercall interface (/shared)
 *        against the Type-2 AMD SVM hypervisor (/hv).
 */

#include "shared/hv_interface.h"

#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct _TEST_STATS {
    UINT32 Passed;
    UINT32 Failed;
    UINT32 Skipped;
} TEST_STATS;

static TEST_STATS g_Stats = { 0, 0, 0 };

#define LOG_PASS(name, ...) \
    do { \
        g_Stats.Passed++; \
        printf("[PASS] %-28s ", (name)); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } while (0)

#define LOG_FAIL(name, ...) \
    do { \
        g_Stats.Failed++; \
        printf("[FAIL] %-28s ", (name)); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } while (0)

#define LOG_SKIP(name, ...) \
    do { \
        g_Stats.Skipped++; \
        printf("[SKIP] %-28s ", (name)); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } while (0)

typedef UINT32 (*PFN_STUB)(VOID);

static
BOOL
SafeVmmcall(
    _In_      UINT64  Rcx,
    _Inout_opt_ PVOID Rdx,
    _Out_opt_ UINT64* OutRdx,
    _Out_     UINT32* OutStatus,
    _Out_     DWORD*  OutExceptionCode
    )
{
    UINT32 Status = 0;
    DWORD Exception = 0;
    BOOL Completed = FALSE;

    __try
    {
        Status = HvAsmVmmcall(Rcx, Rdx, OutRdx);
        Completed = TRUE;
    }
    __except (Exception = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER)
    {
        Completed = FALSE;
    }

    *OutStatus = Status;
    *OutExceptionCode = Exception;
    return Completed;
}

static
VOID
TestSharedAbiLayout(
    VOID
    )
{
    HV_HYPERCALL_REQUEST Req = HvMakeHypercallRequest(HvCallInstallNptHook);
    UINT64 Expected = ((UINT64)HV_HYPERCALL_MAGIC << 32) | (UINT64)HvCallInstallNptHook;

    if (sizeof(HV_HYPERCALL_REQUEST) != 8 ||
        Req.Magic != HV_HYPERCALL_MAGIC ||
        Req.Code != (UINT32)HvCallInstallNptHook ||
        Req.Value != Expected)
    {
        LOG_FAIL("SharedAbi.RequestEncoding",
                 "Value=0x%016llX Expected=0x%016llX", Req.Value, Expected);
        return;
    }

    if (sizeof(HV_GET_EPROCESS_REQUEST) != 16 ||
        sizeof(HV_GET_CR3_REQUEST) != 16 ||
        sizeof(HV_RW_MEMORY_REQUEST) != 32 ||
        sizeof(HV_NPT_HOOK_REQUEST) != 32 ||
        sizeof(HV_NPT_UNHOOK_REQUEST) != 16 ||
        sizeof(HV_HIDE_MEMORY_REQUEST) != 24 ||
        sizeof(HV_HIDE_PROCESS_MEMORY_REQUEST) != 32)
    {
        LOG_FAIL("SharedAbi.StructSizes", "Unexpected ABI struct size");
        return;
    }

    if (strcmp(HvStatusToString(HV_STATUS_SUCCESS), "HV_STATUS_SUCCESS") != 0 ||
        strcmp(HvStatusToString(HV_STATUS_INVALID_PARAMETER), "HV_STATUS_INVALID_PARAMETER") != 0)
    {
        LOG_FAIL("SharedAbi.StatusString", "Unexpected status string mapping");
        return;
    }

    LOG_PASS("SharedAbi.Layout", "All shared struct sizes and bit-packing verified");
}

typedef struct _ENV_INFO {
    char CpuVendor[13];
    char HvVendor[13];
    BOOL HvPresent;
    BOOL SvmSupported;
    BOOL NptSupported;
    BOOL NripSaveSupported;
} ENV_INFO;

static
VOID
QueryEnvironmentInfo(
    _Out_ ENV_INFO* Info
    )
{
    int CpuInfo[4] = { 0 };
    UINT32 MaxExtLeaf = 0;

    memset(Info, 0, sizeof(*Info));

    __cpuid(CpuInfo, 0);
    memcpy(Info->CpuVendor + 0, &CpuInfo[1], 4);
    memcpy(Info->CpuVendor + 4, &CpuInfo[3], 4);
    memcpy(Info->CpuVendor + 8, &CpuInfo[2], 4);
    Info->CpuVendor[12] = '\0';

    __cpuid(CpuInfo, 1);
    Info->HvPresent = ((CpuInfo[2] & (1 << 31)) != 0);

    if (Info->HvPresent)
    {
        __cpuid(CpuInfo, 0x40000000);
        memcpy(Info->HvVendor + 0, &CpuInfo[1], 4);
        memcpy(Info->HvVendor + 4, &CpuInfo[2], 4);
        memcpy(Info->HvVendor + 8, &CpuInfo[3], 4);
        Info->HvVendor[12] = '\0';
    }

    __cpuid(CpuInfo, (int)0x80000000U);
    MaxExtLeaf = (UINT32)CpuInfo[0];

    if (MaxExtLeaf >= 0x80000001U)
    {
        __cpuid(CpuInfo, (int)0x80000001U);
        Info->SvmSupported = ((CpuInfo[2] & (1 << 2)) != 0);
    }

    if (MaxExtLeaf >= 0x8000000AU)
    {
        __cpuid(CpuInfo, (int)0x8000000AU);
        Info->NptSupported      = ((CpuInfo[3] & (1 << 0)) != 0);
        Info->NripSaveSupported = ((CpuInfo[3] & (1 << 3)) != 0);
    }
}

static
BOOL
TestPingAndProbe(
    _In_ const ENV_INFO* Env
    )
{
    HV_HYPERCALL_REQUEST Req = HvMakeHypercallRequest(HvCallPing);
    UINT32 Status = 0;
    DWORD Exc = 0;

    if (!SafeVmmcall(Req.Value, NULL, NULL, &Status, &Exc))
    {
        LOG_SKIP("HvCallPing",
                 "VMMCALL raised exception 0x%08lX (hypervisor not active)", Exc);
        return FALSE;
    }

    if (Status == 0xFFFFFFFFU)
    {
        if (Env->HvPresent)
        {
            LOG_SKIP("HvCallPing",
                     "VMMCALL returned 0xFFFFFFFF from hypervisor '%s' (Type2-AMD-HV not active on this CPU)",
                     Env->HvVendor[0] ? Env->HvVendor : "unknown");
        }
        else
        {
            LOG_FAIL("HvCallPing", "Returned 0xFFFFFFFF (unexpected non-HV response)");
        }
        return FALSE;
    }

    if (Status != HV_STATUS_SUCCESS)
    {
        LOG_FAIL("HvCallPing", "Returned %s (0x%08X)", HvStatusToString(Status), Status);
        return FALSE;
    }

    LOG_PASS("HvCallPing", "Hypervisor responded with %s", HvStatusToString(Status));
    return TRUE;
}

static
VOID
TestInvalidMagicUd(
    VOID
    )
{
    UINT64 BadRcx = (0xDEADBEEFULL << 32) | (UINT32)HvCallPing;
    UINT32 Status = 0;
    DWORD Exc = 0;

    if (SafeVmmcall(BadRcx, NULL, NULL, &Status, &Exc))
    {
        LOG_FAIL("InvalidMagic.#UD", "Expected #UD exception, got Status=0x%08X", Status);
        return;
    }

    if (Exc != EXCEPTION_ILLEGAL_INSTRUCTION)
    {
        LOG_FAIL("InvalidMagic.#UD", "Expected 0x%08lX, got 0x%08lX",
                 (DWORD)EXCEPTION_ILLEGAL_INSTRUCTION, Exc);
        return;
    }

    LOG_PASS("InvalidMagic.#UD", "Bad magic properly injected #UD (0x%08lX)", Exc);
}

static
VOID
TestGetEprocessAndCr3(
    _Out_ UINT64* OutSelfCr3,
    _Out_ UINT64* OutSystemCr3
    )
{
    UINT64 SelfEproc = 0;
    UINT64 SysEproc = 0;
    UINT64 SelfCr3 = 0;
    UINT64 SysCr3 = 0;
    UINT64 BadOut = 0;
    UINT32 Status;
    BOOL EprocOk = TRUE;

    *OutSelfCr3 = 0;
    *OutSystemCr3 = 0;

    /* Negative check: PID 0 must fail */
    Status = HvGetEprocess(0, &BadOut);
    if (Status != HV_STATUS_INVALID_PARAMETER)
    {
        LOG_FAIL("HvCallGetEprocess(0)", "Expected INVALID_PARAMETER, got %s",
                 HvStatusToString(Status));
        EprocOk = FALSE;
    }

    Status = HvGetEprocess(GetCurrentProcessId(), &SelfEproc);
    if (Status != HV_STATUS_SUCCESS || SelfEproc < 0xFFFF800000000000ULL)
    {
        LOG_FAIL("HvCallGetEprocess(self)", "Status=%s Eprocess=0x%016llX",
                 HvStatusToString(Status), SelfEproc);
        EprocOk = FALSE;
    }

    Status = HvGetEprocess(4, &SysEproc);
    if (Status != HV_STATUS_SUCCESS || SysEproc < 0xFFFF800000000000ULL)
    {
        LOG_FAIL("HvCallGetEprocess(System)", "Status=%s Eprocess=0x%016llX",
                 HvStatusToString(Status), SysEproc);
        EprocOk = FALSE;
    }

    if (EprocOk)
    {
        LOG_PASS("HvCallGetEprocess", "Self=0x%016llX System=0x%016llX", SelfEproc, SysEproc);
    }

    /* Negative check: EPROCESS 0 must fail */
    Status = HvGetCr3(0, &BadOut);
    if (Status != HV_STATUS_INVALID_PARAMETER)
    {
        LOG_FAIL("HvCallGetCr3(0)", "Expected INVALID_PARAMETER, got %s",
                 HvStatusToString(Status));
        return;
    }

    if (SelfEproc != 0)
    {
        Status = HvGetCr3(SelfEproc, &SelfCr3);
        if (Status != HV_STATUS_SUCCESS || (SelfCr3 & ~0xFFFULL) == 0)
        {
            LOG_FAIL("HvCallGetCr3(self)", "Status=%s Cr3=0x%016llX",
                     HvStatusToString(Status), SelfCr3);
            return;
        }
        *OutSelfCr3 = SelfCr3;
    }

    if (SysEproc != 0)
    {
        Status = HvGetCr3(SysEproc, &SysCr3);
        if (Status != HV_STATUS_SUCCESS || (SysCr3 & ~0xFFFULL) == 0)
        {
            LOG_FAIL("HvCallGetCr3(System)", "Status=%s Cr3=0x%016llX",
                     HvStatusToString(Status), SysCr3);
            return;
        }
        *OutSystemCr3 = SysCr3;
    }

    if (SelfCr3 != 0 && SysCr3 != 0)
    {
        LOG_PASS("HvCallGetCr3", "SelfCR3=0x%016llX SystemCR3=0x%016llX", SelfCr3, SysCr3);
    }
}

static
VOID
TestReadWriteVirtualMemory(
    _In_ UINT64 SelfCr3
    )
{
    UINT8 SrcBuf[128];
    UINT8 ReadBuf[128];
    UINT8 WriteTarget[128];
    UINT64 BytesDone = 0;
    UINT32 Status;
    SIZE_T i;

    if (SelfCr3 == 0)
    {
        LOG_SKIP("HvCallRead/WriteVM", "SelfCr3 unavailable");
        return;
    }

    for (i = 0; i < sizeof(SrcBuf); i++)
    {
        SrcBuf[i] = (UINT8)((i * 7 + 0x3A) & 0xFF);
    }
    memset(ReadBuf, 0, sizeof(ReadBuf));
    memset(WriteTarget, 0, sizeof(WriteTarget));

    /* Negative check: NULL parameter pointer */
    Status = HvCall(HvCallReadVirtualMemory, NULL, NULL);
    if (Status != HV_STATUS_INVALID_PARAMETER)
    {
        LOG_FAIL("HvCallReadVM(NULL)", "Expected INVALID_PARAMETER, got %s",
                 HvStatusToString(Status));
    }
    else
    {
        Status = HvReadVirtualMemory(
            SelfCr3,
            (UINT64)(ULONG_PTR)SrcBuf,
            ReadBuf,
            sizeof(SrcBuf),
            &BytesDone);

        if (Status == HV_STATUS_SUCCESS &&
            BytesDone == sizeof(SrcBuf) &&
            memcmp(SrcBuf, ReadBuf, sizeof(SrcBuf)) == 0)
        {
            LOG_PASS("HvCallReadVirtualMemory", "Copied %llu bytes accurately", BytesDone);
        }
        else
        {
            LOG_FAIL("HvCallReadVirtualMemory", "Status=%s Bytes=%llu",
                     HvStatusToString(Status), BytesDone);
        }
    }

    BytesDone = 0;
    Status = HvWriteVirtualMemory(
        SelfCr3,
        SrcBuf,
        (UINT64)(ULONG_PTR)WriteTarget,
        sizeof(SrcBuf),
        &BytesDone);

    if (Status == HV_STATUS_SUCCESS &&
        BytesDone == sizeof(SrcBuf) &&
        memcmp(SrcBuf, WriteTarget, sizeof(SrcBuf)) == 0)
    {
        LOG_PASS("HvCallWriteVirtualMemory", "Wrote %llu bytes accurately", BytesDone);
    }
    else
    {
        LOG_FAIL("HvCallWriteVirtualMemory", "Status=%s Bytes=%llu",
                 HvStatusToString(Status), BytesDone);
    }
}

static
VOID
TestNptHookAndUnhook(
    _In_ UINT64 SelfCr3
    )
{
    /* mov eax, 0x11111111; ret */
    static const UINT8 OrigStub[6]  = { 0xB8, 0x11, 0x11, 0x11, 0x11, 0xC3 };
    /* mov eax, 0x22222222; ret */
    static const UINT8 PatchStub[6] = { 0xB8, 0x22, 0x22, 0x22, 0x22, 0xC3 };

    UINT8 LocalPatch[6];
    UINT8* Page = NULL;
    PFN_STUB Fn = NULL;
    UINT32 Status;
    UINT32 ExecResult;
    UINT32 ReadImm;

    memcpy(LocalPatch, PatchStub, sizeof(LocalPatch));

    if (SelfCr3 == 0)
    {
        LOG_SKIP("HvCallNptHook", "SelfCr3 unavailable");
        return;
    }

    Page = (UINT8*)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (Page == NULL)
    {
        LOG_FAIL("HvCallNptHook", "VirtualAlloc failed (%lu)", GetLastError());
        return;
    }

    memcpy(Page, OrigStub, sizeof(OrigStub));
    Fn = (PFN_STUB)(PVOID)Page;

    if (Fn() != 0x11111111U)
    {
        LOG_FAIL("HvCallNptHook(Pre)", "Baseline stub call failed");
        VirtualFree(Page, 0, MEM_RELEASE);
        return;
    }

    Status = HvInstallNptHook(
        SelfCr3,
        (UINT64)(ULONG_PTR)Page,
        LocalPatch,
        sizeof(LocalPatch),
        0);

    if (Status != HV_STATUS_SUCCESS)
    {
        LOG_FAIL("HvCallInstallNptHook", "Status=%s", HvStatusToString(Status));
        VirtualFree(Page, 0, MEM_RELEASE);
        return;
    }

    ExecResult = Fn();
    ReadImm = *(volatile UINT32*)(Page + 1);

    if (ExecResult == 0x22222222U && ReadImm == 0x11111111U)
    {
        LOG_PASS("HvCallInstallNptHook",
                 "Execute=0x%08X (shadow) Read=0x%08X (original)", ExecResult, ReadImm);
    }
    else
    {
        LOG_FAIL("HvCallInstallNptHook",
                 "Expected Exec=0x22222222 Read=0x11111111, got Exec=0x%08X Read=0x%08X",
                 ExecResult, ReadImm);
    }

    Status = HvRemoveNptHook(SelfCr3, (UINT64)(ULONG_PTR)Page);
    if (Status != HV_STATUS_SUCCESS)
    {
        LOG_FAIL("HvCallRemoveNptHook", "Status=%s", HvStatusToString(Status));
        VirtualFree(Page, 0, MEM_RELEASE);
        return;
    }

    ExecResult = Fn();
    if (ExecResult == 0x11111111U)
    {
        LOG_PASS("HvCallRemoveNptHook", "Restored execution to 0x%08X", ExecResult);
    }
    else
    {
        LOG_FAIL("HvCallRemoveNptHook", "Expected 0x11111111 after unhook, got 0x%08X",
                 ExecResult);
    }

    VirtualFree(Page, 0, MEM_RELEASE);
}

static
VOID
TestHideMemoryCalls(
    _In_ UINT64 SelfCr3
    )
{
    /* mov eax, 0x44444444; ret */
    static const UINT8 StubB[6] = { 0xB8, 0x44, 0x44, 0x44, 0x44, 0xC3 };

    UINT8* PageA = (UINT8*)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    UINT8* PageB = (UINT8*)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    UINT32 PagesHidden = 0;
    UINT32 Status;

    /* HvCallHideMemory walks SystemCr3 (kernel VAs): test invalid args and
     * verify an unmapped-in-SystemCr3 usermode VA returns PagesHidden == 0. */
    Status = HvCall(HvCallHideMemory, NULL, NULL);
    if (Status != HV_STATUS_INVALID_PARAMETER)
    {
        LOG_FAIL("HvCallHideMemory(NULL)", "Expected INVALID_PARAMETER, got %s",
                 HvStatusToString(Status));
    }
    else if (PageA != NULL)
    {
        *(volatile UINT64*)PageA = 0xA5A5A5A55A5A5A5AULL;
        PagesHidden = 0xFFFFFFFFU;
        Status = HvHideMemory((UINT64)(ULONG_PTR)PageA, 0x1000, &PagesHidden);
        if (Status == HV_STATUS_SUCCESS && PagesHidden == 0 &&
            *(volatile UINT64*)PageA == 0xA5A5A5A55A5A5A5AULL)
        {
            LOG_PASS("HvCallHideMemory", "SystemCr3 check passed (PagesHidden=0 on UM VA)");
        }
        else
        {
            LOG_FAIL("HvCallHideMemory", "Status=%s PagesHidden=%u",
                     HvStatusToString(Status), PagesHidden);
        }
        VirtualFree(PageA, 0, MEM_RELEASE);
    }
    else
    {
        LOG_FAIL("HvCallHideMemory", "VirtualAlloc failed");
    }

    if (PageB != NULL && SelfCr3 != 0)
    {
        PFN_STUB FnB = (PFN_STUB)(PVOID)PageB;
        volatile UINT64* MarkerB = (volatile UINT64*)(PageB + 0x200);
        memcpy(PageB, StubB, sizeof(StubB));
        *MarkerB = 0x123456789ABCDEF0ULL;
        PagesHidden = 0;

        Status = HvHideProcessMemory(SelfCr3, (UINT64)(ULONG_PTR)PageB, 0x1000, &PagesHidden);
        if (Status == HV_STATUS_SUCCESS && PagesHidden >= 1 &&
            *MarkerB == 0ULL && FnB() == 0x44444444U)
        {
            LOG_PASS("HvCallHideProcessMemory", "PagesHidden=%u Read=0 Exec=0x44444444", PagesHidden);
        }
        else
        {
            LOG_FAIL("HvCallHideProcessMemory", "Status=%s PagesHidden=%u Marker=0x%016llX",
                     HvStatusToString(Status), PagesHidden, *MarkerB);
        }
    }
    else
    {
        LOG_SKIP("HvCallHideProcessMemory", "SelfCr3 or allocation unavailable");
    }
}

static
VOID
TestHideHypervisor(
    VOID
    )
{
    UINT32 PagesHidden = 0;
    UINT32 Status = HvHideHypervisor(&PagesHidden);

    if (Status == HV_STATUS_SUCCESS)
    {
        LOG_PASS("HvCallHideHypervisor", "PagesHidden=%u", PagesHidden);
    }
    else
    {
        LOG_FAIL("HvCallHideHypervisor", "Status=%s", HvStatusToString(Status));
    }
}

static
VOID
TestDevirtualize(
    VOID
    )
{
    HV_HYPERCALL_REQUEST Req = HvMakeHypercallRequest(HvCallDevirtualize);
    UINT32 Status = 0;
    DWORD Exc = 0;

    if (!SafeVmmcall(Req.Value, NULL, NULL, &Status, &Exc))
    {
        LOG_FAIL("HvCallDevirtualize", "Exception 0x%08lX", Exc);
        return;
    }

    if (Status != HV_STATUS_SUCCESS)
    {
        LOG_FAIL("HvCallDevirtualize", "Status=%s", HvStatusToString(Status));
        return;
    }

    /* Confirm calling core is no longer virtualized (#UD on subsequent VMMCALL) */
    if (!SafeVmmcall(HvMakeHypercallRequest(HvCallPing).Value, NULL, NULL, &Status, &Exc) &&
        Exc == EXCEPTION_ILLEGAL_INSTRUCTION)
    {
        LOG_PASS("HvCallDevirtualize", "Current logical CPU devirtualized cleanly");
    }
    else
    {
        LOG_FAIL("HvCallDevirtualize", "Core still responded to VMMCALL after devirtualize");
    }
}

static
VOID
TestUnloadAllCores(
    _In_ const ENV_INFO* Env
    )
{
    HV_HYPERCALL_REQUEST UnloadReq = HvMakeHypercallRequest(HvCallUnload);
    HV_HYPERCALL_REQUEST PingReq = HvMakeHypercallRequest(HvCallPing);
    WORD GroupCount = GetActiveProcessorGroupCount();
    GROUP_AFFINITY OrigAffinity;
    BOOL HasOrigAffinity;
    UINT32 TotalCores = 0;
    UINT32 UnloadedCount = 0;
    UINT32 InactiveCount = 0;
    UINT32 ErrorCount = 0;
    WORD Group;

    HasOrigAffinity = GetThreadGroupAffinity(GetCurrentThread(), &OrigAffinity);

    for (Group = 0; Group < GroupCount; Group++)
    {
        DWORD ProcCount = GetActiveProcessorCount(Group);
        DWORD Proc;

        for (Proc = 0; Proc < ProcCount; Proc++)
        {
            GROUP_AFFINITY TargetAffinity;
            UINT32 Status = 0;
            DWORD Exc = 0;

            memset(&TargetAffinity, 0, sizeof(TargetAffinity));
            TargetAffinity.Group = Group;
            TargetAffinity.Mask = ((KAFFINITY)1ULL) << Proc;

            if (!SetThreadGroupAffinity(GetCurrentThread(), &TargetAffinity, NULL))
            {
                ErrorCount++;
                printf("[FAIL] HvCallUnload(g%u:c%lu)  SetThreadGroupAffinity failed (%lu)\n",
                       (unsigned)Group, Proc, GetLastError());
                continue;
            }

            TotalCores++;

            if (!SafeVmmcall(UnloadReq.Value, NULL, NULL, &Status, &Exc))
            {
                if (Exc == EXCEPTION_ILLEGAL_INSTRUCTION)
                {
                    InactiveCount++;
                }
                else
                {
                    ErrorCount++;
                    printf("[FAIL] HvCallUnload(g%u:c%lu)  Exception 0x%08lX\n",
                           (unsigned)Group, Proc, Exc);
                }
                continue;
            }

            if (Status == HV_STATUS_SUCCESS)
            {
                UnloadedCount++;
            }
            else if (Status == 0xFFFFFFFFU && Env->HvPresent)
            {
                InactiveCount++;
            }
            else
            {
                ErrorCount++;
                printf("[FAIL] HvCallUnload(g%u:c%lu)  Returned %s (0x%08X)\n",
                       (unsigned)Group, Proc, HvStatusToString(Status), Status);
            }
        }
    }

    if (HasOrigAffinity)
    {
        SetThreadGroupAffinity(GetCurrentThread(), &OrigAffinity, NULL);
    }

    if (ErrorCount > 0)
    {
        LOG_FAIL("HvCallUnload",
                 "Cores=%u Unloaded=%u AlreadyInactive=%u Errors=%u",
                 TotalCores, UnloadedCount, InactiveCount, ErrorCount);
        return;
    }

    if (UnloadedCount == 0 && InactiveCount == TotalCores)
    {
        LOG_SKIP("HvCallUnload",
                 "Hypervisor was not active on any of %u logical CPUs", TotalCores);
        return;
    }

    /* Confirm current core no longer responds to HvCallPing */
    {
        UINT32 PingStatus = 0;
        DWORD PingExc = 0;
        BOOL Responded = SafeVmmcall(PingReq.Value, NULL, NULL, &PingStatus, &PingExc);

        if (Responded && PingStatus == HV_STATUS_SUCCESS)
        {
            LOG_FAIL("HvCallUnload",
                     "Unloaded %u/%u cores, but HvCallPing still succeeded",
                     UnloadedCount, TotalCores);
            return;
        }
    }

    LOG_PASS("HvCallUnload",
             "Unloaded %u/%u logical CPUs (inactive=%u)",
             UnloadedCount, TotalCores, InactiveCount);
}

static
VOID
PrintUsage(
    _In_ const char* ExeName
    )
{
    printf("Usage: %s [unload] [options]\n", ExeName);
    printf("  unload         Issue HvCallUnload across all logical CPUs and exit\n");
    printf("  --require-hv   Exit with non-zero status if hypervisor is not active\n");
    printf("  --skip-hide    Skip HvCallHideMemory / HvCallHideProcessMemory / HvCallHideHypervisor\n");
    printf("  --devirt       Also test HvCallDevirtualize on the calling core at the end\n");
    printf("  --help         Show this help message\n");
}

int
main(
    _In_ int    argc,
    _In_ char** argv
    )
{
    BOOL RequireHv = FALSE;
    BOOL SkipHide = FALSE;
    BOOL RunDevirt = FALSE;
    BOOL RunUnload = FALSE;
    BOOL HvActive = FALSE;
    ENV_INFO Env;
    UINT64 SelfCr3 = 0;
    UINT64 SystemCr3 = 0;
    int i;

    for (i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "unload") == 0 || strcmp(argv[i], "--unload") == 0)
        {
            RunUnload = TRUE;
        }
        else if (strcmp(argv[i], "--require-hv") == 0)
        {
            RequireHv = TRUE;
        }
        else if (strcmp(argv[i], "--skip-hide") == 0)
        {
            SkipHide = TRUE;
        }
        else if (strcmp(argv[i], "--devirt") == 0)
        {
            RunDevirt = TRUE;
        }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)
        {
            PrintUsage(argv[0]);
            return 0;
        }
        else
        {
            printf("Unknown option: %s\n", argv[i]);
            PrintUsage(argv[0]);
            return 2;
        }
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    QueryEnvironmentInfo(&Env);

    printf("=== Type2-AMD-HV Usermode Hypercall Test Suite ===\n");
    printf("CPU: %s | SVM: %s | NPT: %s | NRIP: %s | CPUID HV: %s%s%s\n",
           Env.CpuVendor,
           Env.SvmSupported ? "yes" : "no",
           Env.NptSupported ? "yes" : "no",
           Env.NripSaveSupported ? "yes" : "no",
           Env.HvPresent ? "yes (" : "no",
           Env.HvPresent ? (Env.HvVendor[0] ? Env.HvVendor : "unknown") : "",
           Env.HvPresent ? ")" : "");

    if (RunUnload)
    {
        printf("[RUN ] HvCallUnload\n");
        TestUnloadAllCores(&Env);
        if (RequireHv && g_Stats.Passed == 0 && g_Stats.Failed == 0)
        {
            g_Stats.Failed++;
        }
        printf("\nSummary: %u passed, %u failed, %u skipped\n",
               g_Stats.Passed, g_Stats.Failed, g_Stats.Skipped);
        return (g_Stats.Failed > 0) ? 1 : 0;
    }

    printf("[RUN ] SharedAbi.Layout\n");
    TestSharedAbiLayout();

    printf("[RUN ] HvCallPing\n");
    HvActive = TestPingAndProbe(&Env);
    if (!HvActive)
    {
        if (RequireHv)
        {
            g_Stats.Failed++;
        }
        printf("\nSummary: %u passed, %u failed, %u skipped\n",
               g_Stats.Passed, g_Stats.Failed, g_Stats.Skipped);
        return (g_Stats.Failed > 0) ? 1 : 0;
    }

    printf("[RUN ] InvalidMagic.#UD\n");
    TestInvalidMagicUd();

    printf("[RUN ] HvCallGetEprocess / HvCallGetCr3\n");
    TestGetEprocessAndCr3(&SelfCr3, &SystemCr3);

    printf("[RUN ] HvCallReadVirtualMemory / HvCallWriteVirtualMemory\n");
    TestReadWriteVirtualMemory(SelfCr3);

    printf("[RUN ] HvCallInstallNptHook / HvCallRemoveNptHook\n");
    TestNptHookAndUnhook(SelfCr3);

    if (!SkipHide)
    {
        printf("[RUN ] HvCallHideMemory / HvCallHideProcessMemory\n");
        TestHideMemoryCalls(SelfCr3);
        printf("[RUN ] HvCallHideHypervisor\n");
        TestHideHypervisor();
    }
    else
    {
        LOG_SKIP("HideMemory/HideHV", "Skipped via --skip-hide");
    }

    if (RunDevirt)
    {
        TestDevirtualize();
    }
    else
    {
        LOG_SKIP("HvCallDevirtualize", "Pass --devirt to devirtualize calling core");
    }

    printf("\nSummary: %u passed, %u failed, %u skipped\n",
           g_Stats.Passed, g_Stats.Failed, g_Stats.Skipped);

    return (g_Stats.Failed > 0) ? 1 : 0;
}
