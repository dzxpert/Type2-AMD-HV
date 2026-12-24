# NPT & VMEXIT Debug Notes

This note records the recent fixes made while bringing up `Type2-AMD-HV` under VMware nested AMD SVM and running `um_tests.exe`.

## 1. Boot-time Decoy Pages & `#NPF` Path (Previous Edit)
- **Symptom observed**: All 4 CPUs entered `VMRUN` and `DriverEntry` returned `STATUS_SUCCESS`, then the system froze with `WATCHDOG: hRim ... delayed read` while the console cursor kept blinking.
- **Cause**:
  - `NptAllocateAndBuild` (`hv/src/arch/amd/npt.c`) scattered `DecoyCount = 64` random `NX=1` decoy pages across `0..1 GB` in `npt_main`. When Windows kernel/input/graphics pages hit a decoy, execution bounced between `npt_main` and `npt_hooks` across 2 MB boundaries, issuing `SVM_TLB_CONTROL_FLUSH_GUEST` on every `#NPF`.
  - `SvmHandleVmexit` (`hv/src/arch/amd/vmexit.c`) also called `SvmiUpdateProcessCache` (acquiring `ProcessCacheLock()`) on every `#NPF`.
  - `SvmiHandleNpf` did not handle `NptAssignPte(...) == NULL` on `!ExitInfo.Present`, which would retry infinitely for GPAs outside `PML4[0]` (`>= 512 GB`).
- **Changes kept for later review**:
  - Removed the `DecoyCount = 64` boot-time decoy loop in `hv/src/arch/amd/npt.c`. *(If decoys are re-added later, restrict them away from hot kernel/driver ranges or defer them safely.)*
  - Removed `SvmiUpdateProcessCache` from `Control->ExitCode == SVM_EXIT_NPF` in `hv/src/arch/amd/vmexit.c` (process cache updates still run on `SVM_EXIT_VMMCALL`).
  - Added a `#GP` injection fallback in `SvmiHandleNpf` when `NptAssignPte` returns `NULL` for `!ExitInfo.Present`.

## 2. Usermode Hypercall Test Freeze Fixes (Current Edit)
- **Shared pool page corruption on `HvCallHideHypervisor`**:
  - `VcpuAllocateAll` (`hv/src/core/vcpu.c`) allocated `CpuCount * sizeof(VCPU_CONTEXT)` (~192 bytes) via `ExAllocatePool2`, sharing a 4 KB `NonPagedPool` page with unrelated Windows kernel objects.
  - `NptHideHypervisorPages` -> `NptHideMemory` mapped that entire 4 KB page to `DummyPagePa` (zeros) in `npt_main`, zeroing unrelated Windows kernel allocations on the same page.
  - Fixed by rounding the `VcpuArray` allocation size up to `PAGE_SIZE` (`ROUND_TO_PAGES`) so `VcpuArray` occupies dedicated page(s).
- **`DbgPrintEx` (`HvLog`) inside `#VMEXIT` (`GIF=0`)**:
  - Removed `HvLog` calls from `#VMEXIT`-reachable NPT hook/hide functions in `hv/src/arch/amd/npt_hook.c` and `NptSplitPde` in `hv/src/arch/amd/npt.c` to prevent DbgView spinlock deadlocks when `GIF=0`.
- **NPT `npt_hooks` split pre-clearing & redundant CR3 reloads**:
  - Updated `NptHideGuestMemory` (`hv/src/arch/amd/npt_hook.c`) to pre-clear `ExecuteDisable = 0` on the surrounding 511 PTEs in `npt_hooks` on a fresh 2 MB split (matching `NptHookInstall`).
  - Updated `HostPtGva2Gpa` (`hv/src/memory/host_pt.c`) to skip `__writecr3` when already running on `g_HostCr3`.
- **Usermode test runner updates (`um/src/main.c`)**:
  - Disabled stdout buffering and added `[RUN ]` markers before each test.
  - Updated `TestHideMemoryCalls` so `HvCallHideMemory` (which walks `SystemCr3`) tests invalid parameters and verifies `PagesHidden == 0` on a usermode VA, while `HvCallHideProcessMemory` tests hiding a usermode page via `SelfCr3`.
