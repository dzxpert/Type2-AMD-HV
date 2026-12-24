/**
 * @file driver.c
 * @brief Driver entry point. Supports both manual mappers (kdmapper) and standard SCM/DRIVER_OBJECT loading.
 */
#include "core/hv.h"
#include "shared/shared.h"
#include "arch/amd/svm.h"
#include "util/log.h"

extern char __ImageBase[];

static
VOID
DriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
    )
{
    UNREFERENCED_PARAMETER(DriverObject);

    HvLog("DriverUnload\n");
    HvTerminate();
}

NTSTATUS
DriverEntry(
    _In_opt_ PDRIVER_OBJECT  DriverObject,
    _In_opt_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS Status;
    PVOID DriverBase = NULL;
    BOOLEAN StandardLoad = FALSE;

    UNREFERENCED_PARAMETER(RegistryPath);

    HvLog("DriverEntry\n");

    if (DriverObject != NULL && MmIsAddressValid(DriverObject))
    {
        if (*(UINT16 *)DriverObject == 0x5A4D)
        {
            /* Manual mapper (kdmapper) passes the PE image base in DriverObject. */
            DriverBase = (PVOID)DriverObject;
        }
        else if (MmIsAddressValid((PUCHAR)DriverObject + sizeof(DRIVER_OBJECT) - 1) &&
                 DriverObject->Type == IO_TYPE_DRIVER &&
                 DriverObject->Size == sizeof(DRIVER_OBJECT))
        {
            /* Standard IoManager / SCM load with a real DRIVER_OBJECT. */
            StandardLoad = TRUE;
            DriverBase = DriverObject->DriverStart;
            DriverObject->DriverUnload = DriverUnload;
        }
    }

    if (DriverBase == NULL &&
        MmIsAddressValid(__ImageBase) &&
        *(UINT16 *)__ImageBase == 0x5A4D)
    {
        DriverBase = (PVOID)__ImageBase;
    }

    HvLog("DriverEntry: mode=%s DriverBase=%p\n",
          StandardLoad ? "SCM" : "mapper",
          DriverBase);

    Status = HvInitialize(DriverBase);

    if (!NT_SUCCESS(Status))
    {
        HvLog("DriverEntry: HvInitialize failed 0x%08X\n", Status);
        return Status;
    }

    HvLog("DriverEntry: hypervisor active\n");
    return STATUS_SUCCESS;
}
