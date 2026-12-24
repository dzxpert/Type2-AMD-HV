;
; hv_vmmcall.asm - Shared x64 VMMCALL transport for both kernel-mode (/hv) and user-mode (/um).
;
; UINT32 HvAsmVmmcall(UINT64 Rcx, PVOID Rdx, UINT64* OutRdx)
;   RCX = HV_HYPERCALL_REQUEST.Value (Magic << 32 | Code)
;   RDX = pointer to request struct (or NULL)
;   R8  = optional pointer to receive output RDX (e.g. PagesHidden from HvCallHideHypervisor)
;
; Returns:
;   EAX = HV_STATUS_* returned by the hypervisor.
;
; Note: R8 is saved into its x64 ABI home slot ([rsp + 18h]) rather than pushed
; onto the stack so RSP remains unchanged. That keeps this a leaf function for
; Windows x64 SEH unwinding if VMMCALL raises #UD.
;

.CODE

HvAsmVmmcall PROC
    mov     qword ptr [rsp + 18h], r8
    vmmcall
    mov     r8, qword ptr [rsp + 18h]
    test    r8, r8
    jz      short @F
    mov     qword ptr [r8], rdx
@@:
    ret
HvAsmVmmcall ENDP

END
