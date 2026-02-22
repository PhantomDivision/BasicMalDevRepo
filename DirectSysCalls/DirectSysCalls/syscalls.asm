; syscalls.asm
; build with ML64

.code

NtAllocateVirtualMemory_Direct PROC
    mov r10, rcx
    mov eax, 18h        ; NtAllocateVirtualMemory (Win10 22H2)
    syscall
    ret
NtAllocateVirtualMemory_Direct ENDP

NtProtectVirtualMemory_Direct PROC
    mov r10, rcx
    mov eax, 50h        ; NtProtectVirtualMemory
    syscall
    ret
NtProtectVirtualMemory_Direct ENDP

NtCreateThreadEx_Direct PROC
    mov r10, rcx
    mov eax, 0C2h       ; NtCreateThreadEx
    syscall
    ret
NtCreateThreadEx_Direct ENDP

END