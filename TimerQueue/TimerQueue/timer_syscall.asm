; timer_syscall.asm - MASM x64 syscall stub
; Make sure to set "MASM" in build customizations

.code

TimerCallbackSyscall PROC
    mov r10, rcx
    mov eax, 18h        ; NtAllocateVirtualMemory syscall number
    syscall
    ret
TimerCallbackSyscall ENDP

END