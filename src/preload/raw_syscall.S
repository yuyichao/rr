#if defined(__i386__)
        .text
        .globl _raw_syscall
        .hidden _raw_syscall
        .type _raw_syscall, @function
_raw_syscall:     /* syscallno = 4(%esp) */
        .cfi_startproc
        pushl %ebx        /* syscallno = 8(%esp) */
        .cfi_adjust_cfa_offset 4
        .cfi_rel_offset %ebx, 0
        pushl %esi        /* syscallno = 12(%esp) */
        .cfi_adjust_cfa_offset 4
        .cfi_rel_offset %esi, 0
        pushl %edi        /* syscallno = 16(%esp) */
        .cfi_adjust_cfa_offset 4
        .cfi_rel_offset %edi, 0
        pushl %ebp        /* syscallno = 20(%esp) */
        .cfi_adjust_cfa_offset 4
        .cfi_rel_offset %ebp, 0

        movl 20(%esp), %eax /* %eax = syscallno */
        movl 24(%esp), %ebx /* %ebx = a0 */
        movl 28(%esp), %ecx /* %ecx = a1 */
        movl 32(%esp), %edx /* %edx = a2 */
        movl 36(%esp), %esi /* %esi = a3 */
        movl 40(%esp), %edi /* %edi = a4 */
        movl 44(%esp), %ebp /* %ebp = a5 */

        pushl 56(%esp)
        .cfi_adjust_cfa_offset 4
        pushl 56(%esp)
        .cfi_adjust_cfa_offset 4

        call *56(%esp)

        addl $8,%esp
        .cfi_adjust_cfa_offset -8
        popl %ebp
        .cfi_adjust_cfa_offset -4
        .cfi_restore %ebp
        popl %edi
        .cfi_adjust_cfa_offset -4
        .cfi_restore %edi
        popl %esi
        .cfi_adjust_cfa_offset -4
        .cfi_restore %esi
        popl %ebx
        .cfi_adjust_cfa_offset -4
        .cfi_restore %ebx
        ret
        .cfi_endproc
        .size _raw_syscall, . - _raw_syscall

#elif defined(__x86_64__)
        .text
        .globl _raw_syscall
        .hidden _raw_syscall
        .type _raw_syscall, @function
_raw_syscall:
        .cfi_startproc
        /* Incoming args are in %rdi, %rsi, %rdx, %rcx, %r8, %r9, and 8(%rsp).
	       Syscall arguments are %rdi, %rsi, %rdx, %r10, %r8, %r9. */
        movq %rdi, %rax         /* syscall number */
        movq %rsi, %rdi         /* first syscall arg */
        movq %rdx, %rsi         /* second syscall arg */
        movq %rcx, %rdx         /* third syscall arg */
        movq %r8, %r10          /* fourth syscall arg */
        movq %r9, %r8           /* fifth syscall arg */
        movq 8(%rsp), %r9       /* sixth syscall arg */

        pushq 32(%rsp)
        .cfi_adjust_cfa_offset 8
        pushq 32(%rsp)
        .cfi_adjust_cfa_offset 8

        /* During a system call the kernel makes some user-space-visible
           register changes:
           a) on entry, %r11 is set to %rflags
           b) %rcx is sometimes set to -1 (perhaps because of something rr does)
           c) on entry or exit, some flags are sometimes changed
           Also, during replay we may perform single-stepping which can set
           TF (trace flag). We need to hide this.

           fixup_syscall_registers is responsible for fixing up registers
           to hide these effects when we get a ptrace trap from system calls
           in the kernel: it clears TF from %r11, forces %rcx to -1, and sets
           flags to fixed values (ZF+PF+IF+reserved, same as for "xor reg,reg").
           Task::canonicalize_and_set_regs is responsible for fixing up registers
           when we emulate a system call that was traced during recording (by
           running to a breakpoint at that system call). It does the above
           effects after setting %r11 to %rflags.

           For untraced system calls there is no trap to rr during recording or
           replay, so we must handle these issues here. We do not need
           untraced system calls to behave exactly the same as traced
           system calls, since whether a given system call was traced or not is
           the same whether recording or replaying, but it's a good idea to
           make them as similar as possible. We do need register values
           to be perfectly consistent at every instruction in every replay
           whether or not singlestepping is used (because a ReplayTimeline::mark
           might be created at any point). During replay, untraced syscall
           instructions are replaced with "xor %eax,%eax".

           The following code is harmless for traced syscalls (and needs to be,
           because traced syscalls go through here too).
         */

        /* Set %r11 and %rcx to the values we expect them to have after the
           system call.
           Set flags to ZF+PF+IF+reserved (0x246) first. This simplifies
           everything.
           This all has to be independent of TF being set at any point during
           replay! But the way we're doing it here, it's trivial.
         */
        xor %ecx,%ecx
        /* At this point, flags are 0x246 + possibly TF. */
        movq $0x246,%r11
        movq $-1,%rcx

        callq *32(%rsp)

        /* At this point, during recording we don't trust the kernel to have
           restored flags correctly. It probably doesn't matter, but fix it
           anyway. */
        xor %ecx,%ecx
        /* At this point, the high 32 bits of %rcx are unknown. Fix that by
           setting to -1 to match traced syscalls. */
        movq $-1,%rcx
        /* At this point, %r11 is always 0x246 during replay and during
           recording (because TF is never set during recording). Nothing to
           fix in %r11. */

        addq $16,%rsp
        .cfi_adjust_cfa_offset -16
        ret
        .cfi_endproc
        .size _raw_syscall, . - _raw_syscall

#elif defined(__aarch64__)
        .text
        .globl _raw_syscall
        .hidden _raw_syscall
        .type _raw_syscall, @function
_raw_syscall:
        .cfi_startproc
        // The two stack arguments needs to be at sp + 8 and sp + 16
        // but they are currently at sp and sp + 8.
        // Since sp needs to be 16 bytes aligned we need to load and push them again.
        str x30, [sp, -32]!
        .cfi_def_cfa_offset 32
        .cfi_offset x30, -32
        ldp x8, x30, [sp, 32]
        stp x8, x30, [sp, 8]
        mov x8,x0
        mov x0,x1
        mov x1,x2
        mov x2,x3
        mov x3,x4
        mov x4,x5
        mov x5,x6
        blr x7
#ifdef RR_HAS_PRELOAD_GLOBALS
        // The kernel discards the SVE state that is not shared with the
        // FPSIMD registers when it's entered for a syscall. Depending on
        // the syscall instruction we just used, that has not happened
        // either now or when this is replayed. Do the same thing here
        // if rr told us to so that the state is the same in both cases.
        // (The kernel also leaves streaming mode. We don't have to deal
        // with that since code using the FPSIMD registers like the
        // syscallbuf can't run in streaming mode anyway.)
        // This is globals.aarch64_clear_sve_on_syscall
        adrp x1, globals
        ldrb w1, [x1, #:lo12:globals + 4]
        cbz w1, 1f
        .arch_extension sve
        pfalse p0.b
        pfalse p1.b
        pfalse p2.b
        pfalse p3.b
        pfalse p4.b
        pfalse p5.b
        pfalse p6.b
        pfalse p7.b
        pfalse p8.b
        pfalse p9.b
        pfalse p10.b
        pfalse p11.b
        pfalse p12.b
        pfalse p13.b
        pfalse p14.b
        pfalse p15.b
        wrffr p0.b
        // Writing a V register clears the rest of the Z register.
        mov v0.16b, v0.16b
        mov v1.16b, v1.16b
        mov v2.16b, v2.16b
        mov v3.16b, v3.16b
        mov v4.16b, v4.16b
        mov v5.16b, v5.16b
        mov v6.16b, v6.16b
        mov v7.16b, v7.16b
        mov v8.16b, v8.16b
        mov v9.16b, v9.16b
        mov v10.16b, v10.16b
        mov v11.16b, v11.16b
        mov v12.16b, v12.16b
        mov v13.16b, v13.16b
        mov v14.16b, v14.16b
        mov v15.16b, v15.16b
        mov v16.16b, v16.16b
        mov v17.16b, v17.16b
        mov v18.16b, v18.16b
        mov v19.16b, v19.16b
        mov v20.16b, v20.16b
        mov v21.16b, v21.16b
        mov v22.16b, v22.16b
        mov v23.16b, v23.16b
        mov v24.16b, v24.16b
        mov v25.16b, v25.16b
        mov v26.16b, v26.16b
        mov v27.16b, v27.16b
        mov v28.16b, v28.16b
        mov v29.16b, v29.16b
        mov v30.16b, v30.16b
        mov v31.16b, v31.16b
1:
#endif
        ldr x30, [sp], 32
        .cfi_def_cfa_offset 0
        .cfi_restore x30
        ret
        .cfi_endproc
        .size _raw_syscall, . - _raw_syscall
#else
#error unknown CPU architecture
#endif /* __i386__/__x86_64__ */
        .global _syscallbuf_code_end
        .hidden _syscallbuf_code_end
_syscallbuf_code_end:

        .section .note.GNU-stack,"",@progbits
        .previous
