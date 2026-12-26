.set THREAD_PROCESS, 0x04
.set THREAD_STACK, 0x0C

.set ASP_BASE, 0x28
.set ASP_BASE_FXSAVE, (ASP_BASE)
.set ASP_BASE_TSS_KSTACK, (ASP_BASE + 4)

.extern BSP_TSS
.global __context_switch
__context_switch:
    pushf

    push %eax
    push %ebx
    push %ecx
    push %edx
    push %esi
    push %edi
    push %ebp

    # ESP + 36 -> current process
    # ESP + 40 -> current thread
    # ESP + 44 -> next process
    # ESP + 48 -> next thread

    mov 36(%esp), %esi  # Current process
    mov 44(%esp), %edi  # Next process

    mov 40(%esp), %eax  # Current thread
    mov 48(%esp), %ebx  # Next thread

    # Save stack (0x10 = Thread::ThreadStack::stack_pointer)
    mov %esp, THREAD_STACK(%eax)

    # Save SIMD context (0x20 = Thread::arch_specific_region)
    mov ASP_BASE_FXSAVE(%eax), %ecx
    fxsave (%ecx)

    # Load stack
    mov THREAD_STACK(%ebx), %esp

    # Restore SIMD context
    mov ASP_BASE_FXSAVE(%ebx), %edx
    fxrstor (%edx)

    # Load kernel stack top to TSS::ESP0
    # 0x24 = Thread::ArchitectureSpecificRegion::tss_kernel_stack
    mov ASP_BASE_TSS_KSTACK(%ebx), %ecx
    mov $BSP_TSS, %edx
    # 0x04 = TSSEntry::esp0
    mov %ecx, 4(%edx)

    # Get current process' PD
    mov THREAD_PROCESS(%esi), %ecx   # PD of current process
    mov THREAD_PROCESS(%edi), %edx   # PD of next process

    cmp %ecx, %edx
    je .done

    mov %edx, %cr3

    .done:

    pop %ebp
    pop %edi
    pop %esi
    pop %edx
    pop %ecx
    pop %ebx
    pop %eax

    popf

    ret
