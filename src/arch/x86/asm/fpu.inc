.set FXSAVE_SIZE, 512
.set FXSAVE_ALIGN, 16
.set FXSAVE_STACK_SIZE, FXSAVE_SIZE + FXSAVE_ALIGN - 1

/*
 * Save the interrupted FPU/SSE state below the current stack frame.
 *
 * sp - stack pointer (reg);
 * tmp - scratch reg that must already be saved in the interrupt frame.
 */
.macro SAVE_FPU_STATE sp, tmp
    mov \sp, \tmp
    sub $FXSAVE_STACK_SIZE, \sp
    and $-FXSAVE_ALIGN, \sp
    fxsave (\sp)
.endm

/* Restore the state saved by SAVE_FPU_STATE and recover the original stack. */
.macro RESTORE_FPU_STATE sp, tmp
    fxrstor (\sp)
    mov \tmp, \sp
.endm
