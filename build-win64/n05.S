/* SPDX-License-Identifier: GPL-3.0-or-later
 * Awig OS provenance. The Windows demo adapter retains the latest-load
 * semantics of aw_open_piece from Awig OS 0ed3407 (gate_loop.S).
 * This reader is limited to the immutable synthetic history below.
 */
#include "readers.inc"

.set LOAD, 11
.set END, 12
.set SHED, 13

.if PIECE_SIZE != 136 || OFF_ACTION != 4 || OFF_OBJECT != 8
    .error "unexpected fixed row layout"
.endif

.section .rodata
.balign 8
.Ltimeline:
.macro row action object
    .long 1, \action, \object
    .zero PIECE_SIZE - 12
.endm
    row LOAD, 41
    row LOAD, 42
    row END, 41
    row LOAD, 41
    row SHED, 41
    row END, 42
    row LOAD, 41
    row LOAD, 41
.set ROW_COUNT, (. - .Ltimeline) / PIECE_SIZE

.text
.globl awig_n05_open
.type awig_n05_open,@function
awig_n05_open:
    pushq %rdi
    pushq %rsi
    subq $40, %rsp
    xorl %eax, %eax
    cmpl $1, %r8d
    jne .Lreturn
    testl %edx, %edx
    je .Lreturn
    cmpl $(ROW_COUNT + 1), %edx
    ja .Lreturn
    leaq .Ltimeline(%rip), %rdi
    movl %ecx, %esi
    call awig_mxc_open_synthetic
.Lreturn:
    addq $40, %rsp
    popq %rsi
    popq %rdi
    ret
.size awig_n05_open, . - awig_n05_open

/* RDI is the timeline, ESI the program, EDX the 1-based query line.
 * Start immediately below the query and stop at the newest relevant row.
 */
.type awig_mxc_open_synthetic,@function
awig_mxc_open_synthetic:
    decl %edx
.Lread:
    testl %edx, %edx
    je .Lclosed
    AW_PIECE_AT %r11, %r11d, %edx, %rdi
    AW_JNE_OBJECT %r11, %esi, .Lprevious
    AW_JE_WHICH %r11, WHICH_OBJECT, .Lprevious
    movl OFF_ACTION(%r11), %eax
    cmpl $LOAD, %eax
    je .Lopen
    cmpl $END, %eax
    je .Lclosed
    cmpl $SHED, %eax
    je .Lclosed
.Lprevious:
    decl %edx
    jmp .Lread
.Lclosed:
    xorl %eax, %eax
    ret
.Lopen:
    movl $1, %eax
    ret
.size awig_mxc_open_synthetic, . - awig_mxc_open_synthetic

.section .note.GNU-stack,"",@progbits
