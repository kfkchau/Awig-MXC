/* SPDX-License-Identifier: GPL-3.0-or-later
 * Win64 entry points for the fixed N03 test worker only. Frame storage and
 * rebase offsets belong to the worker. Never dispatch a caller's pointers. */
#include "n03_layout.h"
.set CL_FR_LAID, AW_CL_FR_BYTES + 8
.set CL_ACT_OFFSET, AW_CL_FR_BYTES + 16
.set CL_STOP_STALE, 3
.text

.macro enter name
    .globl \name
    .type \name, @function
\name:
    pushq %rdi
    pushq %rsi
    subq $40, %rsp
.endm

.macro leave name
    addq $40, %rsp
    popq %rsi
    popq %rdi
    ret
    .size \name, . - \name
.endm

enter awig_n03_index
    movl $0xffffffff, %eax
    testq %rcx, %rcx
    jz .Lindex_end
    testq %rdx, %rdx
    jz .Lindex_end
    cmpl $INDEX_A, %r8d
    jb .Lfixture_index
    cmpl $(INDEX_A+2), %r8d
    je .Lindex_end
    cmpl $(INDEX_B+1), %r8d
    jbe .Lindex_ok
    jmp .Lindex_end
.Lfixture_index:
    cmpl $62, %r8d
    jb .Lindex_end
    cmpl $63, %r8d
    ja .Lindex_end
.Lindex_ok:
    movq %rcx, %rdi
    movq %rdx, %rsi
    movl %r8d, %ecx
    xorl %edx, %edx
    call aw_index_rows
.Lindex_end:
leave awig_n03_index

enter awig_n03_call
    movq $-1, %rax
    testq %rcx, %rcx
    jz .Lcall_end
    cmpq $(CL_ACT_OFFSET + CL_ACT_BYTES), %r8
    jb .Lcall_end
    movq %rcx, %r9
    addq %r8, %r9
    jc .Lcall_end
    cmpq $(INDEX_A+1), %rdx
    je .Lcall_ok
    cmpq $(INDEX_B+1), %rdx
    je .Lcall_ok
    cmpq $63, %rdx
    jb .Lcall_end
    cmpq $64, %rdx
    ja .Lcall_end
.Lcall_ok:
    cmpq %rdx, AW_AP_FR_NEXT(%rcx)
    jne .Lcall_end
    cmpq $1, CL_FR_NACTS(%rcx)
    jne .Lcall_end
    leaq CL_ACT_OFFSET(%rcx), %r9
    cmpq %r9, CL_FR_ACTS(%rcx)
    jne .Lcall_end
    cmpq %rdx, CL_FR_LAID(%rcx)
    jne .Lstale
    movq %rcx, %rdi
    call aw_call
    jmp .Lcall_end
.Lstale:
    /* Awig OS B12 (0ed3407 call.S). A crossing laid for a different line
     * asks no act. Keep the original N03 frame outputs and leave the index,
     * record and gate scratch untouched. */
    xorl %eax, %eax
    movq %rax, AW_AP_FR_RESULT(%rcx)
    movq %rax, CL_FR_DONE(%rcx)
    movq $CL_STOP_STALE, CL_FR_STOP(%rcx)
    movq %rax, CL_FR_LAIDALL(%rcx)
    movq %rax, CL_FR_OBYTES(%rcx)
    movq %rax, CA_AT(%r9)
    movl $CL_NOT_ASKED, %edx
    movq %rdx, CA_RET(%r9)
    movq %rax, CA_VERDICT(%r9)
    movq %rax, CA_CITE(%r9)
    movq %rax, CA_BY(%r9)
    movq %rax, CA_AXIS(%r9)
    movq %rax, CA_LAID(%r9)
    movq %rax, CA_WHY(%r9)
    movq %rax, CA_WHICH(%r9)
    movq %rax, CA_FIRST(%r9)
.Lcall_end:
leave awig_n03_call

.section .note.GNU-stack,"",@progbits
