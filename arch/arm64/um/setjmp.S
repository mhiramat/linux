/* SPDX-License-Identifier: GPL-2.0 */
/*
 * setjmp/longjmp for UML on AArch64.
 *
 * struct __jmp_buf layout:
 *   0:  x19   8: x20
 *  16:  x21  24: x22
 *  32:  x23  40: x24
 *  48:  x25  56: x26
 *  64:  x27  72: x28
 *  80:  x29  88: x30 (lr)
 *  96:  sp
 */

	.text
	.balign 4
	.globl kernel_setjmp
	.type kernel_setjmp, @function
kernel_setjmp:
	stp	x19, x20, [x0, #0]
	stp	x21, x22, [x0, #16]
	stp	x23, x24, [x0, #32]
	stp	x25, x26, [x0, #48]
	stp	x27, x28, [x0, #64]
	stp	x29, x30, [x0, #80]
	mov	x2, sp
	str	x2, [x0, #96]
	mov	w0, #0
	ret
	.size kernel_setjmp, . - kernel_setjmp

	.balign 4
	.globl kernel_longjmp
	.type kernel_longjmp, @function
kernel_longjmp:
	ldp	x19, x20, [x0, #0]
	ldp	x21, x22, [x0, #16]
	ldp	x23, x24, [x0, #32]
	ldp	x25, x26, [x0, #48]
	ldp	x27, x28, [x0, #64]
	ldp	x29, x30, [x0, #80]
	ldr	x2, [x0, #96]
	mov	sp, x2
	mov	w0, w1
	ret
	.size kernel_longjmp, . - kernel_longjmp
