/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/unistd.h>

	.text
	.balign 4

	/*
	 * Keep a leading NOP before __kernel_rt_sigreturn so unwinders that
	 * subtract 1 from the return address stay inside the vDSO text.
	 */
	nop

SYM_CODE_START(__kernel_rt_sigreturn)
	mov	x8, #__NR_rt_sigreturn
	svc	#0
SYM_CODE_END(__kernel_rt_sigreturn)
