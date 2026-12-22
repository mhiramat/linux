// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>
#include <stddef.h>
#include <signal.h>
#include <poll.h>
#include <sys/mman.h>
#include <asm/ptrace.h>
#include <asm/types.h>
#include <linux/kbuild.h>

/* workaround for a warning with -Wmissing-prototypes */
void foo(void);

void foo(void)
{
	/*
	 * Layout of regs->gp[]:
	 *   [0..30]  : x0..x30  (matches struct user_pt_regs)
	 *   [31]     : sp
	 *   [32]     : pc
	 *   [33]     : pstate
	 *   [34]     : orig_x0  (saved x0 for syscall restart)
	 *   [35]     : syscallno
	 *   [36]     : tpidr_el0 (TLS register)
	 */
	DEFINE(HOST_X0, 0);
	DEFINE(HOST_X1, 1);
	DEFINE(HOST_X2, 2);
	DEFINE(HOST_X3, 3);
	DEFINE(HOST_X4, 4);
	DEFINE(HOST_X5, 5);
	DEFINE(HOST_X6, 6);
	DEFINE(HOST_X7, 7);
	DEFINE(HOST_X8, 8);
	DEFINE(HOST_X29, 29);
	DEFINE(HOST_X30, 30);
	DEFINE(HOST_BP, 29);
	DEFINE(HOST_LR, 30);
	DEFINE(HOST_SP, offsetof(struct user_pt_regs, sp) / sizeof(unsigned long));
	DEFINE(HOST_IP, offsetof(struct user_pt_regs, pc) / sizeof(unsigned long));
	DEFINE(HOST_PSTATE, offsetof(struct user_pt_regs, pstate) / sizeof(unsigned long));
	DEFINE(HOST_ORIG_X0, sizeof(struct user_pt_regs) / sizeof(unsigned long));
	DEFINE(HOST_SYSCALLNO, sizeof(struct user_pt_regs) / sizeof(unsigned long) + 1);
	DEFINE(HOST_TPIDR, sizeof(struct user_pt_regs) / sizeof(unsigned long) + 2);

	DEFINE(UM_USER_PT_REGS_SIZE, sizeof(struct user_pt_regs));
	DEFINE(UM_FRAME_SIZE, sizeof(struct user_pt_regs) + 3 * sizeof(unsigned long));
	DEFINE(UM_POLLIN, POLLIN);
	DEFINE(UM_POLLPRI, POLLPRI);
	DEFINE(UM_POLLOUT, POLLOUT);

	DEFINE(UM_PROT_READ, PROT_READ);
	DEFINE(UM_PROT_WRITE, PROT_WRITE);
	DEFINE(UM_PROT_EXEC, PROT_EXEC);
}
