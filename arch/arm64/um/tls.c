// SPDX-License-Identifier: GPL-2.0
#include <linux/sched.h>
#include <asm/ptrace.h>

void clear_flushed_tls(struct task_struct *task)
{
}

int arch_set_tls(struct task_struct *t, unsigned long tls)
{
	t->thread.regs.regs.gp[HOST_TPIDR] = tls;
	return 0;
}
