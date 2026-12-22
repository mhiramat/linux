// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/debug.h>
#include <linux/utsname.h>
#include <asm/current.h>
#include <asm/ptrace.h>

void show_regs(struct pt_regs *regs)
{
	int i;

	pr_info("\n");
	print_modules();
	pr_info("Pid: %d, comm: %.20s %s %s\n", task_pid_nr(current),
		current->comm, print_tainted(), init_utsname()->release);
	pr_info("pc : %pS\n", (void *)PT_REGS_IP(regs));
	pr_info("lr : %pS\n", (void *)PT_REGS_LR(regs));
	pr_info("sp : %016lx  pstate: %08lx\n",
		PT_REGS_SP(regs), PT_REGS_PSTATE(regs));

	for (i = 29; i >= 0; i -= 3) {
		pr_info("x%-2d: %016lx x%-2d: %016lx x%-2d: %016lx\n",
			i, regs->regs.gp[i],
			i - 1, regs->regs.gp[i - 1],
			i - 2, regs->regs.gp[i - 2]);
	}
}
