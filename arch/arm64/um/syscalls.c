// SPDX-License-Identifier: GPL-2.0
#include <linux/sched.h>
#include <linux/syscalls.h>
#include <asm/page.h>

void arch_switch_to(struct task_struct *to)
{
	/* TPIDR_EL0 is carried in regs->gp[HOST_TPIDR] and synced on entry. */
}

SYSCALL_DEFINE6(mmap, unsigned long, addr, unsigned long, len,
		unsigned long, prot, unsigned long, flags,
		unsigned long, fd, unsigned long, off)
{
	if (off & ~PAGE_MASK)
		return -EINVAL;

	return ksys_mmap_pgoff(addr, len, prot, flags, fd, off >> PAGE_SHIFT);
}
