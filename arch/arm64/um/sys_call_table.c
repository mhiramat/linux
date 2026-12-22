// SPDX-License-Identifier: GPL-2.0
#include <linux/linkage.h>
#include <linux/sys.h>
#include <linux/cache.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

extern asmlinkage long sys_ni_syscall(unsigned long, unsigned long,
				      unsigned long, unsigned long,
				      unsigned long, unsigned long);

#define __SYSCALL_NORETURN __SYSCALL
#define __SYSCALL_WITH_COMPAT(nr, native, compat) __SYSCALL(nr, native)

#define __SYSCALL(nr, sym)						\
	extern asmlinkage long sym(unsigned long, unsigned long,	\
				   unsigned long, unsigned long,	\
				   unsigned long, unsigned long);
#include <asm/syscall_table_64.h>
#undef __SYSCALL

__diag_push();
__diag_ignore_all("-Woverride-init", "Override default sys_ni_syscall entries");
#define __SYSCALL(nr, sym) [nr] = sym,
const sys_call_ptr_t sys_call_table[__NR_syscalls] ____cacheline_aligned = {
	[0 ... __NR_syscalls - 1] = sys_ni_syscall,
#include <asm/syscall_table_64.h>
};
__diag_pop();

int syscall_table_size = sizeof(sys_call_table);
