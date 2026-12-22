/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __UM_ARM64_PTRACE_H
#define __UM_ARM64_PTRACE_H

#include <uapi/asm/ptrace.h>
#include <linux/compiler.h>
#include <asm/ptrace-generic.h>

enum {
	REGSET_GENERAL,
	REGSET_FP,
	REGSET_TLS,
	REGSET_SYSTEM_CALL,
};

#define user_mode(r) UPT_IS_USER(&(r)->regs)

#define PT_REGS_X0(r) UPT_X0(&(r)->regs)
#define PT_REGS_X1(r) UPT_X1(&(r)->regs)
#define PT_REGS_X2(r) UPT_X2(&(r)->regs)
#define PT_REGS_X3(r) UPT_X3(&(r)->regs)
#define PT_REGS_X4(r) UPT_X4(&(r)->regs)
#define PT_REGS_X5(r) UPT_X5(&(r)->regs)
#define PT_REGS_X6(r) UPT_X6(&(r)->regs)
#define PT_REGS_X7(r) UPT_X7(&(r)->regs)
#define PT_REGS_X8(r) UPT_X8(&(r)->regs)
#define PT_REGS_BP(r) UPT_BP(&(r)->regs)
#define PT_REGS_LR(r) UPT_LR(&(r)->regs)
#define PT_REGS_PSTATE(r) UPT_PSTATE(&(r)->regs)
#define PT_REGS_ORIG_X0(r) UPT_ORIG_X0(&(r)->regs)
#define PT_REGS_TPIDR(r) UPT_TPIDR(&(r)->regs)

#define PT_REGS_ORIG_SYSCALL(r) PT_REGS_X8(r)
#define PT_REGS_SYSCALL_RET(r) PT_REGS_X0(r)

#define PT_FIX_EXEC_STACK(sp) do { } while (0)

#define profile_pc(regs) PT_REGS_IP(regs)

/*
 * On AArch64, svc #0 is 4 bytes wide and x0 holds both the first argument and
 * the syscall return value, so restarting a syscall must back up pc by 4 and
 * restore x0 from orig_x0.
 */
#define UPT_RESTART_SYSCALL(r) do {		\
	UPT_IP(r) -= 4;				\
	UPT_X0(r) = UPT_ORIG_X0(r);		\
} while (0)

#define PT_REGS_SET_SYSCALL_RETURN(r, res) (PT_REGS_X0(r) = (res))

static inline long regs_return_value(struct pt_regs *regs)
{
	return PT_REGS_X0(regs);
}

#define user_stack_pointer(regs) PT_REGS_SP(regs)

extern void arch_switch_to(struct task_struct *to);

#endif /* __UM_ARM64_PTRACE_H */
