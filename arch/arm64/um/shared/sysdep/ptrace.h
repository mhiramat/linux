/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SYSDEP_ARM64_PTRACE_H
#define __SYSDEP_ARM64_PTRACE_H

#include <generated/user_constants.h>
#include <sysdep/faultinfo.h>

#define MAX_REG_OFFSET (UM_FRAME_SIZE)
#define MAX_REG_NR ((MAX_REG_OFFSET) / sizeof(unsigned long))

#define REGS_X0(r) ((r)[HOST_X0])
#define REGS_X1(r) ((r)[HOST_X1])
#define REGS_X2(r) ((r)[HOST_X2])
#define REGS_X3(r) ((r)[HOST_X3])
#define REGS_X4(r) ((r)[HOST_X4])
#define REGS_X5(r) ((r)[HOST_X5])
#define REGS_X6(r) ((r)[HOST_X6])
#define REGS_X7(r) ((r)[HOST_X7])
#define REGS_X8(r) ((r)[HOST_X8])
#define REGS_BP(r) ((r)[HOST_BP])
#define REGS_LR(r) ((r)[HOST_LR])
#define REGS_SP(r) ((r)[HOST_SP])
#define REGS_IP(r) ((r)[HOST_IP])
#define REGS_PSTATE(r) ((r)[HOST_PSTATE])
#define REGS_ORIG_X0(r) ((r)[HOST_ORIG_X0])
#define REGS_SYSCALLNO(r) ((r)[HOST_SYSCALLNO])
#define REGS_TPIDR(r) ((r)[HOST_TPIDR])

#define UPT_X0(r) REGS_X0((r)->gp)
#define UPT_X1(r) REGS_X1((r)->gp)
#define UPT_X2(r) REGS_X2((r)->gp)
#define UPT_X3(r) REGS_X3((r)->gp)
#define UPT_X4(r) REGS_X4((r)->gp)
#define UPT_X5(r) REGS_X5((r)->gp)
#define UPT_X6(r) REGS_X6((r)->gp)
#define UPT_X7(r) REGS_X7((r)->gp)
#define UPT_X8(r) REGS_X8((r)->gp)
#define UPT_BP(r) REGS_BP((r)->gp)
#define UPT_LR(r) REGS_LR((r)->gp)
#define UPT_SP(r) REGS_SP((r)->gp)
#define UPT_IP(r) REGS_IP((r)->gp)
#define UPT_PSTATE(r) REGS_PSTATE((r)->gp)
#define UPT_ORIG_X0(r) REGS_ORIG_X0((r)->gp)
#define UPT_TPIDR(r) REGS_TPIDR((r)->gp)

/*
 * handle_syscall() initializes the return register (x0) to -ENOSYS before
 * invoking the syscall handler, so arg1 must be read from the saved orig_x0.
 */
#define UPT_SYSCALL_ARG1(r) UPT_ORIG_X0(r)
#define UPT_SYSCALL_ARG2(r) UPT_X1(r)
#define UPT_SYSCALL_ARG3(r) UPT_X2(r)
#define UPT_SYSCALL_ARG4(r) UPT_X3(r)
#define UPT_SYSCALL_ARG5(r) UPT_X4(r)
#define UPT_SYSCALL_ARG6(r) UPT_X5(r)

extern unsigned long host_fp_size;

struct uml_pt_regs {
	unsigned long gp[MAX_REG_NR];
	struct faultinfo faultinfo;
	long syscall;
	int is_user;

	/* Dynamically sized FP/SIMD registers (struct user_fpsimd_state) */
	unsigned long fp[];
};

#define EMPTY_UML_PT_REGS { }

#define UPT_SYSCALL_NR(r) ((r)->syscall)
#define UPT_FAULTINFO(r) (&(r)->faultinfo)
#define UPT_IS_USER(r) ((r)->is_user)

extern int arch_init_registers(int pid);

#endif /* __SYSDEP_ARM64_PTRACE_H */
