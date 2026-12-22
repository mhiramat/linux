// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <sys/uio.h>
#include <linux/elf.h>
#include <asm/ptrace.h>
#include <ptrace_user.h>

#ifndef NT_ARM_TLS
#define NT_ARM_TLS 0x401
#endif
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif

int ptrace_getregs(long pid, unsigned long *regs_out)
{
	struct iovec iov = {
		.iov_base = regs_out,
		.iov_len = UM_USER_PT_REGS_SIZE,
	};
	unsigned long tpidr = 0;

	if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) < 0)
		return -errno;

	regs_out[HOST_ORIG_X0] = regs_out[HOST_X0];
	regs_out[HOST_SYSCALLNO] = regs_out[HOST_X8];

	iov.iov_base = &tpidr;
	iov.iov_len = sizeof(tpidr);
	if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_TLS, &iov) == 0)
		regs_out[HOST_TPIDR] = tpidr;

	return 0;
}

int ptrace_setregs(long pid, unsigned long *regs)
{
	struct iovec iov = {
		.iov_base = regs,
		.iov_len = UM_USER_PT_REGS_SIZE,
	};

	if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) < 0)
		return -errno;

	iov.iov_base = &regs[HOST_TPIDR];
	iov.iov_len = sizeof(unsigned long);
	if (ptrace(PTRACE_SETREGSET, pid, NT_ARM_TLS, &iov) < 0)
		return -errno;

	return 0;
}

const char *ptrace_reg_name(int idx)
{
	static const char *const names[] = {
		"X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7",
		"X8", "X9", "X10", "X11", "X12", "X13", "X14", "X15",
		"X16", "X17", "X18", "X19", "X20", "X21", "X22", "X23",
		"X24", "X25", "X26", "X27", "X28", "FP", "LR",
		"SP", "PC", "PSTATE", "ORIG_X0", "SYSCALLNO", "TPIDR",
	};

	if (idx >= 0 && idx < (int)(sizeof(names) / sizeof(names[0])))
		return names[idx];
	return "";
}

long ptrace_get_syscall_nr(int pid)
{
	int scno = -1;
	struct iovec iov = {
		.iov_base = &scno,
		.iov_len = sizeof(scno),
	};

	if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov) < 0)
		return -1;

	return (long)scno;
}

int ptrace_set_syscall_nr(int pid, long syscall)
{
	int scno = (int)syscall;
	struct iovec iov = {
		.iov_base = &scno,
		.iov_len = sizeof(scno),
	};

	if (ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov) < 0)
		return -errno;

	return 0;
}

int ptrace_set_syscall_ret(int pid, long ret)
{
	struct user_pt_regs regs;
	struct iovec iov = {
		.iov_base = &regs,
		.iov_len = sizeof(regs),
	};

	if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) < 0)
		return -errno;

	regs.regs[0] = (unsigned long)ret;

	iov.iov_len = sizeof(regs);
	if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) < 0)
		return -errno;

	return 0;
}
