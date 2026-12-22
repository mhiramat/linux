// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <asm/ptrace.h>
#include <linux/elf.h>
#include <longjmp.h>
#include <sysdep/ptrace_user.h>
#include <registers.h>

unsigned long host_fp_size;

int get_fp_registers(int pid, unsigned long *regs)
{
	struct iovec iov = {
		.iov_base = regs,
		.iov_len = host_fp_size,
	};

	if (ptrace(PTRACE_GETREGSET, pid, NT_PRFPREG, &iov) < 0)
		return -errno;
	return 0;
}

int put_fp_registers(int pid, unsigned long *regs)
{
	struct iovec iov = {
		.iov_base = regs,
		.iov_len = host_fp_size,
	};

	if (ptrace(PTRACE_SETREGSET, pid, NT_PRFPREG, &iov) < 0)
		return -errno;
	return 0;
}

int arch_init_registers(int pid)
{
	struct user_fpsimd_state fp;
	struct iovec iov = {
		.iov_base = &fp,
		.iov_len = sizeof(fp),
	};

	if (ptrace(PTRACE_GETREGSET, pid, NT_PRFPREG, &iov) < 0)
		return -errno;

	host_fp_size = iov.iov_len;
	return 0;
}

unsigned long get_thread_reg(int reg, jmp_buf *buf)
{
	switch (reg) {
	case HOST_IP:
		return buf[0]->__lr;
	case HOST_SP:
		return buf[0]->__sp;
	case HOST_BP:
		return buf[0]->__fp;
	default:
		printk(UM_KERN_ERR "%s - unknown register %d\n",
		       __func__, reg);
		return 0;
	}
}
