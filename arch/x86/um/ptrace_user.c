/*
 * Copyright (C) 2002 - 2007 Jeff Dike (jdike@{addtoit,linux.intel}.com)
 * Licensed under the GPL
 */

#include <errno.h>
#include <ptrace_user.h>

int ptrace_getregs(long pid, unsigned long *regs_out)
{
	if (ptrace(PTRACE_GETREGS, pid, 0, regs_out) < 0)
		return -errno;
	return 0;
}

int ptrace_setregs(long pid, unsigned long *regs)
{
	if (ptrace(PTRACE_SETREGS, pid, 0, regs) < 0)
		return -errno;
	return 0;
}

const char *ptrace_reg_name(int idx)
{
#define R(n) case HOST_##n: return #n

	switch (idx) {
#ifdef __x86_64__
	R(BX);
	R(CX);
	R(DI);
	R(SI);
	R(DX);
	R(BP);
	R(AX);
	R(R8);
	R(R9);
	R(R10);
	R(R11);
	R(R12);
	R(R13);
	R(R14);
	R(R15);
	R(ORIG_AX);
	R(CS);
	R(SS);
	R(EFLAGS);
#elif defined(__i386__)
	R(IP);
	R(SP);
	R(EFLAGS);
	R(AX);
	R(BX);
	R(CX);
	R(DX);
	R(SI);
	R(DI);
	R(BP);
	R(CS);
	R(SS);
	R(DS);
	R(FS);
	R(ES);
	R(GS);
	R(ORIG_AX);
#endif
	}
#undef R
	return "";
}

long ptrace_get_syscall_nr(int pid)
{
	return ptrace(PTRACE_PEEKUSER, pid, PT_SYSCALL_NR_OFFSET, 0);
}

int ptrace_set_syscall_nr(int pid, long syscall)
{
	if (ptrace(PTRACE_POKEUSER, pid, PT_SYSCALL_NR_OFFSET, syscall) < 0)
		return -errno;
	return 0;
}

int ptrace_set_syscall_ret(int pid, long ret)
{
	if (ptrace(PTRACE_POKEUSER, pid, PT_SYSCALL_RET_OFFSET, ret) < 0)
		return -errno;
	return 0;
}
