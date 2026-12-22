// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/signal.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <asm/sigcontext.h>
#include <asm/ucontext.h>
#include <asm/unistd.h>
#include <asm/vdso.h>
#include <frame_kern.h>
#include <registers.h>

#define UM_ARM64_USER_PSTATE_MASK \
	(PSR_N_BIT | PSR_Z_BIT | PSR_C_BIT | PSR_V_BIT | \
	 PSR_DIT_BIT | PSR_SSBS_BIT)

struct rt_sigframe {
	struct siginfo info;
	struct ucontext uc;
};

struct frame_record {
	u64 fp;
	u64 lr;
};

static int copy_sc_to_user(struct sigcontext __user *to, struct pt_regs *regs)
{
	struct faultinfo *fi = &current->thread.arch.faultinfo;
	struct user_fpsimd_state *fp = (struct user_fpsimd_state *)regs->regs.fp;
	struct fpsimd_context fpctx;
	struct _aarch64_ctx end = { 0, 0 };
	int i, err = 0;

	err |= __put_user(fi->fault_address, &to->fault_address);
	for (i = 0; i < 31; i++)
		err |= __put_user(regs->regs.gp[i], &to->regs[i]);
	err |= __put_user(PT_REGS_SP(regs), &to->sp);
	err |= __put_user(PT_REGS_IP(regs), &to->pc);
	err |= __put_user(PT_REGS_PSTATE(regs), &to->pstate);

	fpctx.head.magic = FPSIMD_MAGIC;
	fpctx.head.size = sizeof(fpctx);
	fpctx.fpsr = fp->fpsr;
	fpctx.fpcr = fp->fpcr;
	memcpy(fpctx.vregs, fp->vregs, sizeof(fpctx.vregs));

	err |= copy_to_user(to->__reserved, &fpctx, sizeof(fpctx));
	err |= copy_to_user(to->__reserved + sizeof(fpctx), &end, sizeof(end));

	return err;
}

static int copy_sc_from_user(struct pt_regs *regs,
			     struct sigcontext __user *from)
{
	struct user_fpsimd_state *fp = (struct user_fpsimd_state *)regs->regs.fp;
	unsigned long pstate;
	size_t off = 0;
	int i, err = 0;

	current->restart_block.fn = do_no_restart_syscall;

	for (i = 0; i < 31; i++)
		err |= __get_user(regs->regs.gp[i], &from->regs[i]);
	err |= __get_user(PT_REGS_SP(regs), &from->sp);
	err |= __get_user(PT_REGS_IP(regs), &from->pc);
	err |= __get_user(pstate, &from->pstate);
	if (err)
		return -EFAULT;

	PT_REGS_PSTATE(regs) = (pstate & UM_ARM64_USER_PSTATE_MASK) |
			       PSR_MODE_EL0t;

	while (off + sizeof(struct _aarch64_ctx) <= sizeof(from->__reserved)) {
		struct _aarch64_ctx hdr;

		if (copy_from_user(&hdr, from->__reserved + off, sizeof(hdr)))
			return -EFAULT;
		if (hdr.magic == 0 && hdr.size == 0)
			break;
		if (hdr.size < sizeof(hdr) || (hdr.size & 15) ||
		    off + hdr.size > sizeof(from->__reserved))
			return -EINVAL;

		if (hdr.magic == FPSIMD_MAGIC) {
			struct fpsimd_context fpctx;

			if (hdr.size != sizeof(fpctx))
				return -EINVAL;
			if (copy_from_user(&fpctx, from->__reserved + off,
					   sizeof(fpctx)))
				return -EFAULT;
			fp->fpsr = fpctx.fpsr;
			fp->fpcr = fpctx.fpcr;
			memcpy(fp->vregs, fpctx.vregs, sizeof(fp->vregs));
		}
		off += hdr.size;
	}

	return 0;
}

int setup_signal_stack_si(unsigned long stack_top, struct ksignal *ksig,
			  struct pt_regs *regs, sigset_t *set)
{
	struct frame_record __user *record;
	struct rt_sigframe __user *frame;
	unsigned long sp, sigtramp;
	int err = 0;

	sp = round_down(stack_top, 16);
	sp -= sizeof(*record);
	record = (struct frame_record __user *)sp;
	sp = round_down(sp - sizeof(*frame), 16);
	frame = (struct rt_sigframe __user *)sp;

	if (!access_ok(frame, (unsigned long)(record + 1) - (unsigned long)frame))
		return -EFAULT;

	err |= __put_user(PT_REGS_BP(regs), &record->fp);
	err |= __put_user(PT_REGS_IP(regs), &record->lr);

	if (ksig->ka.sa.sa_flags & SA_SIGINFO) {
		err |= copy_siginfo_to_user(&frame->info, &ksig->info);
		if (err)
			return -EFAULT;
	}

	err |= __put_user(0, &frame->uc.uc_flags);
	err |= __put_user(NULL, &frame->uc.uc_link);
	err |= __save_altstack(&frame->uc.uc_stack, PT_REGS_SP(regs));
	err |= copy_to_user(&frame->uc.uc_sigmask, set, sizeof(*set));
	err |= copy_sc_to_user(&frame->uc.uc_mcontext, regs);
	if (err)
		return -EFAULT;

	if (ksig->ka.sa.sa_flags & SA_RESTORER)
		sigtramp = (unsigned long)ksig->ka.sa.sa_restorer;
	else
		sigtramp = VDSO_SIGTRAMP_ADDR;

	PT_REGS_X0(regs) = ksig->sig;
	if (ksig->ka.sa.sa_flags & SA_SIGINFO) {
		PT_REGS_X1(regs) = (unsigned long)&frame->info;
		PT_REGS_X2(regs) = (unsigned long)&frame->uc;
	}
	PT_REGS_SP(regs) = (unsigned long)frame;
	PT_REGS_BP(regs) = (unsigned long)&record->fp;
	PT_REGS_LR(regs) = sigtramp;
	PT_REGS_IP(regs) = (unsigned long)ksig->ka.sa.sa_handler;

	return 0;
}

SYSCALL_DEFINE0(rt_sigreturn)
{
	struct pt_regs *regs = &current->thread.regs;
	unsigned long sp = PT_REGS_SP(regs);
	struct rt_sigframe __user *frame = (struct rt_sigframe __user *)sp;
	sigset_t set;

	if (sp & 15)
		goto segfault;

	if (!access_ok(frame, sizeof(*frame)))
		goto segfault;

	if (copy_from_user(&set, &frame->uc.uc_sigmask, sizeof(set)))
		goto segfault;

	set_current_blocked(&set);

	if (copy_sc_from_user(regs, &frame->uc.uc_mcontext))
		goto segfault;

	/* Avoid ERESTART handling */
	PT_REGS_SYSCALL_NR(regs) = -1;
	return PT_REGS_SYSCALL_RET(regs);

segfault:
	force_sig(SIGSEGV);
	return 0;
}
