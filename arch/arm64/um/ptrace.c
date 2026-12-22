// SPDX-License-Identifier: GPL-2.0
#include <linux/sched.h>
#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/regset.h>
#include <linux/uaccess.h>
#include <asm/ptrace.h>
#include <registers.h>

#define UM_ARM64_USER_PSTATE_MASK \
	(PSR_N_BIT | PSR_Z_BIT | PSR_C_BIT | PSR_V_BIT | \
	 PSR_DIT_BIT | PSR_SSBS_BIT)

int putreg(struct task_struct *child, int regno, unsigned long value)
{
	unsigned int idx = regno / sizeof(unsigned long);

	if (regno < 0 || (regno & (sizeof(unsigned long) - 1)) ||
	    idx >= UM_USER_PT_REGS_SIZE / sizeof(unsigned long))
		return -EIO;

	if (idx == HOST_PSTATE)
		value = (value & UM_ARM64_USER_PSTATE_MASK) | PSR_MODE_EL0t;

	child->thread.regs.regs.gp[idx] = value;
	return 0;
}

unsigned long getreg(struct task_struct *child, int regno)
{
	unsigned int idx = regno / sizeof(unsigned long);

	if (regno < 0 || (regno & (sizeof(unsigned long) - 1)) ||
	    idx >= UM_USER_PT_REGS_SIZE / sizeof(unsigned long))
		return 0;

	return child->thread.regs.regs.gp[idx];
}

int poke_user(struct task_struct *child, long addr, long data)
{
	return -EIO;
}

int peek_user(struct task_struct *child, long addr, long data)
{
	return -EIO;
}

long subarch_ptrace(struct task_struct *child, long request,
		    unsigned long addr, unsigned long data)
{
	return -EIO;
}

static int gpr_get(struct task_struct *target,
		   const struct user_regset *regset,
		   struct membuf to)
{
	return membuf_write(&to, target->thread.regs.regs.gp,
			    sizeof(struct user_pt_regs));
}

static int gpr_set(struct task_struct *target,
		   const struct user_regset *regset,
		   unsigned int pos, unsigned int count,
		   const void *kbuf, const void __user *ubuf)
{
	struct user_pt_regs newregs;
	int ret;

	memcpy(&newregs, target->thread.regs.regs.gp, sizeof(newregs));
	ret = user_regset_copyin(&pos, &count, &kbuf, &ubuf,
				 &newregs, 0, sizeof(newregs));
	if (ret)
		return ret;

	newregs.pstate = (newregs.pstate & UM_ARM64_USER_PSTATE_MASK) |
			 PSR_MODE_EL0t;
	memcpy(target->thread.regs.regs.gp, &newregs, sizeof(newregs));
	return 0;
}

static int fpr_active(struct task_struct *target,
		      const struct user_regset *regset)
{
	return regset->n;
}

static int fpr_get(struct task_struct *target,
		   const struct user_regset *regset,
		   struct membuf to)
{
	return membuf_write(&to, task_pt_regs(target)->regs.fp,
			    sizeof(struct user_fpsimd_state));
}

static int fpr_set(struct task_struct *target,
		   const struct user_regset *regset,
		   unsigned int pos, unsigned int count,
		   const void *kbuf, const void __user *ubuf)
{
	return user_regset_copyin(&pos, &count, &kbuf, &ubuf,
				  task_pt_regs(target)->regs.fp,
				  0, sizeof(struct user_fpsimd_state));
}

static int tls_get(struct task_struct *target,
		   const struct user_regset *regset,
		   struct membuf to)
{
	return membuf_store(&to, target->thread.regs.regs.gp[HOST_TPIDR]);
}

static int tls_set(struct task_struct *target,
		   const struct user_regset *regset,
		   unsigned int pos, unsigned int count,
		   const void *kbuf, const void __user *ubuf)
{
	unsigned long tls = target->thread.regs.regs.gp[HOST_TPIDR];
	int ret;

	ret = user_regset_copyin(&pos, &count, &kbuf, &ubuf,
				 &tls, 0, sizeof(tls));
	if (!ret)
		target->thread.regs.regs.gp[HOST_TPIDR] = tls;
	return ret;
}

static int system_call_get(struct task_struct *target,
			   const struct user_regset *regset,
			   struct membuf to)
{
	int scno = (int)UPT_SYSCALL_NR(&target->thread.regs.regs);

	return membuf_store(&to, scno);
}

static int system_call_set(struct task_struct *target,
			   const struct user_regset *regset,
			   unsigned int pos, unsigned int count,
			   const void *kbuf, const void __user *ubuf)
{
	int scno = (int)UPT_SYSCALL_NR(&target->thread.regs.regs);
	int ret;

	ret = user_regset_copyin(&pos, &count, &kbuf, &ubuf,
				 &scno, 0, sizeof(scno));
	if (!ret)
		UPT_SYSCALL_NR(&target->thread.regs.regs) = scno;
	return ret;
}

static const struct user_regset uml_arm64_regsets[] = {
	[REGSET_GENERAL] = {
		USER_REGSET_NOTE_TYPE(PRSTATUS),
		.n		= sizeof(struct user_pt_regs) / sizeof(u64),
		.size		= sizeof(u64),
		.align		= sizeof(u64),
		.regset_get	= gpr_get,
		.set		= gpr_set,
	},
	[REGSET_FP] = {
		USER_REGSET_NOTE_TYPE(PRFPREG),
		.n		= sizeof(struct user_fpsimd_state) / sizeof(u32),
		.size		= sizeof(u32),
		.align		= sizeof(u32),
		.active		= fpr_active,
		.regset_get	= fpr_get,
		.set		= fpr_set,
	},
	[REGSET_TLS] = {
		.core_note_type	= NT_ARM_TLS,
		.n		= 1,
		.size		= sizeof(void *),
		.align		= sizeof(void *),
		.regset_get	= tls_get,
		.set		= tls_set,
	},
	[REGSET_SYSTEM_CALL] = {
		.core_note_type	= NT_ARM_SYSTEM_CALL,
		.n		= 1,
		.size		= sizeof(int),
		.align		= sizeof(int),
		.regset_get	= system_call_get,
		.set		= system_call_set,
	},
};

static const struct user_regset_view user_uml_arm64_view = {
	.name		= "aarch64",
	.e_machine	= EM_AARCH64,
	.regsets	= uml_arm64_regsets,
	.n		= ARRAY_SIZE(uml_arm64_regsets),
};

const struct user_regset_view *task_user_regset_view(struct task_struct *tsk)
{
	return &user_uml_arm64_view;
}
