// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <string.h>
#include <sys/ucontext.h>
#include <asm/ptrace.h>
#define sigcontext __kernel_sigcontext
#include <asm/sigcontext.h>
#undef sigcontext
#include <sysdep/ptrace.h>
#include <sysdep/mcontext.h>
#include <arch.h>

void get_regs_from_mc(struct uml_pt_regs *regs, mcontext_t *mc)
{
	int i;

	for (i = 0; i < 31; i++)
		regs->gp[i] = mc->regs[i];
	regs->gp[HOST_SP] = mc->sp;
	regs->gp[HOST_IP] = mc->pc;
	regs->gp[HOST_PSTATE] = mc->pstate;
	regs->gp[HOST_ORIG_X0] = mc->regs[0];
}

void mc_set_rip(void *_mc, void *target)
{
	mcontext_t *mc = _mc;

	mc->pc = (unsigned long)target;
}

void get_mc_from_regs(struct uml_pt_regs *regs, mcontext_t *mc,
		      int single_stepping)
{
	int i;

	for (i = 0; i < 31; i++)
		mc->regs[i] = regs->gp[i];
	mc->sp = regs->gp[HOST_SP];
	mc->pc = regs->gp[HOST_IP];
	mc->pstate = regs->gp[HOST_PSTATE];
}

static struct fpsimd_context *find_fpsimd_ctx(mcontext_t *mc)
{
	unsigned char *p = mc->__reserved;
	unsigned char *end = p + sizeof(mc->__reserved);

	while (p + sizeof(struct _aarch64_ctx) <= end) {
		struct _aarch64_ctx *hdr = (struct _aarch64_ctx *)p;

		if (hdr->magic == 0 && hdr->size == 0)
			break;
		if (hdr->size < sizeof(*hdr) || (hdr->size & 15) ||
		    p + hdr->size > end)
			break;
		if (hdr->magic == FPSIMD_MAGIC &&
		    hdr->size >= sizeof(struct fpsimd_context))
			return (struct fpsimd_context *)p;
		p += hdr->size;
	}
	return NULL;
}

int get_stub_state(struct uml_pt_regs *regs, struct stub_data *data,
		   unsigned long *fp_size_out)
{
	mcontext_t *mcontext;
	struct fpsimd_context *fpctx;
	struct user_fpsimd_state *dst;

	mcontext = (void *)&data->sigstack[data->mctx_offset];
	get_regs_from_mc(regs, mcontext);
	regs->gp[HOST_TPIDR] = data->arch_data.tpidr;

	if (fp_size_out)
		*fp_size_out = sizeof(struct user_fpsimd_state);

	if (host_fp_size < sizeof(struct user_fpsimd_state))
		return fp_size_out ? 0 : -ENOSPC;

	fpctx = find_fpsimd_ctx(mcontext);
	if (!fpctx)
		return -EINVAL;

	dst = (struct user_fpsimd_state *)regs->fp;
	memcpy(dst->vregs, fpctx->vregs, sizeof(dst->vregs));
	dst->fpsr = fpctx->fpsr;
	dst->fpcr = fpctx->fpcr;
	dst->__reserved[0] = 0;
	dst->__reserved[1] = 0;

	return 0;
}

int set_stub_state(struct uml_pt_regs *regs, struct stub_data *data,
		   int single_stepping)
{
	mcontext_t *mcontext;
	struct fpsimd_context *fpctx;
	const struct user_fpsimd_state *src;

	mcontext = (void *)&data->sigstack[data->mctx_offset];
	if ((unsigned long)mcontext < (unsigned long)data->sigstack ||
	    (unsigned long)mcontext >
		(unsigned long)data->sigstack +
		sizeof(data->sigstack) - sizeof(*mcontext))
		return -EINVAL;

	get_mc_from_regs(regs, mcontext, single_stepping);

	fpctx = find_fpsimd_ctx(mcontext);
	if (!fpctx)
		return -EINVAL;

	src = (const struct user_fpsimd_state *)regs->fp;
	memcpy(fpctx->vregs, src->vregs, sizeof(fpctx->vregs));
	fpctx->fpsr = src->fpsr;
	fpctx->fpcr = src->fpcr;

	if (data->arch_data.tpidr != regs->gp[HOST_TPIDR]) {
		data->arch_data.tpidr = regs->gp[HOST_TPIDR];
		data->arch_data.sync |= STUB_SYNC_TPIDR;
	}

	return 0;
}
