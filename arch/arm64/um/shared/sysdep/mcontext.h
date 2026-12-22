/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SYS_MCONTEXT_ARM64_H
#define __SYS_MCONTEXT_ARM64_H

#include <sys/ucontext.h>
#include <stub-data.h>

extern void get_regs_from_mc(struct uml_pt_regs *regs, mcontext_t *mc);
extern void get_mc_from_regs(struct uml_pt_regs *regs, mcontext_t *mc,
			     int single_stepping);

extern int get_stub_state(struct uml_pt_regs *regs, struct stub_data *data,
			  unsigned long *fp_size_out);
extern int set_stub_state(struct uml_pt_regs *regs, struct stub_data *data,
			  int single_stepping);

/*
 * Must be __always_inline so stub_segv_handler() (which runs in the isolated
 * stub code page) never calls outside .__syscall_stub.
 */
static __always_inline void um_arm64_get_faultinfo_from_mc(struct faultinfo *fi,
							   const mcontext_t *mc)
{
	const unsigned char *p = mc->__reserved;
	const unsigned char *end = p + sizeof(mc->__reserved);
	unsigned long esr = 0;

	while (p + 8 <= end) {
		unsigned int magic = *(const unsigned int *)p;
		unsigned int size = *(const unsigned int *)(p + 4);

		if (magic == 0 && size == 0)
			break;
		if (size < 8 || (size & 15) || p + size > end)
			break;
		if (magic == 0x45535201U && size >= 16) { /* ESR_MAGIC */
			esr = *(const unsigned long *)(p + 8);
			break;
		}
		p += size;
	}

	fi->fault_address = mc->fault_address;
	fi->esr = esr;
	fi->error_code = (int)(esr & 0xffffffffUL);
}

#define GET_FAULTINFO_FROM_MC(fi, mc) \
	um_arm64_get_faultinfo_from_mc(&(fi), (mc))

#endif /* __SYS_MCONTEXT_ARM64_H */
