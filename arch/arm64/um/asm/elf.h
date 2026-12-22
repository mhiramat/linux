/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __UM_ELF_ARM64_H
#define __UM_ELF_ARM64_H

#include <asm/ptrace.h>
#include <uapi/asm/hwcap.h>
#include <skas.h>

#define CORE_DUMP_USE_REGSET
#define ELF_FDPIC_CORE_EFLAGS	0

#define elf_check_arch(x)	((x)->e_machine == EM_AARCH64)

#define ELF_CLASS	ELFCLASS64
#define ELF_DATA	ELFDATA2LSB
#define ELF_ARCH	EM_AARCH64

#define ELF_PLAT_INIT(regs, load_addr) do {		\
	int __i;					\
	for (__i = 0; __i < 31; __i++)			\
		(regs)->regs.gp[__i] = 0;		\
	UPT_ORIG_X0(&(regs)->regs) = 0;			\
	UPT_TPIDR(&(regs)->regs) = 0;			\
} while (0)

#define ELF_CORE_COPY_REGS(pr_reg, _regs) do {		\
	int __i;					\
	for (__i = 0; __i < 34; __i++)			\
		(pr_reg)[__i] = (_regs)->regs.gp[__i];	\
} while (0);

#define ELF_PLATFORM_FALLBACK	"aarch64"

#define ARCH_HAS_SETUP_ADDITIONAL_PAGES 1
struct linux_binprm;
extern int arch_setup_additional_pages(struct linux_binprm *bprm,
				       int uses_interp);

extern unsigned long um_vdso_addr;
#define AT_SYSINFO_EHDR 33
#define ARCH_DLINFO						\
do {								\
	NEW_AUX_ENT(AT_SYSINFO_EHDR, um_vdso_addr);		\
	NEW_AUX_ENT(AT_MINSIGSTKSZ, 0);				\
} while (0)

typedef unsigned long elf_greg_t;

#define ELF_NGREG (sizeof(struct user_pt_regs) / sizeof(elf_greg_t))
typedef elf_greg_t elf_gregset_t[ELF_NGREG];

typedef struct user_fpsimd_state elf_fpregset_t;

struct task_struct;

#define ELF_EXEC_PAGESIZE	4096
#define ELF_ET_DYN_BASE		(TASK_SIZE / 3 * 2)

/*
 * Mask out vector/security extensions (SVE, PAC) whose state is not saved by
 * NT_PRFPREG so guest userspace stays within baseline FP/ASIMD registers.
 */
#define UM_ARM64_HWCAP_MASK	(~(HWCAP_SVE | HWCAP_PACA | HWCAP_PACG))

extern long elf_aux_hwcap;
#define ELF_HWCAP		(elf_aux_hwcap & UM_ARM64_HWCAP_MASK)

extern char *elf_aux_platform;
#define ELF_PLATFORM		(elf_aux_platform ?: ELF_PLATFORM_FALLBACK)

#define SET_PERSONALITY(ex)	do { } while (0)

#endif /* __UM_ELF_ARM64_H */
