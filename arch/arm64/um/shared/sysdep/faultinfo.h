/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __FAULTINFO_ARM64_H
#define __FAULTINFO_ARM64_H

struct faultinfo {
	int error_code;
	unsigned long fault_address;
	unsigned long esr;
};

/*
 * AArch64 ESR_EL1 bit definitions used for page fault classification:
 *   EC  [31:26] : 0x20 = Instruction Abort (EL0), 0x24 = Data Abort (EL0)
 *   CM  [8]     : Cache maintenance operation
 *   WnR [6]     : Write not Read
 */
#define UM_ARM64_ESR_EC(esr)	(((esr) >> 26) & 0x3fUL)
#define UM_ARM64_ESR_EC_IABT	0x20UL
#define UM_ARM64_ESR_EC_DABT	0x24UL
#define UM_ARM64_ESR_WNR	(1UL << 6)
#define UM_ARM64_ESR_CM		(1UL << 8)

#define FAULT_WRITE(fi) \
	(UM_ARM64_ESR_EC((fi).esr) == UM_ARM64_ESR_EC_DABT && \
	 ((fi).esr & UM_ARM64_ESR_WNR) && \
	 !((fi).esr & UM_ARM64_ESR_CM))

#define FAULT_ADDRESS(fi) ((fi).fault_address)

#define SEGV_IS_FIXABLE(fi) \
	(UM_ARM64_ESR_EC((fi)->esr) == UM_ARM64_ESR_EC_DABT || \
	 UM_ARM64_ESR_EC((fi)->esr) == UM_ARM64_ESR_EC_IABT)

#define PTRACE_FULL_FAULTINFO 1

#define ___backtrack_faulted(_faulted)					\
	do {								\
		unsigned long __tmp;					\
		asm volatile (						\
			"adr %1, 1f\n"					\
			"str %1, %2\n"					\
			"mov %w0, #0\n"					\
			"b 2f\n"					\
			"1:\n"						\
			"mov %w0, #1\n"					\
			"2:\n"						\
			: "=&r" (_faulted), "=&r" (__tmp),		\
			  "=m" (current->thread.segv_continue)		\
			: : "memory"					\
		);							\
	} while (0)

#endif /* __FAULTINFO_ARM64_H */
