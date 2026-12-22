/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _KLIBC_ARCHSETJMP_H
#define _KLIBC_ARCHSETJMP_H

struct __jmp_buf {
	unsigned long __x19;
	unsigned long __x20;
	unsigned long __x21;
	unsigned long __x22;
	unsigned long __x23;
	unsigned long __x24;
	unsigned long __x25;
	unsigned long __x26;
	unsigned long __x27;
	unsigned long __x28;
	unsigned long __fp;
	unsigned long __lr;
	unsigned long __sp;
};

typedef struct __jmp_buf jmp_buf[1];

unsigned long get_thread_reg(int reg, jmp_buf *buf);

#define JB_IP __lr
#define JB_SP __sp

#endif /* _KLIBC_ARCHSETJMP_H */
