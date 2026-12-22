/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_UM_BARRIER_H_
#define _ASM_UM_BARRIER_H_

/* Architectural memory barriers for AArch64 UML */
#define mb()	do { asm volatile("dsb sy" : : : "memory"); } while (0)
#define rmb()	do { asm volatile("dsb ld" : : : "memory"); } while (0)
#define wmb()	do { asm volatile("dsb st" : : : "memory"); } while (0)

#include <asm-generic/barrier.h>

#endif
