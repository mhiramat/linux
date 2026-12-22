// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2011 Richard Weinberger <richrd@nod.at>
 * Mostly copied from arch/x86/lib/delay.c
 */

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/delay.h>
#include <linux/time64.h>
#include <asm/param.h>
#include <asm/processor.h>
#include <os.h>

void __delay(unsigned long loops)
{
	asm volatile(
		"test %0,%0\n"
		"jz 3f\n"
		"jmp 1f\n"

		".align 16\n"
		"1: jmp 2f\n"

		".align 16\n"
		"2: dec %0\n"
		" jnz 2b\n"
		"3: dec %0\n"

		: /* we don't need output */
		: "a" (loops)
	);
}
EXPORT_SYMBOL(__delay);

static void delay_nsecs(unsigned long long nsecs)
{
	unsigned long long start = os_nsecs();

	while ((unsigned long long)os_nsecs() - start < nsecs)
		cpu_relax();
}

void __const_udelay(unsigned long xloops)
{
	delay_nsecs(((unsigned long long)xloops * NSEC_PER_SEC) >> 32);
}
EXPORT_SYMBOL(__const_udelay);

void __udelay(unsigned long usecs)
{
	delay_nsecs((unsigned long long)usecs * NSEC_PER_USEC);
}
EXPORT_SYMBOL(__udelay);

void __ndelay(unsigned long nsecs)
{
	delay_nsecs(nsecs);
}
EXPORT_SYMBOL(__ndelay);
