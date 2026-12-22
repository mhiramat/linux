// SPDX-License-Identifier: GPL-2.0
#include <linux/export.h>
#include <linux/kernel.h>
#include <asm/delay.h>

void __delay(unsigned long loops)
{
	asm volatile(
		"1:	subs %0, %0, #1\n"
		"	b.hi 1b\n"
		: "+r" (loops)
		:
		: "cc");
}
EXPORT_SYMBOL(__delay);
