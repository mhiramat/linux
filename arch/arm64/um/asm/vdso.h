/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __UM_ARM64_VDSO_H
#define __UM_ARM64_VDSO_H

extern unsigned long um_vdso_addr;
extern unsigned long um_vdso_sigtramp_offset;
extern char vdso_start[], vdso_end[];

#define VDSO_SIGTRAMP_ADDR (um_vdso_addr + um_vdso_sigtramp_offset)

#endif
