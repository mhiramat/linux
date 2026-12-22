/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ARCH_STUB_DATA_H
#define __ARCH_STUB_DATA_H

#define STUB_SYNC_TPIDR (1 << 0)

struct stub_data_arch {
	int sync;
	unsigned long tpidr;
};

#endif /* __ARCH_STUB_DATA_H */
