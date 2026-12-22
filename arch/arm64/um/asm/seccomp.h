/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __UM_ARM64_SECCOMP_H
#define __UM_ARM64_SECCOMP_H

#include <uapi/linux/audit.h>
#include <asm-generic/seccomp.h>

#define SECCOMP_ARCH_NATIVE		AUDIT_ARCH_AARCH64
#define SECCOMP_ARCH_NATIVE_NR		NR_syscalls
#define SECCOMP_ARCH_NATIVE_NAME	"aarch64"

#endif
