# SPDX-License-Identifier: GPL-2.0

obj-y = bugs.o delay.o fault.o mem.o \
	ptrace.o ptrace_user.o setjmp.o signal.o \
	stub_segv.o sys_call_table.o syscalls.o \
	sysrq.o tls.o os-Linux/ vdso/

USER_OBJS := bugs.o ptrace_user.o fault.o

$(obj)/user-offsets.s: c_flags = -Wp,-MD,$(depfile) $(USER_CFLAGS) \
	-Iarch/arm64/include/generated
targets += user-offsets.s

include/generated/user_constants.h: $(obj)/user-offsets.s FORCE
	$(call filechk,offsets,__USER_CONSTANT_H__)

UNPROFILE_OBJS := stub_segv.o
CFLAGS_stub_segv.o := $(CFLAGS_NO_HARDENING)
CFLAGS_stub_segv.o += $(call cc-option, -ftrivial-auto-var-init=uninitialized)

include $(srctree)/arch/um/scripts/Makefile.rules
