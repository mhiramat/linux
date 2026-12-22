# SPDX-License-Identifier: GPL-2.0
#
# Building vDSO image for UML on AArch64.
#

vobjs-y := vdso-note.o sigreturn.o

obj-y += vdso.o vma.o

vobjs := $(foreach F,$(vobjs-y),$(obj)/$F)

targets += vdso.so vdso.so.dbg vdso.lds vdso-offsets.h $(vobjs-y)

CPPFLAGS_vdso.lds += -P -C

VDSO_LDFLAGS_vdso.lds = -Wl,-soname=linux-vdso.so.1 \
	-Wl,-z,max-page-size=4096

$(obj)/vdso.o: $(src)/vdso.S $(obj)/vdso.so
$(obj)/vma.o: $(obj)/vdso-offsets.h
CFLAGS_vma.o := -I$(obj)

$(obj)/vdso.so.dbg: $(obj)/vdso.lds $(vobjs) FORCE
	$(call if_changed,vdso)

$(obj)/%.so: OBJCOPYFLAGS := -S
$(obj)/%.so: $(obj)/%.so.dbg FORCE
	$(call if_changed,objcopy)

quiet_cmd_vdso_offsets = VDSOOFF $@
      cmd_vdso_offsets = $(NM) $< | \
	awk '/__kernel_rt_sigreturn$$/ { printf "\#define VDSO_OFFSET_SIGTRAMP 0x%sUL\n", $$1 }' > $@

$(obj)/vdso-offsets.h: $(obj)/vdso.so.dbg FORCE
	$(call if_changed,vdso_offsets)

CFL := -fPIC -O2 -fno-stack-protector -fno-omit-frame-pointer \
       $(filter -g%,$(KBUILD_CFLAGS))

$(vobjs): KBUILD_CFLAGS += $(CFL)
$(vobjs): KBUILD_AFLAGS += -fPIC

CFLAGS_REMOVE_vdso-note.o = -pg -fprofile-arcs -ftest-coverage
CFLAGS_REMOVE_sigreturn.o = -pg -fprofile-arcs -ftest-coverage

quiet_cmd_vdso = VDSO    $@
      cmd_vdso = $(CC) -nostdlib -o $@ \
		       $(CC_FLAGS_LTO) $(VDSO_LDFLAGS) $(VDSO_LDFLAGS_$(filter %.lds,$(^F))) \
		       -Wl,-T,$(filter %.lds,$^) $(filter %.o,$^)

VDSO_LDFLAGS = -fPIC -shared -Wl,--hash-style=sysv -z noexecstack -Wl,--no-undefined -Wl,-Bsymbolic
