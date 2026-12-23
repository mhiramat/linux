// SPDX-License-Identifier: GPL-2.0
/*
 * Hibernation and host-file checkpoint/restore support for User-Mode Linux.
 *
 * Allows a running UML instance (uniprocessor, !CONFIG_SMP) to snapshot its
 * kernel and userspace memory using Linux's standard kernel/power/snapshot.c
 * machinery, write the LZ4-compressed image directly to a host file via
 * mconsole (without requiring a guest swap device), and restore into a fresh
 * vmlinuz.um process via 'uml_restore=<host_path>'.
 */

#include <linux/crc32.h>
#include <linux/freezer.h>
#include <linux/init.h>
#include <linux/lz4.h>
#include <linux/mm.h>
#include <linux/notifier.h>
#include <linux/reboot.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/suspend.h>
#include <linux/syscore_ops.h>
#include <linux/time-internal.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include <asm/page.h>
#include <asm/sections.h>
#include <as-layout.h>
#include <init.h>
#include <irq_kern.h>
#include <kern_util.h>
#include <longjmp.h>
#include <os.h>
#include <skas.h>
#include <smp.h>

#include "../../../kernel/power/power.h"

/*
 * Saved kernel execution context across swsusp_arch_suspend/resume.
 * Intentionally placed in normal .bss (NOT __nosavedata) so the restored
 * image brings back the exact jmp_buf saved before swsusp_save().
 */
static jmp_buf saved_hibernation_jmpbuf;

/*
 * Optional host-file checkpoint/restore parameters provided on the resuming
 * kernel command line. Placed in __nosavedata so they survive PBE restoration.
 */
static char uml_restore_path[PATH_MAX] __nosavedata;
static char uml_restore_ready_path[PATH_MAX] __nosavedata;

/*
 * Notifier chain invoked in sleepable process context (all user tasks frozen)
 * right before freeze (UML_CKPT_FREEZE) and right after restore
 * (UML_CKPT_RESTORE) for host-FD subsystems such as hostfs.
 */
static BLOCKING_NOTIFIER_HEAD(uml_ckpt_chain);

int uml_register_ckpt_notifier(struct notifier_block *nb)
{
	return blocking_notifier_chain_register(&uml_ckpt_chain, nb);
}
EXPORT_SYMBOL_GPL(uml_register_ckpt_notifier);

int uml_unregister_ckpt_notifier(struct notifier_block *nb)
{
	return blocking_notifier_chain_unregister(&uml_ckpt_chain, nb);
}
EXPORT_SYMBOL_GPL(uml_unregister_ckpt_notifier);

void notrace save_processor_state(void)
{
	uml_sched_clock_suspend();
}

void notrace restore_processor_state(void)
{
	uml_sched_clock_resume();
}

/*
 * Classify every memblock PFN for kernel/power/snapshot.c:
 * Only save writable kernel .data (excluding .data..nosave), kernel .bss,
 * and guest physical RAM [uml_reserved, high_physmem).
 *
 * Read-only .text/.rodata, PROT_NONE init.data, .data..nosave, .got/.dynamic
 * and the ELF alignment hole before .bss, and early glibc [heap] before
 * uml_reserved are all excluded.
 */
int pfn_is_nosave(unsigned long pfn)
{
	unsigned long virt = (unsigned long)__va(pfn << PAGE_SHIFT);
	unsigned long data_start = (unsigned long)__uml_data_start;
	unsigned long data_end = (unsigned long)__uml_data_end;
	unsigned long nosave_begin = (unsigned long)&__nosave_begin;
	unsigned long nosave_end = PAGE_ALIGN((unsigned long)&__nosave_end);
	unsigned long bss_start = (unsigned long)__bss_start;
	unsigned long bss_end = PAGE_ALIGN((unsigned long)__bss_stop);

	if (virt >= nosave_begin && virt < nosave_end)
		return 1;
	if (virt >= data_start && virt < data_end)
		return 0;
	if (virt >= bss_start && virt < bss_end)
		return 0;
	if (virt >= uml_reserved && virt < high_physmem)
		return 0;
	return 1;
}

#define UML_HIB_MAGIC 0x554d4c4849423031ULL /* "UMLHIB01" */

struct uml_hib_header {
	u64 magic;
	u64 uml_physmem;
	u64 uml_reserved;
	u64 physmem_size;
	u32 text_crc32;
	u32 using_seccomp;
	u32 nr_cpus;
};

static u32 compute_text_crc32(void)
{
	unsigned long len = (unsigned long)_etext - (unsigned long)_stext;

	return ~crc32_le(~0, (const unsigned char *)_stext, len);
}

int arch_hibernation_header_save(void *addr, unsigned int max_size)
{
	struct uml_hib_header *hdr = addr;

	if (max_size < sizeof(*hdr))
		return -EOVERFLOW;

	hdr->magic = UML_HIB_MAGIC;
	hdr->uml_physmem = uml_physmem;
	hdr->uml_reserved = uml_reserved;
	hdr->physmem_size = physmem_size;
	hdr->text_crc32 = compute_text_crc32();
	hdr->using_seccomp = using_seccomp;
	hdr->nr_cpus = uml_ncpus;
	return 0;
}

int arch_hibernation_header_restore(void *addr)
{
	struct uml_hib_header *hdr = addr;

	if (hdr->magic != UML_HIB_MAGIC) {
		pr_err("uml-hibernation: invalid header magic\n");
		return -EINVAL;
	}
	if (hdr->text_crc32 != compute_text_crc32()) {
		pr_err("uml-hibernation: vmlinuz.um binary mismatch\n");
		return -EINVAL;
	}
	if (hdr->uml_physmem != uml_physmem ||
	    hdr->uml_reserved != uml_reserved ||
	    hdr->physmem_size != physmem_size) {
		pr_err("uml-hibernation: memory layout mismatch (saved mem=%llu reserved=%#llx, current mem=%llu reserved=%#lx)\n",
		       hdr->physmem_size, hdr->uml_reserved,
		       physmem_size, uml_reserved);
		return -EINVAL;
	}
	if (hdr->using_seccomp != (u32)using_seccomp) {
		pr_err("uml-hibernation: seccomp mode mismatch (saved=%u current=%d)\n",
		       hdr->using_seccomp, using_seccomp);
		return -EINVAL;
	}
	if (hdr->nr_cpus != (u32)uml_ncpus) {
		pr_err("uml-hibernation: ncpus mismatch (saved=%u current=%d)\n",
		       hdr->nr_cpus, uml_ncpus);
		return -EINVAL;
	}
	return 0;
}

asmlinkage int swsusp_arch_suspend(void)
{
	if (setjmp(saved_hibernation_jmpbuf) == 0)
		return swsusp_save();

	return 0;
}

static void __noreturn noinline uml_resume_on_safe_stack(struct pbe *pbe)
{
	while (pbe) {
		unsigned long *dst = pbe->orig_address;
		unsigned long *src = pbe->address;
		unsigned int i;

		for (i = 0; i < PAGE_SIZE / sizeof(unsigned long); i++)
			dst[i] = src[i];
		pbe = pbe->next;
	}

	physmem_restore_syscall_stub();
	uml_restore_vmalloc();

	in_suspend = 0;
	longjmp(saved_hibernation_jmpbuf, 1);
	for (;;)
		;
}

asmlinkage int swsusp_arch_resume(void)
{
	unsigned long safe_page = get_safe_page(GFP_ATOMIC);
	unsigned long safe_sp;
	void (*resume_fn)(struct pbe *) = uml_resume_on_safe_stack;

	if (!safe_page)
		return -ENOMEM;

	safe_sp = (safe_page + PAGE_SIZE - 16) & ~15UL;

#ifdef CONFIG_X86_64
	asm volatile(
		"movq %0, %%rsp\n\t"
		"movq %1, %%rdi\n\t"
		"call *%2\n\t"
		:
		: "r"(safe_sp), "r"(restore_pblist), "r"(resume_fn)
		: "memory");
#elif defined(CONFIG_X86_32)
	asm volatile(
		"movl %0, %%esp\n\t"
		"pushl %1\n\t"
		"call *%2\n\t"
		:
		: "r"(safe_sp), "r"(restore_pblist), "r"(resume_fn)
		: "memory");
#else
#error "Unsupported UML subarch for swsusp_arch_resume"
#endif
	return -EFAULT;
}

static void uml_hib_syscore_resume(void *data)
{
	if (in_suspend)
		return;

	/*
	 * Rebind host FDs that belong to the freshly booted vmlinuz.um process
	 * and rebuild epoll registrations on the fresh epollfd.
	 */
#ifdef CONFIG_MCONSOLE
	um_irq_update_fd(MCONSOLE_IRQ, mconsole_get_sock());
#endif
#ifdef CONFIG_UML_RANDOM
	um_irq_update_fd(RANDOM_IRQ, uml_random_get_fd());
#endif
	um_irqs_reinit_epoll();
}

static const struct syscore_ops uml_hib_syscore_ops = {
	.resume = uml_hib_syscore_resume,
};

static struct syscore uml_hib_syscore = {
	.ops = &uml_hib_syscore_ops,
};

#ifdef CONFIG_UML_CHECKPOINT

#define UML_CKPT_MAGIC		0x544b4355U /* "UCKT" */
#define UML_CKPT_VERSION	1U
#define UML_CKPT_CHUNK_PAGES	16U
#define UML_CKPT_CHUNK_BYTES	(UML_CKPT_CHUNK_PAGES * PAGE_SIZE)

struct uml_ckpt_file_hdr {
	u32 magic;
	u32 version;
	u32 page_size;
	u32 flags;
	u64 total_pages;
};

struct uml_ckpt_chunk_hdr {
	u32 raw_len;
	u32 comp_len;
	u32 compressed;
	u32 reserved;
};

static int host_write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len > 0) {
		int chunk = len > INT_MAX ? INT_MAX : (int)len;
		int n = os_write_file(fd, p, chunk);

		if (n <= 0)
			return n < 0 ? n : -EIO;
		p += n;
		len -= n;
	}
	return 0;
}

static int host_read_all(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len > 0) {
		int chunk = len > INT_MAX ? INT_MAX : (int)len;
		int n = os_read_file(fd, p, chunk);

		if (n <= 0)
			return n < 0 ? n : -EIO;
		p += n;
		len -= n;
	}
	return 0;
}

static int write_snapshot_to_host_file(const char *path)
{
	struct snapshot_handle handle;
	struct uml_ckpt_file_hdr fhdr;
	struct uml_ckpt_chunk_hdr chdr;
	char *tmp_path = NULL;
	char *raw_buf = NULL;
	char *comp_buf = NULL;
	void *lz4_work = NULL;
	struct openflags of;
	int fd = -1, err = 0;
	u64 pages = 0;
	unsigned int raw_off = 0;
	size_t max_comp = LZ4_COMPRESSBOUND(UML_CKPT_CHUNK_BYTES);

	tmp_path = kasprintf(GFP_KERNEL, "%s.tmp", path);
	raw_buf = vmalloc(UML_CKPT_CHUNK_BYTES);
	comp_buf = vmalloc(max_comp);
	lz4_work = vmalloc(LZ4_MEM_COMPRESS);
	if (!tmp_path || !raw_buf || !comp_buf || !lz4_work) {
		err = -ENOMEM;
		goto out;
	}

	of = of_trunc(of_create(of_write(OPENFLAGS())));
	fd = os_open_file(tmp_path, of, 0600);
	if (fd < 0) {
		err = fd;
		goto out;
	}

	memset(&fhdr, 0, sizeof(fhdr));
	fhdr.magic = UML_CKPT_MAGIC;
	fhdr.version = UML_CKPT_VERSION;
	fhdr.page_size = PAGE_SIZE;
	fhdr.flags = 1; /* LZ4 chunks */
	err = host_write_all(fd, &fhdr, sizeof(fhdr));
	if (err)
		goto out_close;

	memset(&handle, 0, sizeof(handle));
	for (;;) {
		int ret = snapshot_read_next(&handle);

		if (ret < 0) {
			err = ret;
			goto out_close;
		}
		if (ret == 0)
			break;

		memcpy(raw_buf + raw_off, data_of(handle), PAGE_SIZE);
		raw_off += PAGE_SIZE;
		pages++;

		if (raw_off == UML_CKPT_CHUNK_BYTES) {
			int clen = LZ4_compress_default(raw_buf, comp_buf,
							raw_off, max_comp,
							lz4_work);
			chdr.raw_len = raw_off;
			chdr.reserved = 0;
			if (clen > 0 && (unsigned int)clen < raw_off) {
				chdr.comp_len = clen;
				chdr.compressed = 1;
				err = host_write_all(fd, &chdr, sizeof(chdr));
				if (!err)
					err = host_write_all(fd, comp_buf, clen);
			} else {
				chdr.comp_len = raw_off;
				chdr.compressed = 0;
				err = host_write_all(fd, &chdr, sizeof(chdr));
				if (!err)
					err = host_write_all(fd, raw_buf, raw_off);
			}
			if (err)
				goto out_close;
			raw_off = 0;
		}
	}

	if (raw_off > 0) {
		int clen = LZ4_compress_default(raw_buf, comp_buf,
						raw_off, max_comp, lz4_work);
		chdr.raw_len = raw_off;
		chdr.reserved = 0;
		if (clen > 0 && (unsigned int)clen < raw_off) {
			chdr.comp_len = clen;
			chdr.compressed = 1;
			err = host_write_all(fd, &chdr, sizeof(chdr));
			if (!err)
				err = host_write_all(fd, comp_buf, clen);
		} else {
			chdr.comp_len = raw_off;
			chdr.compressed = 0;
			err = host_write_all(fd, &chdr, sizeof(chdr));
			if (!err)
				err = host_write_all(fd, raw_buf, raw_off);
		}
		if (err)
			goto out_close;
	}

	/* Patch total_pages in header and fsync before atomic rename */
	fhdr.total_pages = pages;
	err = os_seek_file(fd, 0);
	if (!err)
		err = host_write_all(fd, &fhdr, sizeof(fhdr));
	if (!err)
		err = os_sync_file(fd);

out_close:
	os_close_file(fd);
	if (!err) {
		err = os_rename_file(tmp_path, path);
	} else {
		os_unlink_file(tmp_path);
	}
out:
	vfree(lz4_work);
	vfree(comp_buf);
	vfree(raw_buf);
	kfree(tmp_path);
	return err;
}

static int read_snapshot_from_host_file(const char *path)
{
	struct snapshot_handle handle;
	struct uml_ckpt_file_hdr fhdr;
	struct uml_ckpt_chunk_hdr chdr;
	char *raw_buf = NULL;
	char *comp_buf = NULL;
	int fd = -1, err = 0;
	u64 pages_read = 0;
	size_t max_comp = LZ4_COMPRESSBOUND(UML_CKPT_CHUNK_BYTES);

	raw_buf = vmalloc(UML_CKPT_CHUNK_BYTES);
	comp_buf = vmalloc(max_comp);
	if (!raw_buf || !comp_buf) {
		err = -ENOMEM;
		goto out;
	}

	fd = os_open_file(path, of_read(OPENFLAGS()), 0);
	if (fd < 0) {
		err = fd;
		goto out;
	}

	err = host_read_all(fd, &fhdr, sizeof(fhdr));
	if (err)
		goto out_close;

	if (fhdr.magic != UML_CKPT_MAGIC ||
	    fhdr.version != UML_CKPT_VERSION ||
	    fhdr.page_size != PAGE_SIZE ||
	    fhdr.total_pages == 0) {
		pr_err("uml-restore: invalid checkpoint file header\n");
		err = -EINVAL;
		goto out_close;
	}

	memset(&handle, 0, sizeof(handle));
	while (pages_read < fhdr.total_pages) {
		unsigned int off;

		err = host_read_all(fd, &chdr, sizeof(chdr));
		if (err)
			goto out_close;

		if (chdr.raw_len == 0 ||
		    (chdr.raw_len & (PAGE_SIZE - 1)) ||
		    chdr.raw_len > UML_CKPT_CHUNK_BYTES ||
		    chdr.comp_len > max_comp) {
			pr_err("uml-restore: corrupt chunk header\n");
			err = -EINVAL;
			goto out_close;
		}

		if (chdr.compressed) {
			int dlen;

			err = host_read_all(fd, comp_buf, chdr.comp_len);
			if (err)
				goto out_close;
			dlen = LZ4_decompress_safe(comp_buf, raw_buf,
						   chdr.comp_len, chdr.raw_len);
			if (dlen != (int)chdr.raw_len) {
				pr_err("uml-restore: LZ4 decompress failed (%d != %u)\n",
				       dlen, chdr.raw_len);
				err = -EIO;
				goto out_close;
			}
		} else {
			err = host_read_all(fd, raw_buf, chdr.raw_len);
			if (err)
				goto out_close;
		}

		for (off = 0; off < chdr.raw_len; off += PAGE_SIZE) {
			int ret = snapshot_write_next(&handle);

			if (ret < 0) {
				err = ret;
				goto out_close;
			}
			if (ret == 0) {
				pr_err("uml-restore: unexpected end of snapshot image\n");
				err = -EINVAL;
				goto out_close;
			}
			memcpy(data_of(handle), raw_buf + off, PAGE_SIZE);
			pages_read++;
		}
	}

	err = snapshot_write_finalize(&handle);
	if (!err && !snapshot_image_loaded(&handle)) {
		pr_err("uml-restore: snapshot image incomplete\n");
		err = -ENODATA;
	}

out_close:
	os_close_file(fd);
out:
	vfree(comp_buf);
	vfree(raw_buf);
	return err;
}

static void write_restore_ready_marker(void)
{
	int fd;

	if (!uml_restore_ready_path[0])
		return;

	fd = os_open_file(uml_restore_ready_path,
			  of_trunc(of_create(of_write(OPENFLAGS()))), 0600);
	if (fd >= 0) {
		os_write_file(fd, "ok\n", 3);
		os_close_file(fd);
	}
}

static int __uml_checkpoint_to_file(const char *path, bool leave_running,
				    void (*on_saved)(void *), void *arg)
{
	int err;

	if (!hibernate_acquire())
		return -EBUSY;

	uml_chan_flush_free_irqs();

	mutex_lock(&system_transition_mutex);

	err = freeze_processes();
	if (err)
		goto out_unlock;

	blocking_notifier_call_chain(&uml_ckpt_chain, PM_HIBERNATION_PREPARE, NULL);

	err = create_basic_memory_bitmaps();
	if (err)
		goto out_thaw;

	err = hibernation_snapshot(0);
	if (err)
		goto out_bitmaps;

	if (in_suspend) {
		/* Save path: write snapshot image to host file */
		err = write_snapshot_to_host_file(path);
		swsusp_free();
		pm_restore_gfp_mask();
		free_basic_memory_bitmaps();

		if (err) {
			thaw_processes();
			goto out_unlock;
		}

		if (on_saved)
			on_saved(arg);

		if (leave_running) {
			thaw_processes();
			goto out_unlock;
		}

		/*
		 * Stop mode: exit vmlinuz.um cleanly without running guest
		 * shutdown scripts or unmounting container filesystems.
		 */
		mutex_unlock(&system_transition_mutex);
		hibernate_release();
		halt_skas();
		return 0;
	}

	/*
	 * Restore path: control jumped back here inside the newly booted
	 * vmlinuz.um process! Rebind hostfs FDs and respawn [uml-userspace]
	 * child stubs before thawing user processes.
	 */
	free_basic_memory_bitmaps();
	pm_restore_gfp_mask();

	blocking_notifier_call_chain(&uml_ckpt_chain, PM_POST_RESTORE, NULL);

	err = uml_mm_restore_userspace();
	if (err) {
		pr_err("uml-restore: failed to restore userspace stubs: %d\n", err);
		halt_skas();
	}

	thaw_processes();
	mutex_unlock(&system_transition_mutex);
	hibernate_release();

	write_restore_ready_marker();
	return 0;

out_bitmaps:
	swsusp_free();
	pm_restore_gfp_mask();
	free_basic_memory_bitmaps();
out_thaw:
	thaw_processes();
out_unlock:
	mutex_unlock(&system_transition_mutex);
	hibernate_release();
	return err;
}

#ifdef CONFIG_SMP
struct uml_ckpt_work_ctx {
	const char *path;
	bool leave_running;
	void (*on_saved)(void *);
	void *arg;
};

static long uml_checkpoint_on_cpu0(void *data)
{
	struct uml_ckpt_work_ctx *ctx = data;

	return __uml_checkpoint_to_file(ctx->path, ctx->leave_running,
					ctx->on_saved, ctx->arg);
}
#endif

int uml_checkpoint_to_file(const char *path, bool leave_running,
			   void (*on_saved)(void *), void *arg)
{
#ifdef CONFIG_SMP
	struct uml_ckpt_work_ctx ctx = {
		.path = path,
		.leave_running = leave_running,
		.on_saved = on_saved,
		.arg = arg,
	};

	/*
	 * Ensure hibernation snapshot runs on boot CPU 0 because
	 * freeze_secondary_cpus(0) takes all non-boot CPUs offline.
	 */
	return work_on_cpu(0, uml_checkpoint_on_cpu0, &ctx);
#else
	return __uml_checkpoint_to_file(path, leave_running, on_saved, arg);
#endif
}

static int __init uml_restore_setup(char *line, int *add)
{
	*add = 0;
	strscpy(uml_restore_path, line, sizeof(uml_restore_path));
	return 0;
}
__uml_setup("uml_restore=", uml_restore_setup,
"uml_restore=<host_path>\n"
"    Restore UML execution state from a host checkpoint file created\n"
"    by the mconsole 'checkpoint' command.\n\n");

static int __init uml_restore_ready_setup(char *line, int *add)
{
	*add = 0;
	strscpy(uml_restore_ready_path, line, sizeof(uml_restore_ready_path));
	return 0;
}
__uml_setup("uml_restore_ready=", uml_restore_ready_setup,
"uml_restore_ready=<host_path>\n"
"    Create this host file once uml_restore completes and tasks resume.\n\n");

static int __init uml_try_restore(void)
{
	int err;

	if (!uml_restore_path[0])
		return 0;

#ifdef CONFIG_SMP
	set_cpus_allowed_ptr(current, cpumask_of(0));
#endif

	if (!hibernate_acquire())
		panic("uml-restore: failed to acquire hibernation lock");

	mutex_lock(&system_transition_mutex);

	err = create_basic_memory_bitmaps();
	if (err)
		panic("uml-restore: create_basic_memory_bitmaps failed: %d", err);

	err = read_snapshot_from_host_file(uml_restore_path);
	if (err)
		panic("uml-restore: failed to load '%s': %d",
		      uml_restore_path, err);

	/*
	 * hibernation_restore() transfers control into the restored kernel's
	 * swsusp_arch_suspend() and never returns on success.
	 */
	err = hibernation_restore(0);
	panic("uml-restore: hibernation_restore failed: %d", err);
}
late_initcall_sync(uml_try_restore);

#endif /* CONFIG_UML_CHECKPOINT */

static int __init uml_hibernation_init(void)
{
	register_syscore(&uml_hib_syscore);
	return 0;
}
core_initcall(uml_hibernation_init);
