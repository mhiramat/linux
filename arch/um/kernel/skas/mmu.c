// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015 Thomas Meyer (thomas@m3y3r.de)
 * Copyright (C) 2002 - 2007 Jeff Dike (jdike@{addtoit,linux.intel}.com)
 */

#include <linux/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>

#include <shared/irq_kern.h>
#include <asm/pgalloc.h>
#include <asm/sections.h>
#include <asm/mmu_context.h>
#include <asm/tlbflush.h>
#include <as-layout.h>
#include <kern_util.h>
#include <os.h>
#include <skas.h>
#include <stub-data.h>

/* Ensure the stub_data struct covers the allocated area */
static_assert(sizeof(struct stub_data) == STUB_DATA_PAGES * UM_KERN_PAGE_SIZE);

static spinlock_t mm_list_lock;
static struct list_head mm_list;

struct mutex *__get_turnstile(struct mm_id *mm_id)
{
	struct mm_context *ctx = container_of(mm_id, struct mm_context, id);

	return &ctx->turnstile;
}

void enter_turnstile(struct mm_id *mm_id)
{
	mutex_lock(__get_turnstile(mm_id));
}

void exit_turnstile(struct mm_id *mm_id)
{
	mutex_unlock(__get_turnstile(mm_id));
}

unsigned long current_stub_stack(void)
{
	if (current->mm == NULL)
		return 0;

	return current->mm->context.id.stack;
}

struct mm_id *current_mm_id(void)
{
	if (current->mm == NULL)
		return NULL;

	return &current->mm->context.id;
}

void current_mm_sync(void)
{
	if (current->mm == NULL)
		return;

	um_tlb_sync(current->mm);
}

int init_new_context(struct task_struct *task, struct mm_struct *mm)
{
	struct mm_id *new_id = &mm->context.id;
	unsigned long stack = 0;
	int ret = -ENOMEM;

	mutex_init(&mm->context.turnstile);
	spin_lock_init(&mm->context.sync_tlb_lock);

	stack = __get_free_pages(GFP_KERNEL | __GFP_ZERO, ilog2(STUB_DATA_PAGES));
	if (stack == 0)
		goto out;

	new_id->stack = stack;
	new_id->syscall_data_len = 0;
	new_id->syscall_fd_num = 0;

	scoped_guard(spinlock_irqsave, &mm_list_lock) {
		/* Insert into list, used for lookups when the child dies */
		list_add(&mm->context.list, &mm_list);
	}

	ret = start_userspace(new_id);
	if (ret < 0)
		goto out_free;

	/* Ensure the new MM is clean and nothing unwanted is mapped */
	unmap(new_id, 0, STUB_START);

	return 0;

 out_free:
	scoped_guard(spinlock_irqsave, &mm_list_lock)
		list_del(&mm->context.list);
	free_pages(new_id->stack, ilog2(STUB_DATA_PAGES));
 out:
	return ret;
}

void destroy_context(struct mm_struct *mm)
{
	struct mm_context *mmu = &mm->context;

	/*
	 * If init_new_context wasn't called, this will be
	 * zero, resulting in a kill(0), which will result in the
	 * whole UML suddenly dying.  Also, cover negative and
	 * 1 cases, since they shouldn't happen either.
	 *
	 * Negative cases happen if the child died unexpectedly.
	 */
	if (mmu->id.pid >= 0 && mmu->id.pid < 2) {
		printk(KERN_ERR "corrupt mm_context - pid = %d\n",
		       mmu->id.pid);
		return;
	}

	scoped_guard(spinlock_irqsave, &mm_list_lock)
		list_del(&mm->context.list);

	if (mmu->id.pid > 0) {
		os_kill_ptraced_process(mmu->id.pid, 1);
		mmu->id.pid = -1;
	}

	if (using_seccomp && mmu->id.sock)
		os_close_file(mmu->id.sock);

	free_pages(mmu->id.stack, ilog2(STUB_DATA_PAGES));
}

static irqreturn_t mm_sigchld_irq(int irq, void* dev)
{
	struct mm_context *mm_context;
	pid_t pid;

	guard(spinlock)(&mm_list_lock);

	while ((pid = os_reap_child()) > 0) {
		/*
		* A child died, check if we have an MM with the PID. This is
		* only relevant in SECCOMP mode (as ptrace will fail anyway).
		*
		* See wait_stub_done_seccomp for more details.
		*/
		list_for_each_entry(mm_context, &mm_list, list) {
			if (mm_context->id.pid == pid) {
				struct stub_data *stub_data;
				printk("Unexpectedly lost MM child! Affected tasks will segfault.");

				/* Marks the MM as dead */
				mm_context->id.pid = -1;

				stub_data = (void *)mm_context->id.stack;
				stub_data->futex = FUTEX_IN_KERN;
#if IS_ENABLED(CONFIG_SMP)
				os_futex_wake(&stub_data->futex);
#endif

				/*
				 * NOTE: Currently executing syscalls by
				 * affected tasks may finish normally.
				 */
				break;
			}
		}
	}

	return IRQ_HANDLED;
}

static int __init init_child_tracking(void)
{
	int err;

	spin_lock_init(&mm_list_lock);
	INIT_LIST_HEAD(&mm_list);

	err = request_irq(SIGCHLD_IRQ, mm_sigchld_irq, 0, "SIGCHLD", NULL);
	if (err < 0)
		panic("Failed to register SIGCHLD IRQ: %d", err);

	return 0;
}
early_initcall(init_child_tracking)

#ifdef CONFIG_HIBERNATION
#include <asm/tlbflush.h>

static void mark_pte_range_needsync(pmd_t *pmd, unsigned long addr,
				    unsigned long end)
{
	pte_t *pte = pte_offset_kernel(pmd, addr);

	do {
		if (pte_present(*pte))
			pte_set_bits(*pte, _PAGE_NEEDSYNC);
	} while (pte++, addr += PAGE_SIZE, addr < end);
}

static void mark_pmd_range_needsync(pud_t *pud, unsigned long addr,
				    unsigned long end)
{
	pmd_t *pmd = pmd_offset(pud, addr);
	unsigned long next;

	do {
		next = pmd_addr_end(addr, end);
		if (pmd_present(*pmd))
			mark_pte_range_needsync(pmd, addr, next);
	} while (pmd++, addr = next, addr < end);
}

static void mark_pud_range_needsync(p4d_t *p4d, unsigned long addr,
				    unsigned long end)
{
	pud_t *pud = pud_offset(p4d, addr);
	unsigned long next;

	do {
		next = pud_addr_end(addr, end);
		if (pud_present(*pud))
			mark_pmd_range_needsync(pud, addr, next);
	} while (pud++, addr = next, addr < end);
}

static void mark_p4d_range_needsync(pgd_t *pgd, unsigned long addr,
				    unsigned long end)
{
	p4d_t *p4d = p4d_offset(pgd, addr);
	unsigned long next;

	do {
		next = p4d_addr_end(addr, end);
		if (p4d_present(*p4d))
			mark_pud_range_needsync(p4d, addr, next);
	} while (p4d++, addr = next, addr < end);
}

static void mark_mm_ptes_needsync(struct mm_struct *mm,
				  unsigned long start, unsigned long end)
{
	pgd_t *pgd = pgd_offset(mm, start);
	unsigned long addr = start, next;

	do {
		next = pgd_addr_end(addr, end);
		if (pgd_present(*pgd))
			mark_p4d_range_needsync(pgd, addr, next);
	} while (pgd++, addr = next, addr < end);
}

static void restore_vmalloc_pte_range(pmd_t *pmd, unsigned long addr,
				      unsigned long end)
{
	pte_t *pte = pte_offset_kernel(pmd, addr);

	do {
		if (pte_present(*pte)) {
			__u64 offset;
			unsigned long phys = pte_val(*pte) & PAGE_MASK;
			int fd = phys_mapping(phys, &offset);
			int r = pte_read(*pte);
			int w = pte_write(*pte);
			int x = pte_exec(*pte);

			if (!pte_young(*pte)) {
				r = 0;
				w = 0;
			} else if (!pte_dirty(*pte)) {
				w = 0;
			}
			os_map_memory((void *)addr, fd, offset, PAGE_SIZE,
				      r, w, x);
			*pte = pte_mkuptodate(*pte);
		}
	} while (pte++, addr += PAGE_SIZE, addr < end);
}

static void restore_vmalloc_pmd_range(pud_t *pud, unsigned long addr,
				      unsigned long end)
{
	pmd_t *pmd = pmd_offset(pud, addr);
	unsigned long next;

	do {
		next = pmd_addr_end(addr, end);
		if (pmd_present(*pmd))
			restore_vmalloc_pte_range(pmd, addr, next);
	} while (pmd++, addr = next, addr < end);
}

static void restore_vmalloc_pud_range(p4d_t *p4d, unsigned long addr,
				      unsigned long end)
{
	pud_t *pud = pud_offset(p4d, addr);
	unsigned long next;

	do {
		next = pud_addr_end(addr, end);
		if (pud_present(*pud))
			restore_vmalloc_pmd_range(pud, addr, next);
	} while (pud++, addr = next, addr < end);
}

static void restore_vmalloc_p4d_range(pgd_t *pgd, unsigned long addr,
				      unsigned long end)
{
	p4d_t *p4d = p4d_offset(pgd, addr);
	unsigned long next;

	do {
		next = p4d_addr_end(addr, end);
		if (p4d_present(*p4d))
			restore_vmalloc_pud_range(p4d, addr, next);
	} while (p4d++, addr = next, addr < end);
}

/*
 * Reconstruct all kernel vmalloc host mappings from init_mm (swapper_pg_dir)
 * onto the fresh physmem_fd. Called locklessly on the safe physmem stack
 * inside swsusp_arch_resume() right before longjmp onto the restored vmap
 * stack (no spinlocks, preemption helpers, or per-CPU state may be touched).
 */
void uml_restore_vmalloc(void)
{
	if (end_vm > start_vm) {
		pgd_t *pgd = pgd_offset(&init_mm, start_vm);
		unsigned long addr = start_vm, next;

		os_unmap_memory((void *)start_vm, end_vm - start_vm);
		do {
			next = pgd_addr_end(addr, end_vm);
			if (pgd_present(*pgd))
				restore_vmalloc_p4d_range(pgd, addr, next);
		} while (pgd++, addr = next, addr < end_vm);
		init_mm.context.sync_tlb_range_from = 0;
		init_mm.context.sync_tlb_range_to = 0;
	}
}

/*
 * Respawn fresh [uml-userspace] stub processes for every active user mm_struct
 * after hibernation restore and mark all present PTEs for lazy TLB sync.
 */
int uml_mm_restore_userspace(void)
{
	struct mm_context *ctx;
	int err;

	list_for_each_entry(ctx, &mm_list, list) {
		struct mm_struct *mm = container_of(ctx, struct mm_struct, context);
		struct stub_data *proc_data = (void *)ctx->id.stack;

		ctx->id.pid = -1;
		ctx->id.sock = -1;
		ctx->id.syscall_data_len = 0;
		ctx->id.syscall_fd_num = 0;

		if (proc_data)
			memset(proc_data, 0, sizeof(*proc_data));

		err = start_userspace(&ctx->id);
		if (err < 0) {
			pr_err("uml-restore: start_userspace failed: %d\n", err);
			return err;
		}
		unmap(&ctx->id, 0, STUB_START);
		mark_mm_ptes_needsync(mm, 0, STUB_START);
		ctx->sync_tlb_range_from = 0;
		ctx->sync_tlb_range_to = STUB_START;
	}
	return 0;
}
#endif
