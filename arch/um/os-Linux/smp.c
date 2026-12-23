// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025 Ant Group
 * Author: Tiwei Bie <tiwei.btw@antgroup.com>
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <kern_util.h>
#include <um_malloc.h>
#include <init.h>
#include <os.h>
#include <smp.h>
#include "internal.h"

struct cpu_thread_data {
	int cpu;
	sigset_t sigset;
};

static __thread int __curr_cpu;

int uml_curr_cpu(void)
{
	return __curr_cpu;
}

enum {
	UML_THR_NONE = 0,
	UML_THR_RUNNING,
	UML_THR_PARKED,
};

static pthread_t cpu_threads[CONFIG_NR_CPUS] __nosavedata;
static jmp_buf cpu_exit_jmpbuf[CONFIG_NR_CPUS] __nosavedata;
static int cpu_thread_state[CONFIG_NR_CPUS] __nosavedata;
static struct cpu_thread_data cpu_thread_args[CONFIG_NR_CPUS] __nosavedata;

static void *cpu_thread(void *arg)
{
	struct cpu_thread_data *data = arg;
	int cpu = data->cpu;
	sigset_t all_sigs;

	__curr_cpu = cpu;
	sigfillset(&all_sigs);

	for (;;) {
		if (setjmp(cpu_exit_jmpbuf[cpu]) == 0)
			uml_start_secondary(&cpu_thread_args[cpu]);

		/*
		 * Returned here from os_park_cpu_thread() on glibc's own
		 * pthread stack. Block all signals so no kernel signal
		 * handler can run while offline or during hibernation restore.
		 * Keeping the thread parked (instead of exiting) also avoids
		 * triggering PR_SET_PDEATHSIG on [uml-userspace] stubs
		 * previously cloned by this CPU thread.
		 */
		sigprocmask(SIG_SETMASK, &all_sigs, NULL);
		__atomic_store_n(&cpu_thread_state[cpu], UML_THR_PARKED,
				 __ATOMIC_RELEASE);
		os_futex_wake(&cpu_thread_state[cpu]);

		while (__atomic_load_n(&cpu_thread_state[cpu],
				       __ATOMIC_ACQUIRE) == UML_THR_PARKED)
			os_futex_wait(&cpu_thread_state[cpu], UML_THR_PARKED);
	}

	return NULL;
}

void os_park_cpu_thread(void)
{
	longjmp(cpu_exit_jmpbuf[__curr_cpu], 1);
}

void os_wait_cpu_parked(int cpu)
{
	while (__atomic_load_n(&cpu_thread_state[cpu],
			       __ATOMIC_ACQUIRE) != UML_THR_PARKED)
		os_futex_wait(&cpu_thread_state[cpu], UML_THR_RUNNING);
}

int os_start_cpu_thread(int cpu)
{
	struct cpu_thread_data *data = &cpu_thread_args[cpu];
	sigset_t sigset, oset;
	int err = 0;

	sigfillset(&sigset);
	if (sigprocmask(SIG_SETMASK, &sigset, &oset) < 0)
		return -errno;

	data->cpu = cpu;
	data->sigset = oset;

	if (cpu_threads[cpu]) {
		__atomic_store_n(&cpu_thread_state[cpu], UML_THR_RUNNING,
				 __ATOMIC_RELEASE);
		os_futex_wake(&cpu_thread_state[cpu]);
	} else {
		__atomic_store_n(&cpu_thread_state[cpu], UML_THR_RUNNING,
				 __ATOMIC_RELEASE);
		err = pthread_create(&cpu_threads[cpu], NULL, cpu_thread, data);
	}

	if (sigprocmask(SIG_SETMASK, &oset, NULL) < 0)
		panic("Failed to restore the signal mask, errno = %d", errno);

	return -err;
}

void os_start_secondary(void *arg, jmp_buf *switch_buf)
{
	struct cpu_thread_data *data = arg;
	sigset_t mask = data->sigset;

	signals_enabled = 0;

	sigaddset(&mask, IPI_SIGNAL);
	sigaddset(&mask, SIGIO);

	if (sigprocmask(SIG_SETMASK, &mask, NULL) < 0)
		panic("Failed to restore the signal mask, errno = %d", errno);

	longjmp(*switch_buf, 1);

	/* unreachable */
	printk(UM_KERN_ERR "impossible long jump!");
	fatal_sigsegv();
}

int os_send_ipi(int cpu, int vector)
{
	union sigval value = { .sival_int = vector };

	return pthread_sigqueue(cpu_threads[cpu], IPI_SIGNAL, value);
}

static void __local_ipi_set(int enable)
{
	sigset_t sigset;

	sigemptyset(&sigset);
	sigaddset(&sigset, IPI_SIGNAL);

	if (sigprocmask(enable ? SIG_UNBLOCK : SIG_BLOCK, &sigset, NULL) < 0)
		panic("%s: sigprocmask failed, errno = %d", __func__, errno);
}

void os_local_ipi_enable(void)
{
	__local_ipi_set(1);
}

void os_local_ipi_disable(void)
{
	__local_ipi_set(0);
}

static void ipi_sig_handler(int sig, siginfo_t *si, void *uc)
{
	int save_errno = errno;

	signals_enabled = 0;
	um_trace_signals_off();

	uml_ipi_handler(si->si_value.sival_int);

	um_trace_signals_on();
	signals_enabled = 1;

	errno = save_errno;
}

void __init os_init_smp(void)
{
	struct sigaction action = {
		.sa_sigaction = ipi_sig_handler,
		.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART,
	};

	sigfillset(&action.sa_mask);

	if (sigaction(IPI_SIGNAL, &action, NULL) < 0)
		panic("%s: sigaction failed, errno = %d", __func__, errno);

	cpu_threads[0] = pthread_self();
}
