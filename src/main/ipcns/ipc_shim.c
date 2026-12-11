// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */


#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>

#include "ds.h"
#include "ds_caps.h"
#include "ds_ksym.h"
#include "ds_ipc_compat.h"
#include "ds_ipcns.h"

#define SAMSPACES_LKM_TASK_IPC_BITS 8

struct samspaces_lkm_task_ipc {
	struct hlist_node node;       
	struct list_head defer_node;  
	struct task_struct *task;
	void *undo_list;
	struct list_head shm_clist;
	struct ipc_namespace *exit_ns;
	bool defer_queued;
};

static DEFINE_HASHTABLE(samspaces_lkm_task_ipc_ht, SAMSPACES_LKM_TASK_IPC_BITS);
static DEFINE_SPINLOCK(samspaces_lkm_task_ipc_lock);
static atomic_t samspaces_lkm_task_ipc_cnt = ATOMIC_INIT(0);

static LIST_HEAD(samspaces_lkm_deferred_list);
static DEFINE_SPINLOCK(samspaces_lkm_deferred_lock);


static struct samspaces_lkm_task_ipc *samspaces_lkm_task_ipc_find_locked(struct task_struct *tsk)
{
	struct samspaces_lkm_task_ipc *e;

	hash_for_each_possible(samspaces_lkm_task_ipc_ht, e, node, (unsigned long)tsk) {
		if (e->task == tsk)
			return e;
	}
	return NULL;
}

static struct samspaces_lkm_task_ipc *samspaces_lkm_task_ipc_get(struct task_struct *tsk, bool create)
{
	struct samspaces_lkm_task_ipc *e;
	struct samspaces_lkm_task_ipc *dup;

	if (!create && !atomic_read(&samspaces_lkm_task_ipc_cnt))
		return NULL;

	spin_lock(&samspaces_lkm_task_ipc_lock);
	e = samspaces_lkm_task_ipc_find_locked(tsk);
	spin_unlock(&samspaces_lkm_task_ipc_lock);
	if (e || !create)
		return e;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return NULL;

	e->task = tsk;
	INIT_LIST_HEAD(&e->shm_clist);
	INIT_LIST_HEAD(&e->defer_node);

	spin_lock(&samspaces_lkm_task_ipc_lock);
	dup = samspaces_lkm_task_ipc_find_locked(tsk);
	if (dup) {
		spin_unlock(&samspaces_lkm_task_ipc_lock);
		kfree(e);
		return dup;
	}
	hash_add(samspaces_lkm_task_ipc_ht, &e->node, (unsigned long)tsk);
	atomic_inc(&samspaces_lkm_task_ipc_cnt);
	spin_unlock(&samspaces_lkm_task_ipc_lock);

	return e;
}

__nocfi noinline unsigned long samspaces_lkm_do_mmap(struct file *file, unsigned long addr,
			 unsigned long len, unsigned long prot,
			 unsigned long flags, unsigned long vm_flags,
			 unsigned long pgoff, unsigned long *populate,
			 struct list_head *uf)
{
	/* vm_flags landed in the middle of the argument list in 6.6 */
	if (samspaces_lkm_caps.mmap_takes_vm_flags) {
		if (!samspaces_lkm_ks.do_mmap)
			return -ENOSYS;
		return samspaces_lkm_ks.do_mmap(file, addr, len, prot, flags,
					    vm_flags, pgoff, populate, uf);
	}
	if (!samspaces_lkm_ks.do_mmap_legacy)
		return -ENOSYS;
	return samspaces_lkm_ks.do_mmap_legacy(file, addr, len, prot, flags, pgoff,
					   populate, uf);
}

void *samspaces_lkm_task_undo_list(struct task_struct *tsk)
{
	struct samspaces_lkm_task_ipc *e;
	void *ul = NULL;

	if (!atomic_read(&samspaces_lkm_task_ipc_cnt))
		return NULL;

	spin_lock(&samspaces_lkm_task_ipc_lock);
	e = samspaces_lkm_task_ipc_find_locked(tsk);
	if (e)
		ul = e->undo_list;
	spin_unlock(&samspaces_lkm_task_ipc_lock);

	return ul;
}

int samspaces_lkm_task_undo_list_set(struct task_struct *tsk, void *ul)
{
	struct samspaces_lkm_task_ipc *e = samspaces_lkm_task_ipc_get(tsk, ul != NULL);

	if (!e)
		return ul ? -ENOMEM : 0;

	spin_lock(&samspaces_lkm_task_ipc_lock);
	e->undo_list = ul;
	spin_unlock(&samspaces_lkm_task_ipc_lock);
	return 0;
}


struct list_head *samspaces_lkm_task_shm_clist(struct task_struct *tsk)
{
	struct samspaces_lkm_task_ipc *e = samspaces_lkm_task_ipc_get(tsk, true);

	return e ? &e->shm_clist : NULL;
}

struct list_head *samspaces_lkm_task_shm_clist_peek(struct task_struct *tsk)
{
	struct samspaces_lkm_task_ipc *e = samspaces_lkm_task_ipc_get(tsk, false);

	return e ? &e->shm_clist : NULL;
}


bool samspaces_lkm_task_ipc_exit_defer(struct task_struct *tsk)
{
	struct samspaces_lkm_task_ipc *e;
	struct ipc_namespace *ns;
	bool queued = false;

	if (!atomic_read(&samspaces_lkm_task_ipc_cnt))
		return false;

	spin_lock(&samspaces_lkm_task_ipc_lock);
	e = samspaces_lkm_task_ipc_find_locked(tsk);
	if (e && !e->defer_queued) {
		e->defer_queued = true;
		queued = true;
	}
	spin_unlock(&samspaces_lkm_task_ipc_lock);

	if (!queued)
		return false;

	/* capture and pin exit_ns outside task_ipc_lock to avoid ABBA with task_lock and UAF */
	ns = samspaces_lkm_ipcns_task_ns(tsk);
	e->exit_ns = samspaces_lkm_ipcns_get(ns);

	get_task_struct(tsk);
	spin_lock(&samspaces_lkm_deferred_lock);
	list_add_tail(&e->defer_node, &samspaces_lkm_deferred_list);
	spin_unlock(&samspaces_lkm_deferred_lock);

	return true;
}

bool samspaces_lkm_task_ipc_deferred_pending(void)
{
	bool pending;

	spin_lock(&samspaces_lkm_deferred_lock);
	pending = !list_empty(&samspaces_lkm_deferred_list);
	spin_unlock(&samspaces_lkm_deferred_lock);

	return pending;
}


void samspaces_lkm_task_ipc_deferred_run(void)
{
	for (;;) {
		struct samspaces_lkm_task_ipc *e;
		struct task_struct *tsk;

		spin_lock(&samspaces_lkm_deferred_lock);
		if (list_empty(&samspaces_lkm_deferred_list)) {
			spin_unlock(&samspaces_lkm_deferred_lock);
			break;
		}
		e = list_first_entry(&samspaces_lkm_deferred_list, struct samspaces_lkm_task_ipc,
				     defer_node);
		list_del_init(&e->defer_node);
		spin_unlock(&samspaces_lkm_deferred_lock);

		tsk = e->task;
		samspaces_lkm_exit_sem_ns(tsk, e->exit_ns);
		samspaces_lkm_exit_shm(tsk);
		samspaces_lkm_ipcns_put(e->exit_ns);

		spin_lock(&samspaces_lkm_task_ipc_lock);
		hash_del(&e->node);
		atomic_dec(&samspaces_lkm_task_ipc_cnt);
		spin_unlock(&samspaces_lkm_task_ipc_lock);
		kfree(e);
		put_task_struct(tsk);
	}
}
