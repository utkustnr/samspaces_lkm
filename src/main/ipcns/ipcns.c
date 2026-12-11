// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2006 Pavel Emelyanov <xemul@openvz.org> OpenVZ, SWsoft Inc.
 */

#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/ipc.h>
#include <linux/msg.h>
#include <linux/ipc_namespace.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/proc_ns.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/user_namespace.h>
#include <linux/sched/task.h>
#include <linux/idr.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/workqueue.h>

#include "ds.h"
#include "ds_caps.h"
#include "ds_shapes.h"
#include "ds_ksym.h"
#include "ds_hook.h"
#include "ds_ipcns.h"
#include "ipc_sysctl.h"
#include "ipc_mqueue_compat.h"
#include "ds_nsops.h"
#include "ds_ipc_compat.h"
#include "ipc_util.h"

/*
 * ns_common carries its own refcount from 5.15 on; 5.10 keeps the count of an
 * ipc namespace in the refcount_t at the top of the struct. one accessor keeps
 * every call site identical on both shapes.
 */
static inline refcount_t *samspaces_lkm_ipcns_refcount(struct ipc_namespace *ns)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	return &((struct ns_common *)samspaces_lkm_ipcns_field(
		ns, SAMSPACES_LKM_F_IPC_NS_NS))->__ns_ref;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	return &((struct ns_common *)samspaces_lkm_ipcns_field(
		ns, SAMSPACES_LKM_F_IPC_NS_NS))->count;
#else
	return &ns->count;
#endif
}

struct samspaces_lkm_ipcns_entry {
	struct list_head node;
	struct ipc_namespace *ns;
	struct work_struct retire_work;
	// holds one ref to retire module state before kernel free
	bool kernel_owned;
	bool retiring;
};

static LIST_HEAD(samspaces_lkm_ipcns_list);
static DEFINE_SPINLOCK(samspaces_lkm_ipcns_lock);
static atomic_t samspaces_lkm_ipcns_child_cnt = ATOMIC_INIT(0);
static struct samspaces_lkm_ipcns_entry samspaces_lkm_ipcns_init_entry;

static struct ipc_namespace *samspaces_lkm_ipcns_host;
static struct ipc_namespace *samspaces_lkm_ipcns_orig;
/* set when the running kernel owns ipc namespaces, see the classification in ds_caps.c */
static bool samspaces_lkm_ipcns_kernel_owned;

static struct workqueue_struct *samspaces_lkm_ipcns_wq;
static struct ds_hook samspaces_lkm_copy_ipcs_hook;
static struct ds_hook samspaces_lkm_put_ipcns_hook;
static struct ipc_namespace *(*samspaces_lkm_copy_ipcs_orig)(
	unsigned long flags, struct user_namespace *user_ns,
	struct ipc_namespace *old_ns);
static void (*samspaces_lkm_put_ipcns_orig)(struct ipc_namespace *ns);

static const struct proc_ns_operations *samspaces_lkm_ipcns_neutral_ops;

static struct nsproxy *samspaces_lkm_init_nsproxy;

bool samspaces_lkm_ipcns_is_kernel_owned(void)
{
	return samspaces_lkm_ipcns_kernel_owned;
}

static __nocfi noinline void samspaces_lkm_put_ipcns_call(struct ipc_namespace *ns)
{
	if (!ns)
		return;
	if (READ_ONCE(samspaces_lkm_put_ipcns_hook.live) &&
	    READ_ONCE(samspaces_lkm_put_ipcns_orig)) {
		bool entered = ds_hook_enter(&samspaces_lkm_put_ipcns_hook);

		ds_hook_call_orig(&samspaces_lkm_put_ipcns_hook,
				  samspaces_lkm_put_ipcns_orig)(ns);
		if (entered)
			ds_hook_leave(&samspaces_lkm_put_ipcns_hook);
		return;
	}
	if (samspaces_lkm_ks.put_ipc_ns)
		samspaces_lkm_ks.put_ipc_ns(ns);
}

/*
 * offsets follow the allocator: the module's own namespaces carry the build
 * layout, only a namespace the kernel allocated follows the running kernel
 */
u32 samspaces_lkm_ipcns_off(enum samspaces_lkm_field_id id)
{
	if (samspaces_lkm_ipcns_kernel_owned)
		return samspaces_lkm_layout_off(id);

	return samspaces_lkm_layout_build_off(id);
}

void *samspaces_lkm_ipcns_field(struct ipc_namespace *ns,
			    enum samspaces_lkm_field_id id)
{
	return (char *)ns + samspaces_lkm_ipcns_off(id);
}

u32 samspaces_lkm_ipcns_ids_size(void)
{
	u32 live;

	if (!samspaces_lkm_ipcns_kernel_owned)
		return sizeof(struct ipc_ids);

	live = samspaces_lkm_layout_type_size(SAMSPACES_LKM_T_IPC_IDS);
	/* a stride of zero would alias every index onto the first element */
	return live ? live : sizeof(struct ipc_ids);
}

struct ipc_ids *samspaces_lkm_ipcns_ids(struct ipc_namespace *ns, int which)
{
	void *ids = samspaces_lkm_ipcns_field(ns, SAMSPACES_LKM_F_IPC_NS_IDS);

	return (void *)((char *)ids + which * (int)samspaces_lkm_ipcns_ids_size());
}

static void samspaces_lkm_ipcns_trace(const char *where, struct ipc_namespace *ns)
{
	if (samspaces_lkm_verbose)
		samspaces_lkm_dbg("ipcns %s %px user_ns %px\n", where, ns,
			      samspaces_lkm_ipcns_user_ns(ns));
	else if (!samspaces_lkm_ipcns_user_ns(ns))
		samspaces_lkm_warn("ipcns %s %px has no user_ns\n", where, ns);
}

static __nocfi noinline void ds_free_ipc_ns(struct ipc_namespace *ns);

static struct ipc_namespace *to_ipc_ns(struct ns_common *ns)
{
	return (struct ipc_namespace *)((char *)ns -
		samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_NS));
}

static void samspaces_lkm_ipcns_destroy_ids(struct ipc_namespace *ns)
{
	int i;

	if (samspaces_lkm_mqueue_ready() && samspaces_lkm_ipcns_mq_mnt(ns)) {
		samspaces_lkm_retire_mq_sysctls(ns);
		samspaces_lkm_mq_clear_sbinfo(ns);
		samspaces_lkm_mq_put_mnt(ns);
		samspaces_lkm_ipcns_set_mq_mnt(ns, NULL);
	}

	if (!samspaces_lkm_ipcns_kernel_owned ||
	    samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		for (i = 0; i < SAMSPACES_LKM_IPC_IDS_COUNT; i++)
			idr_destroy(&samspaces_lkm_ipcns_ids(ns, i)->ipcs_idr);
	}
}

static void samspaces_lkm_ipcns_retire_kernel(struct ipc_namespace *ns)
{
	if (samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		ds_sem_exit_ns(ns);
		ds_msg_exit_ns(ns);
		ds_shm_exit_ns(ns);
	}
	samspaces_lkm_ipc_sysctls_retire(ns);
	samspaces_lkm_ipcns_destroy_ids(ns);
}

static void samspaces_lkm_ipcns_retire_work(struct work_struct *work)
{
	struct samspaces_lkm_ipcns_entry *e =
		container_of(work, struct samspaces_lkm_ipcns_entry, retire_work);

	samspaces_lkm_ipcns_retire_kernel(e->ns);
	samspaces_lkm_put_ipcns_call(e->ns);
	kfree(e);
}

static void samspaces_lkm_ipcns_free_work(struct work_struct *work)
{
	struct samspaces_lkm_ipcns_entry *e =
		container_of(work, struct samspaces_lkm_ipcns_entry, retire_work);
	struct ipc_namespace *ns = e->ns;

	kfree(e);
	synchronize_rcu();
	ds_free_ipc_ns(ns);
}

static void samspaces_lkm_ipcns_check_retire(struct ipc_namespace *ns)
{
	struct samspaces_lkm_ipcns_entry *iter, *e = NULL;
	unsigned long flags;

	if (!ns || ns == samspaces_lkm_ipcns_host || !samspaces_lkm_ipcns_wq)
		return;

	spin_lock_irqsave(&samspaces_lkm_ipcns_lock, flags);
	list_for_each_entry(iter, &samspaces_lkm_ipcns_list, node) {
		if (iter == &samspaces_lkm_ipcns_init_entry)
			continue;
		if (iter->kernel_owned && iter->ns == ns && !iter->retiring) {
			if (refcount_read(samspaces_lkm_ipcns_refcount(ns)) == 1) {
				iter->retiring = true;
				list_del_init(&iter->node);
				e = iter;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);

	if (e)
		queue_work(samspaces_lkm_ipcns_wq, &e->retire_work);
}

static int samspaces_lkm_ipcns_adopt_kernel(struct ipc_namespace *ns)
{
	struct samspaces_lkm_ipcns_entry *e;
	int err;

	if (samspaces_lkm_caps.sysvipc.owner != SAMSPACES_LKM_MODULE &&
	    !samspaces_lkm_mqueue_ready())
		return 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	if (samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		err = msg_init_ns(ns);
		if (err)
			goto out_free;
		sem_init_ns(ns);
		shm_init_ns(ns);
	}

	if (samspaces_lkm_mqueue_ready()) {
		err = samspaces_lkm_mq_init_ns(ns);
		if (err)
			goto out_retire;
		if (!samspaces_lkm_setup_mq_sysctls(ns)) {
			samspaces_lkm_warn("ipcns %p: mq sysctls required but registration failed\n",
				       ns);
			err = -ENOMEM;
			goto out_retire;
		}
	}

	if (samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE &&
	    samspaces_lkm_ipc_sysctls_ok() && !samspaces_lkm_ipc_sysctls_setup(ns)) {
		samspaces_lkm_warn("ipcns %p: sysctls required but registration failed\n",
			       ns);
		err = -ENOMEM;
		goto out_retire;
	}

	refcount_inc(samspaces_lkm_ipcns_refcount(ns));
	e->ns = ns;
	e->kernel_owned = true;
	INIT_LIST_HEAD(&e->node);
	INIT_WORK(&e->retire_work, samspaces_lkm_ipcns_retire_work);

	spin_lock_irq(&samspaces_lkm_ipcns_lock);
	list_add_tail(&e->node, &samspaces_lkm_ipcns_list);
	spin_unlock_irq(&samspaces_lkm_ipcns_lock);

	samspaces_lkm_dbg("ipcns %p kernel created, module state filled in\n", ns);
	return 0;

out_retire:
	samspaces_lkm_ipcns_retire_kernel(ns);
out_free:
	kfree(e);
	return err;
}

SAMSPACES_LKM_ENTRY __nocfi noinline struct ipc_namespace *
samspaces_lkm_copy_ipcs_wrap(unsigned long flags, struct user_namespace *user_ns,
			 struct ipc_namespace *old_ns)
{
	struct ipc_namespace *ns;
	int err;

	ns = ds_hook_call_orig(&samspaces_lkm_copy_ipcs_hook,
			       samspaces_lkm_copy_ipcs_orig)(flags, user_ns, old_ns);
	ds_hook_leave(&samspaces_lkm_copy_ipcs_hook);

	if ((flags & CLONE_NEWIPC) && PTR_ERR(ns) == -ENOSPC &&
	    samspaces_lkm_ipcns_wq) {
		flush_workqueue(samspaces_lkm_ipcns_wq);
		ds_hook_enter(&samspaces_lkm_copy_ipcs_hook);
		ns = ds_hook_call_orig(&samspaces_lkm_copy_ipcs_hook,
				       samspaces_lkm_copy_ipcs_orig)(flags, user_ns,
								 old_ns);
		ds_hook_leave(&samspaces_lkm_copy_ipcs_hook);
	}

	if (!(flags & CLONE_NEWIPC) || IS_ERR(ns))
		return ns;

	err = samspaces_lkm_ipcns_adopt_kernel(ns);
	if (err) {
		samspaces_lkm_put_ipcns_call(ns);
		return ERR_PTR(err);
	}
	return ns;
}

SAMSPACES_LKM_ENTRY __nocfi noinline void
samspaces_lkm_put_ipcns_wrap(struct ipc_namespace *ns)
{
	ds_hook_call_orig(&samspaces_lkm_put_ipcns_hook,
			  samspaces_lkm_put_ipcns_orig)(ns);
	ds_hook_leave(&samspaces_lkm_put_ipcns_hook);

	samspaces_lkm_ipcns_check_retire(ns);
}

__nocfi noinline struct ipc_namespace *samspaces_lkm_ipcns_create(void)
{
	struct samspaces_lkm_ipcns_entry *e;
	struct ipc_namespace *ns;
	int err;

	// kernel creates via copy_ipcs hook
	if (samspaces_lkm_ipcns_kernel_owned)
		return ERR_PTR(-EOPNOTSUPP);

	ns = kzalloc(sizeof(*ns), GFP_KERNEL_ACCOUNT);
	if (!ns)
		return ERR_PTR(-ENOMEM);

	err = samspaces_lkm_ks.proc_alloc_inum(&ns->ns.inum);
	if (err)
		goto out_free;

	samspaces_lkm_ns_set_ops(&ns->ns, &samspaces_lkm_ipcns_ops, CLONE_NEWIPC);
	refcount_set(samspaces_lkm_ipcns_refcount(ns), 1);
	/* same ownership rule as the fake pid namespace, see samspaces_lkm_pidns_create */
	samspaces_lkm_ipcns_set_user_ns(ns, samspaces_lkm_task_cred(current)->user_ns);
	samspaces_lkm_get_user_ns(samspaces_lkm_ipcns_user_ns(ns));
	samspaces_lkm_ipcns_trace("create", ns);
	samspaces_lkm_ns_ptr(ns, SAMSPACES_LKM_F_IPC_NS_UCOUNTS, struct ucounts) = NULL;

	err = msg_init_ns(ns);
	if (err)
		goto out_inum;
	sem_init_ns(ns);
	shm_init_ns(ns);

	if (samspaces_lkm_mqueue_ready()) {
		err = samspaces_lkm_mq_init_ns(ns);
		if (err)
			goto out_ids;
		if (!samspaces_lkm_setup_mq_sysctls(ns)) {
			samspaces_lkm_warn("ipcns %p: mq sysctls required but registration failed\n",
				       ns);
			err = -ENOMEM;
			goto out_ids;
		}
	}

	if (samspaces_lkm_ipc_sysctls_ok() && !samspaces_lkm_ipc_sysctls_setup(ns)) {
		samspaces_lkm_warn("ipcns %p: sysctls required but registration failed, refusing to create a half namespace\n",
			       ns);
		err = -ENOMEM;
		goto out_ids;
	}

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		err = -ENOMEM;
		goto out_ids;
	}
	e->ns = ns;
	INIT_LIST_HEAD(&e->node);
	INIT_WORK(&e->retire_work, samspaces_lkm_ipcns_free_work);

	spin_lock_irq(&samspaces_lkm_ipcns_lock);
	list_add_tail(&e->node, &samspaces_lkm_ipcns_list);
	atomic_inc(&samspaces_lkm_ipcns_child_cnt);
	spin_unlock_irq(&samspaces_lkm_ipcns_lock);

	samspaces_lkm_keepalive_pin();
	samspaces_lkm_dbg("ipcns %p created inum=%u\n", ns, ns->ns.inum);
	return ns;

out_ids:
	ds_free_ipc_ns(ns);
	return ERR_PTR(err);
out_inum:
	if (samspaces_lkm_ipcns_user_ns(ns))
		put_user_ns(samspaces_lkm_ipcns_user_ns(ns));
	samspaces_lkm_ks.proc_free_inum(ns->ns.inum);
out_free:
	kfree(ns);
	return ERR_PTR(err);
}

static __nocfi noinline void ds_free_ipc_ns(struct ipc_namespace *ns)
{
	if (!ns)
		return;

	samspaces_lkm_dbg("ipcns %p released\n", ns);

	/*
	 * only the classes this module serves are freed with our callbacks. a
	 * device that carries the kernel's sysv keeps its own objects, and taking
	 * them apart here would free them through a body it never ran
	 */
	if (!samspaces_lkm_ipcns_kernel_owned ||
	    samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		ds_sem_exit_ns(ns);
		ds_msg_exit_ns(ns);
		ds_shm_exit_ns(ns);
	}

	samspaces_lkm_ipc_sysctls_retire(ns);
	samspaces_lkm_ipcns_destroy_ids(ns);

	if (samspaces_lkm_ipcns_user_ns(ns))
		put_user_ns(samspaces_lkm_ipcns_user_ns(ns));
	if (ns->ns.inum)
		samspaces_lkm_ks.proc_free_inum(ns->ns.inum);
	kfree(ns);
}

bool samspaces_lkm_ipcns_is_ours(struct ipc_namespace *ns)
{
	struct samspaces_lkm_ipcns_entry *e;
	unsigned long flags;
	bool found = false;

	if (!ns || samspaces_lkm_ipcns_kernel_owned || ns == samspaces_lkm_ipcns_orig)
		return false;
	if (ns == samspaces_lkm_ipcns_host)
		return true;
	if (!atomic_read(&samspaces_lkm_ipcns_child_cnt))
		return false;

	spin_lock_irqsave(&samspaces_lkm_ipcns_lock, flags);
	list_for_each_entry(e, &samspaces_lkm_ipcns_list, node) {
		if (e->ns == ns && !e->kernel_owned) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);
	return found;
}

bool samspaces_lkm_ipcns_is_host(struct ipc_namespace *ns)
{
	return ns && ns == samspaces_lkm_ipcns_host;
}

/* the namespace the module serves as the host, the kernel's own when it has one */
struct ipc_namespace *samspaces_lkm_ipcns_host_ns(void)
{
	return samspaces_lkm_ipcns_host;
}

bool samspaces_lkm_ipcns_task_is_host(struct task_struct *task)
{
	return samspaces_lkm_ipcns_is_host(samspaces_lkm_ipcns_task_ns(task));
}

struct ipc_namespace *samspaces_lkm_ipcns_get(struct ipc_namespace *ns)
{
	if (ns)
		refcount_inc(samspaces_lkm_ipcns_refcount(ns));
	return ns;
}

struct ipc_namespace *samspaces_lkm_ipcns_get_not_zero(struct ipc_namespace *ns)
{
	if (!ns)
		return NULL;
	if (samspaces_lkm_ipcns_kernel_owned && ns != samspaces_lkm_ipcns_host) {
		struct samspaces_lkm_ipcns_entry *iter;
		unsigned long flags;
		bool alive = false;

		spin_lock_irqsave(&samspaces_lkm_ipcns_lock, flags);
		list_for_each_entry(iter, &samspaces_lkm_ipcns_list, node) {
			if (iter->ns == ns && !iter->retiring) {
				alive = refcount_inc_not_zero(
					samspaces_lkm_ipcns_refcount(ns));
				break;
			}
		}
		spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);
		return alive ? ns : NULL;
	}
	if (!refcount_inc_not_zero(samspaces_lkm_ipcns_refcount(ns)))
		return NULL;
	return ns;
}

__nocfi noinline void samspaces_lkm_ipcns_put(struct ipc_namespace *ns)
{
	struct samspaces_lkm_ipcns_entry *e = NULL, *iter;
	unsigned long flags;

	if (!ns)
		return;

	/* the kernel frees its own object, its put is the one that runs */
	if (samspaces_lkm_ipcns_kernel_owned) {
		samspaces_lkm_put_ipcns_call(ns);
		samspaces_lkm_ipcns_check_retire(ns);
		return;
	}

	if (!refcount_dec_and_test(samspaces_lkm_ipcns_refcount(ns)))
		return;

	/*
	 * the last nsproxy that used it is gone, so nothing can reach it any more.
	 * the host object is the one namespace the module itself owns
	 */
	if (ns == samspaces_lkm_ipcns_host) {
		samspaces_lkm_warn("ipcns %p: the host reference was dropped, keeping it\n",
			       ns);
		refcount_set(samspaces_lkm_ipcns_refcount(ns), 1);
		return;
	}

	spin_lock_irqsave(&samspaces_lkm_ipcns_lock, flags);
	list_for_each_entry(iter, &samspaces_lkm_ipcns_list, node) {
		if (iter->ns == ns) {
			e = iter;
			list_del_init(&e->node);
			if (e != &samspaces_lkm_ipcns_init_entry && !e->kernel_owned)
				atomic_dec(&samspaces_lkm_ipcns_child_cnt);
			break;
		}
	}
	spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);

	if (e && e != &samspaces_lkm_ipcns_init_entry && samspaces_lkm_ipcns_wq) {
		queue_work(samspaces_lkm_ipcns_wq, &e->retire_work);
		return;
	}

	if (e && e != &samspaces_lkm_ipcns_init_entry)
		kfree(e);

	synchronize_rcu();
	ds_free_ipc_ns(ns);
}

/*
 * proc_ns_operations: /proc/<pid>/ns/ipc
 */

struct ipc_namespace *samspaces_lkm_ipcns_task_ns(struct task_struct *task)
{
	struct ipc_namespace *ns = NULL;
	struct nsproxy *nsproxy;

	task_lock(task);
	nsproxy = samspaces_lkm_task_nsproxy(task);
	if (nsproxy)
		ns = samspaces_lkm_nsproxy_ipc_ns(nsproxy);
	task_unlock(task);

	if (!ns)
		ns = samspaces_lkm_ipcns_host;
	return ns;
}

static struct ns_common *samspaces_lkm_ipcns_get_task(struct task_struct *task)
{
	struct ipc_namespace *ns = NULL;
	struct nsproxy *nsproxy;

	task_lock(task);
	nsproxy = samspaces_lkm_task_nsproxy(task);
	if (nsproxy)
		ns = samspaces_lkm_nsproxy_ipc_ns(nsproxy);
	if (!ns)
		ns = samspaces_lkm_ipcns_host;
	ns = samspaces_lkm_ipcns_get_not_zero(ns);
	task_unlock(task);

	return ns ? (struct ns_common *)samspaces_lkm_ipcns_field(
			    ns, SAMSPACES_LKM_F_IPC_NS_NS)
		  : NULL;
}

static void samspaces_lkm_ipcns_put_common(struct ns_common *ns)
{
	samspaces_lkm_ipcns_put(to_ipc_ns(ns));
}

static int samspaces_lkm_ipcns_install(struct nsset *nsset, struct ns_common *new)
{
	struct nsproxy *nsproxy = nsset->nsproxy;
	struct ipc_namespace *old_ipc;
	struct ipc_namespace *ns = to_ipc_ns(new);

	samspaces_lkm_dbg("setns(ipc): %s[%d] -> ns=%p\n",
	       samspaces_lkm_task_comm(current), samspaces_lkm_task_pid(current), ns);
	samspaces_lkm_ipcns_trace("setns", ns);

	if (!ns_capable(samspaces_lkm_ipcns_user_ns(ns), CAP_SYS_ADMIN) ||
	    !ns_capable(nsset->cred->user_ns, CAP_SYS_ADMIN))
		return -EPERM;

	samspaces_lkm_exit_sem(current);
	old_ipc = samspaces_lkm_nsproxy_ipc_ns(nsproxy);
	samspaces_lkm_ipcns_get(ns);
	samspaces_lkm_nsproxy_set_ipc_ns(nsproxy, ns);
	if (old_ipc && samspaces_lkm_ipcns_is_ours(old_ipc))
		samspaces_lkm_ipcns_put(old_ipc);
	return 0;
}

static struct user_namespace *samspaces_lkm_ipcns_owner(struct ns_common *ns)
{
	return samspaces_lkm_ipcns_user_ns(to_ipc_ns(ns));
}

const struct proc_ns_operations samspaces_lkm_ipcns_ops = {
	.name = "ipc",
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	.type = CLONE_NEWIPC,
#endif
	.get = samspaces_lkm_ipcns_get_task,
	.put = samspaces_lkm_ipcns_put_common,
	.install = samspaces_lkm_ipcns_install,
	.owner = samspaces_lkm_ipcns_owner,
};

bool samspaces_lkm_ipcns_in_use(struct ipc_namespace *ns)
{
	int i;

	if (!ns)
		return false;

	for (i = 0; i < SAMSPACES_LKM_IPC_IDS_COUNT; i++) {
		struct ipc_ids *ids = samspaces_lkm_ipcns_ids(ns, i);
		bool used;

		down_read(&ids->rwsem);
		used = ids->in_use > 0;
		up_read(&ids->rwsem);
		if (used)
			return true;
	}
	return false;
}

struct ipc_namespace *samspaces_lkm_ipcns_current(void)
{
	struct nsproxy *nsproxy = samspaces_lkm_task_nsproxy(current);
	struct ipc_namespace *ns = nsproxy ? samspaces_lkm_nsproxy_ipc_ns(nsproxy) : NULL;

	return ns ? ns : samspaces_lkm_ipcns_host;
}

static bool samspaces_lkm_ipcns_ids_used(struct ipc_namespace *ns)
{
	int i;

	for (i = 0; i < SAMSPACES_LKM_IPC_IDS_COUNT; i++) {
		if (READ_ONCE(samspaces_lkm_ipcns_ids(ns, i)->in_use) > 0)
			return true;
	}
	return false;
}

bool samspaces_lkm_ipcns_ready(void)
{
	return samspaces_lkm_ipcns_host != NULL;
}

bool samspaces_lkm_ipcns_busy(void)
{
	struct samspaces_lkm_ipcns_entry *e;
	unsigned long flags;
	bool host_used = false;
	bool created_used = false;

	spin_lock_irqsave(&samspaces_lkm_ipcns_lock, flags);
	list_for_each_entry(e, &samspaces_lkm_ipcns_list, node) {
		if (!samspaces_lkm_ipcns_ids_used(e->ns))
			continue;
		if (e->ns == samspaces_lkm_ipcns_host) {
			host_used = true;
			break;
		}
		created_used = true;
	}
	spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);

	if (host_used)
		return true;

	return created_used && samspaces_lkm_any_task_ns_refs();
}

int samspaces_lkm_msgutil_init(void);
int samspaces_lkm_ipc_util_init(void);
void samspaces_lkm_ipc_proc_exit(void);

int samspaces_lkm_ipcns_init(void)
{
	int ret;

	ret = samspaces_lkm_msgutil_init();
	if (ret) {
		samspaces_lkm_err("msgutil init failed: %d\n", ret);
		return ret;
	}
	if (samspaces_lkm_caps.ipc_ns.owner != SAMSPACES_LKM_KERNEL ||
	    samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		ret = samspaces_lkm_ipc_util_init();
		if (ret) {
			samspaces_lkm_err("ipc util init failed: %d\n", ret);
			return ret;
		}
	}

	samspaces_lkm_ipcns_neutral_ops = samspaces_lkm_ns_ops_alias("ipc", CLONE_NEWIPC);
	if (!samspaces_lkm_ipcns_neutral_ops) {
		samspaces_lkm_err("cannot build neutral ipc ns ops\n");
		samspaces_lkm_ipc_proc_exit();
		return -ENOMEM;
	}

	samspaces_lkm_ipcns_wq = alloc_workqueue("samspaces_lkm_ipcns", WQ_UNBOUND, 0);
	if (!samspaces_lkm_ipcns_wq) {
		samspaces_lkm_ipc_proc_exit();
		return -ENOMEM;
	}

	shm_init_ns(&init_ipc_ns);

	samspaces_lkm_ipcns_host = &init_ipc_ns;
	
	samspaces_lkm_ipcns_host->ns.inum = PROC_IPC_INIT_INO;
	
	samspaces_lkm_ns_set_ops(&samspaces_lkm_ipcns_host->ns, &samspaces_lkm_ipcns_ops,
			     CLONE_NEWIPC);
	refcount_set(samspaces_lkm_ipcns_refcount(samspaces_lkm_ipcns_host), 1);
	samspaces_lkm_ipcns_set_user_ns(samspaces_lkm_ipcns_host,
				    samspaces_lkm_ks.init_user_ns);
	samspaces_lkm_ipcns_trace("host", samspaces_lkm_ipcns_host);

	samspaces_lkm_ipcns_init_entry.ns = samspaces_lkm_ipcns_host;
	INIT_LIST_HEAD(&samspaces_lkm_ipcns_init_entry.node);
	spin_lock_irq(&samspaces_lkm_ipcns_lock);
	list_add_tail(&samspaces_lkm_ipcns_init_entry.node, &samspaces_lkm_ipcns_list);
	spin_unlock_irq(&samspaces_lkm_ipcns_lock);

	samspaces_lkm_init_nsproxy = (struct nsproxy *)samspaces_lkm_sym("init_nsproxy");
	if (!samspaces_lkm_init_nsproxy) {
		samspaces_lkm_err("init_nsproxy not found\n");
		samspaces_lkm_ipcns_exit();
		return -ENODATA;
	}
	samspaces_lkm_ipcns_orig = samspaces_lkm_nsproxy_ipc_ns(samspaces_lkm_init_nsproxy);
	/*
	 * whether this kernel has ipc namespace wiring is a property of the running
	 * kernel, not of the config this module was built with: stock GKI turns it
	 * on, the device trees turn it off. a preprocessor choice puts us on the
	 * adopt branch there, where the field may not even exist, so the answer
	 * comes from the classification in ds_caps.c, which probes the image for
	 * ipcns_operations
	 */
	if (samspaces_lkm_caps.ipc_ns.owner == SAMSPACES_LKM_KERNEL &&
	    samspaces_lkm_nsproxy_ipc_ns(samspaces_lkm_init_nsproxy)) {
	/*
	 * the kernel's own init ipc namespace is the one every task already
	 * points at, so serve it rather than install a substitute. only the sysv
	 * and mqueue state has to be filled in, because the trees that turn
	 * CONFIG_IPC_NS on leave CONFIG_SYSVIPC off. the namespace itself stays
	 * the kernel's, which keeps its free_ipc_ns() and mq_open() consistent.
	 */
	samspaces_lkm_ipcns_kernel_owned = true;
	samspaces_lkm_ipcns_orig = samspaces_lkm_nsproxy_ipc_ns(samspaces_lkm_init_nsproxy);
	samspaces_lkm_ipcns_host = samspaces_lkm_ipcns_orig;
	/*
	 * only the half the kernel did not build, and only when the module is the
	 * one serving it: with SYSVIPC on the kernel ran
	 * msg_init_ns/sem_init_ns/shm_init_ns over this namespace at boot, and
	 * initialising an ids array twice trips __list_add_valid
	 */
	if (samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		msg_init_ns(samspaces_lkm_ipcns_host);
		sem_init_ns(samspaces_lkm_ipcns_host);
		shm_init_ns(samspaces_lkm_ipcns_host);
	}
	if (samspaces_lkm_mqueue_ready() &&
	    samspaces_lkm_mq_init_ns(samspaces_lkm_ipcns_host))
		samspaces_lkm_warn("host ipcns: mqueue mount failed, POSIX mqueue stays off\n");
	samspaces_lkm_ipcns_init_entry.ns = samspaces_lkm_ipcns_host;
	samspaces_lkm_ipcns_init_entry.kernel_owned = true;
	samspaces_lkm_info("host ipcns %p is the kernel's own, sysv=%s mqueue=%s\n",
		       samspaces_lkm_ipcns_host,
		       samspaces_lkm_owner_name(samspaces_lkm_caps.sysvipc.owner),
		       samspaces_lkm_owner_name(samspaces_lkm_caps.posix_mqueue.owner));
	} else {
		/*
		 * a tree can compile ipc namespaces and never wire them, which leaves
		 * the pointer null instead of the symbol absent. the load used to be
		 * refused there; serving our own keeps the features that do not need
		 * the kernel's object
		 */
		if (samspaces_lkm_caps.ipc_ns.owner == SAMSPACES_LKM_KERNEL) {
			samspaces_lkm_caps.ipc_ns.owner = SAMSPACES_LKM_MODULE;
			samspaces_lkm_caps.ipc_ns.reason = "the kernel carries ipc namespaces but wires none, the module serves its own";
			samspaces_lkm_warn("the kernel carries ipc namespaces but init_nsproxy has none, serving the module's own\n");
		}
		/*
		 * no ipc namespace in this kernel, so there is no field to install into
		 * either: the nsproxy pointers are laid out for the namespaces the tree
		 * enabled, and writing the slot ipc_ns would land on a neighbour. the
		 * module serves its own namespace out of its own tables
		 */
		samspaces_lkm_info("host ipcns %p served by the module, the kernel has no ipc namespace\n",
			       samspaces_lkm_ipcns_host);
	}

	if (samspaces_lkm_caps.sysvipc.owner != SAMSPACES_LKM_KERNEL)
		samspaces_lkm_ipc_sysctls_init();

	if (samspaces_lkm_ipcns_kernel_owned &&
	    samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE) {
		int err;

		if (!samspaces_lkm_ks.copy_ipcs || !samspaces_lkm_ks.put_ipc_ns) {
			samspaces_lkm_err("kernel ipcns hooks missing symbols (copy_ipcs=%p put_ipc_ns=%p)\n",
				      samspaces_lkm_ks.copy_ipcs,
				      samspaces_lkm_ks.put_ipc_ns);
			samspaces_lkm_ipcns_exit();
			return -ENODATA;
		}
		err = ds_hook_install(&samspaces_lkm_put_ipcns_hook, "put_ipc_ns",
				      "samspaces_lkm_put_ipcns_wrap",
				      (void **)&samspaces_lkm_put_ipcns_orig);
		if (err) {
			samspaces_lkm_err("put_ipc_ns hook failed: %d\n", err);
			samspaces_lkm_ipcns_exit();
			return err;
		}
		err = ds_hook_install(&samspaces_lkm_copy_ipcs_hook, "copy_ipcs",
				      "samspaces_lkm_copy_ipcs_wrap",
				      (void **)&samspaces_lkm_copy_ipcs_orig);
		if (err) {
			samspaces_lkm_err("copy_ipcs hook failed: %d\n", err);
			samspaces_lkm_ipcns_exit();
			return err;
		}
	}
	return 0;
}

__nocfi noinline void samspaces_lkm_ipcns_exit(void)
{
	struct samspaces_lkm_ipcns_entry *e;
	unsigned long flags;
	int leaked = 0;

	if (!samspaces_lkm_layout_trusted())
		return;

	if (samspaces_lkm_copy_ipcs_hook.live) {
		ds_hook_remove(&samspaces_lkm_copy_ipcs_hook);
		samspaces_lkm_copy_ipcs_orig = NULL;
	}
	if (samspaces_lkm_put_ipcns_hook.live) {
		ds_hook_remove(&samspaces_lkm_put_ipcns_hook);
		samspaces_lkm_put_ipcns_orig = NULL;
	}
	if (samspaces_lkm_ipcns_wq) {
		flush_workqueue(samspaces_lkm_ipcns_wq);
		destroy_workqueue(samspaces_lkm_ipcns_wq);
		samspaces_lkm_ipcns_wq = NULL;
	}

	samspaces_lkm_ipc_proc_exit();

	samspaces_lkm_ipc_sysctls_exit();

	if (samspaces_lkm_caps.ipc_ns.owner == SAMSPACES_LKM_KERNEL && samspaces_lkm_init_nsproxy &&
	    samspaces_lkm_ipcns_is_ours(
		    samspaces_lkm_nsproxy_ipc_ns(samspaces_lkm_init_nsproxy)))
		samspaces_lkm_nsproxy_set_ipc_ns(samspaces_lkm_init_nsproxy,
					     samspaces_lkm_ipcns_orig);
	samspaces_lkm_reset_task_ns_refs();

	rcu_barrier();

	for (;;) {
		spin_lock_irqsave(&samspaces_lkm_ipcns_lock, flags);
		if (list_empty(&samspaces_lkm_ipcns_list)) {
			spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);
			break;
		}
		e = list_first_entry(&samspaces_lkm_ipcns_list, struct samspaces_lkm_ipcns_entry, node);
		list_del_init(&e->node);
		if (!e->kernel_owned && e != &samspaces_lkm_ipcns_init_entry &&
		    !samspaces_lkm_ipcns_is_host(e->ns))
			atomic_dec(&samspaces_lkm_ipcns_child_cnt);
		spin_unlock_irqrestore(&samspaces_lkm_ipcns_lock, flags);

		if (e == &samspaces_lkm_ipcns_init_entry || samspaces_lkm_ipcns_is_host(e->ns)) {
			if (!samspaces_lkm_ipcns_in_use(e->ns))
				samspaces_lkm_ipcns_destroy_ids(e->ns);
			continue;
		}

		if (e->kernel_owned) {
			samspaces_lkm_ipcns_retire_kernel(e->ns);
			samspaces_lkm_put_ipcns_call(e->ns);
			kfree(e);
			continue;
		}

		if (samspaces_lkm_ns_stashed(&e->ns->ns) ||
		    refcount_read(samspaces_lkm_ipcns_refcount(e->ns)) > 0 ||
		    samspaces_lkm_ipcns_in_use(e->ns)) {
			
			samspaces_lkm_warn("ipcns %p neutralized+leaked (stashed=%p count=%d in_use=%d)\n",
				e->ns, samspaces_lkm_ns_stash_ptr(&e->ns->ns),
				refcount_read(samspaces_lkm_ipcns_refcount(e->ns)),
				samspaces_lkm_ipcns_in_use(e->ns) ? 1 : 0);
			samspaces_lkm_ns_neutralize(&e->ns->ns, samspaces_lkm_ipcns_neutral_ops);
			leaked++;
			continue;
		}

		ds_free_ipc_ns(e->ns);
		kfree(e);
	}

	rcu_barrier();

	if (leaked)
		samspaces_lkm_warn("%d ipcns leaked on unload\n", leaked);
}
