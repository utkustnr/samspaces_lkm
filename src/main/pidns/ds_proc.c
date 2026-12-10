// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/proc_fs.h>
#include <linux/proc_ns.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "hk_patch.h"
#include "ds_hook.h"
#include "ds.h"

SAMSPACES_LKM_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#include "ds_ipcns.h"
#include "ds_pidns.h"
#include "ds_proc.h"
#include "ds_nsops.h"
#include "proc_inode.h"

static struct inode_operations *samspaces_lkm_ns_dir_iops;
static const struct inode_operations *samspaces_lkm_ns_link_iops;
static const struct dentry_operations *samspaces_lkm_pid_dop;
static struct ds_hook samspaces_lkm_nsdir_hook;
static bool samspaces_lkm_proc_pinned;
static struct dentry *(*samspaces_lkm_orig_ns_lookup)(struct inode *dir,
					   struct dentry *dentry,
					   unsigned int flags);
static struct inode *(*samspaces_lkm_proc_pid_make_inode)(struct super_block *sb,
					       struct task_struct *task,
					       umode_t mode);

static const struct proc_ns_operations *samspaces_lkm_host_pid_ops;
static const struct proc_ns_operations *samspaces_lkm_host_pidfc_ops;
static const struct proc_ns_operations *samspaces_lkm_host_ipc_ops;

static __nocfi noinline struct dentry *samspaces_lkm_ns_instantiate(struct dentry *dentry,
					struct task_struct *task,
					const struct proc_ns_operations *ops)
{
	struct inode *inode;
	struct proc_inode *ei;

	if (!ops)
		return ERR_PTR(-ENOENT);

	inode = samspaces_lkm_proc_pid_make_inode(dentry->d_sb, task, S_IFLNK | S_IRWXUGO);
	if (!inode)
		return ERR_PTR(-ENOENT);

	ei = PROC_I(inode);
	inode->i_op = samspaces_lkm_ns_link_iops;
	ei->ns_ops = ops;

	if (samspaces_lkm_pid_dop)
		d_set_d_op(dentry, samspaces_lkm_pid_dop);

	return d_splice_alias(inode, dentry);
}

enum samspaces_lkm_ns_kind {
	SAMSPACES_LKM_NS_NONE = 0,
	SAMSPACES_LKM_NS_PID,
	SAMSPACES_LKM_NS_PID_FOR_CHILDREN,
	SAMSPACES_LKM_NS_IPC,
};

static enum samspaces_lkm_ns_kind samspaces_lkm_ns_name_kind(const char *name, unsigned int len)
{
	if (len == 3 && !memcmp(name, "pid", 3))
		return SAMSPACES_LKM_NS_PID;
	if (len == 16 && !memcmp(name, "pid_for_children", 16))
		return SAMSPACES_LKM_NS_PID_FOR_CHILDREN;
	if (len == 3 && !memcmp(name, "ipc", 3))
		return SAMSPACES_LKM_NS_IPC;
	return SAMSPACES_LKM_NS_NONE;
}

static SAMSPACES_LKM_ENTRY __nocfi noinline struct dentry *
samspaces_lkm_ns_lookup(struct inode *dir, struct dentry *dentry,
			unsigned int flags)
{
	enum samspaces_lkm_ns_kind kind;
	struct task_struct *task;
	struct dentry *res;

	res = ds_hook_call_orig(&samspaces_lkm_nsdir_hook, samspaces_lkm_orig_ns_lookup)(
		dir, dentry, flags);
	ds_hook_leave(&samspaces_lkm_nsdir_hook);
	if (!IS_ERR(res) || PTR_ERR(res) != -ENOENT)
		return res;

	kind = samspaces_lkm_ns_name_kind(dentry->d_name.name, dentry->d_name.len);
	if (!kind)
		return res;

	task = get_proc_task(dir);
	if (!task)
		return ERR_PTR(-ENOENT);

	samspaces_lkm_dbg("proc ns lookup: %s[%d] name=%.*s kind=%d\n",
	       samspaces_lkm_task_comm(task), samspaces_lkm_task_pid(task),
	       (int)dentry->d_name.len, dentry->d_name.name, (int)kind);

	if (kind == SAMSPACES_LKM_NS_IPC) {
		res = samspaces_lkm_ns_instantiate(dentry, task,
					samspaces_lkm_ipcns_task_is_host(task)
						? samspaces_lkm_host_ipc_ops
						: &samspaces_lkm_ipcns_ops);
	} else {
		struct pid_namespace *ns;
		bool ours;

		if (kind == SAMSPACES_LKM_NS_PID_FOR_CHILDREN) {
			ns = samspaces_lkm_pidns_task_for_children(task);
			ours = samspaces_lkm_pidns_is_ours(ns);
		} else {
			rcu_read_lock();
			ns = task_active_pid_ns(task);
			ours = samspaces_lkm_pidns_is_ours(ns);
			rcu_read_unlock();
		}

		if (ours)
			res = samspaces_lkm_ns_instantiate(
				dentry, task,
				(kind == SAMSPACES_LKM_NS_PID_FOR_CHILDREN)
					? &samspaces_lkm_pidns_for_children_ops
					: &samspaces_lkm_pidns_ops);
		else
			res = samspaces_lkm_ns_instantiate(
				dentry, task,
				(kind == SAMSPACES_LKM_NS_PID_FOR_CHILDREN)
					? samspaces_lkm_host_pidfc_ops
					: samspaces_lkm_host_pid_ops);
	}

	put_task_struct(task);
	return res;
}

static int samspaces_lkm_proc_steal_ns_link_iops(void)
{
	struct path path;
	int ret;

	ret = kern_path("/proc/self/ns/mnt", 0, &path);
	if (ret) {
		samspaces_lkm_err("cannot open /proc/self/ns/mnt: %d\n", ret);
		return ret;
	}

	samspaces_lkm_ns_link_iops = d_inode(path.dentry)->i_op;
	path_put(&path);

	if (!samspaces_lkm_ns_link_iops || !samspaces_lkm_ns_link_iops->get_link) {
		samspaces_lkm_err("unexpected ns link inode ops\n");
		return -ENODATA;
	}

	return 0;
}

// pid/ipc entries use the fake ns, host entries share init identity
int samspaces_lkm_proc_init(void)
{
	int ret;

	samspaces_lkm_ns_dir_iops =
		(struct inode_operations *)samspaces_lkm_sym("proc_ns_dir_inode_operations");
	samspaces_lkm_pid_dop =
		(const struct dentry_operations *)samspaces_lkm_sym("pid_dentry_operations");
	samspaces_lkm_proc_pid_make_inode =
		(typeof(samspaces_lkm_proc_pid_make_inode))samspaces_lkm_sym("proc_pid_make_inode");

	if (!samspaces_lkm_ns_dir_iops || !samspaces_lkm_proc_pid_make_inode) {
		samspaces_lkm_err("proc symbols missing\n");
		return -ENODATA;
	}

	ret = samspaces_lkm_ns_ops_host_init();
	if (ret) {
		samspaces_lkm_err("cannot build host pid ns placeholder: %d\n", ret);
		return ret;
	}
	samspaces_lkm_host_pid_ops = samspaces_lkm_ns_ops_host_pid();
	samspaces_lkm_host_pidfc_ops = samspaces_lkm_ns_ops_host_pid_for_children();
	samspaces_lkm_host_ipc_ops = &samspaces_lkm_ipcns_ops;
	if (!samspaces_lkm_host_pid_ops || !samspaces_lkm_host_pidfc_ops || !samspaces_lkm_host_ipc_ops) {
		samspaces_lkm_err("host ns ops missing\n");
		return -ENODATA;
	}

	ret = samspaces_lkm_proc_steal_ns_link_iops();
	if (ret)
		return ret;

	samspaces_lkm_orig_ns_lookup = samspaces_lkm_ns_dir_iops->lookup;
	if (!samspaces_lkm_orig_ns_lookup) {
		samspaces_lkm_err("proc_ns_dir_inode_operations.lookup is NULL\n");
		return -ENODATA;
	}

	/*
	 * the field in the const table first, which leaves the function's bytes
	 * alone. a page that refuses the write falls through to the entry routes
	 */
	ret = ds_hook_install_slot(&samspaces_lkm_nsdir_hook,
				   (void **)&samspaces_lkm_ns_dir_iops->lookup,
				   samspaces_lkm_ns_lookup, "proc_ns_dir_lookup",
				   "samspaces_lkm_ns_lookup",
				   (void **)&samspaces_lkm_orig_ns_lookup);
	if (ret) {
		samspaces_lkm_warn("proc ns hook: no route took it (%d), /proc/<pid>/ns/{pid,ipc} stay absent\n",
			       ret);
		samspaces_lkm_orig_ns_lookup = NULL;
		samspaces_lkm_pidns_sysctl_init();
		return 0;
	}

	samspaces_lkm_info("proc ns lookup hooked on the %s route (orig=0x%016lx)\n",
		ds_hook_route_name(samspaces_lkm_nsdir_hook.route),
		(unsigned long)samspaces_lkm_orig_ns_lookup);

	if (!try_module_get(THIS_MODULE)) {
		samspaces_lkm_err("cannot pin module for the ns hook\n");
		ds_hook_remove(&samspaces_lkm_nsdir_hook);
		samspaces_lkm_orig_ns_lookup = NULL;
		return -EBUSY;
	}
	samspaces_lkm_proc_pinned = true;
	samspaces_lkm_dbg("ns hook is permanent: module pinned (rmmod -> -EBUSY)\n");

	/*
	 * ns_last_pid needs the sysctl helpers the ipc side resolves, and this
	 * runs after samspaces_lkm_ipcns_init()
	 */
	samspaces_lkm_pidns_sysctl_init();
	return 0;
}

bool samspaces_lkm_proc_ready(void)
{
	return samspaces_lkm_nsdir_hook.live;
}

void samspaces_lkm_proc_exit(void)
{
	samspaces_lkm_pidns_sysctl_exit();

	if (samspaces_lkm_nsdir_hook.live) {
		ds_hook_remove(&samspaces_lkm_nsdir_hook);
		samspaces_lkm_orig_ns_lookup = NULL;
	}
	if (samspaces_lkm_proc_pinned) {
		samspaces_lkm_proc_pinned = false;
		module_put(THIS_MODULE);
	}
}
