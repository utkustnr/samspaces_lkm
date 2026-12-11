// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */
#ifndef SAMSPACES_LKM_IPC_MQUEUE_COMPAT_H
#define SAMSPACES_LKM_IPC_MQUEUE_COMPAT_H

#include <linux/types.h>
#include "ds_ksym.h"
#include <linux/ipc_namespace.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/user_namespace.h>
#include <linux/netlink.h>
#include <linux/hrtimer.h>
#include <linux/slab.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif

#include "ds_caps.h"

/*
 * vfs entry points that gained an argument on the way to 6.6, plus the inode
 * timestamp helpers 6.6 introduced. an argument count is not something a
 * runtime capability can select, so the shape is folded here and every call
 * site keeps one spelling. the mapping argument is a user namespace from 5.12
 * to 6.2 and an id mapping from 6.3 on, and samspaces_lkm_caps.idmap_none holds the
 * right one for each.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#define SAMSPACES_LKM_MQ_IDMAP_ARG		struct mnt_idmap *idmap,
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#define SAMSPACES_LKM_MQ_IDMAP_ARG		struct user_namespace *mnt_userns,
#else
#define SAMSPACES_LKM_MQ_IDMAP_ARG
#endif

void samspaces_lkm_mq_inode_init_ts(struct inode *inode);

static inline void samspaces_lkm_mq_inode_touch(struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	inode_set_atime_to_ts(inode, inode_set_ctime_current(inode));
#else
	inode->i_atime = inode->i_ctime = current_time(inode);
#endif
}

static inline void *samspaces_lkm_mq_alloc_inode(struct super_block *sb,
					     struct kmem_cache *cache)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	return alloc_inode_sb(sb, cache, GFP_KERNEL);
#else
	return kmem_cache_alloc(cache, GFP_KERNEL);
#endif
}

static inline int samspaces_lkm_mq_inode_permission(struct dentry *dentry, int acc)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return inode_permission(samspaces_lkm_caps.idmap_none, d_inode(dentry), acc);
#else
	return inode_permission(d_inode(dentry), acc);
#endif
}

static inline int samspaces_lkm_mq_vfs_unlink(struct dentry *dentry)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return vfs_unlink(samspaces_lkm_caps.idmap_none,
			  d_inode(dentry->d_parent), dentry, NULL);
#else
	return vfs_unlink(d_inode(dentry->d_parent), dentry, NULL);
#endif
}

extern typeof(&getname) samspaces_lkm_p_getname;
extern struct filename *(*samspaces_lkm_p_getname_uflags)(const char __user *filename,
						      int uflags);
extern typeof(&putname) samspaces_lkm_p_putname;
extern typeof(&get_next_ino) samspaces_lkm_p_get_next_ino;
extern typeof(&vfs_mkobj) samspaces_lkm_p_vfs_mkobj;
extern typeof(&fs_context_for_mount) samspaces_lkm_p_fs_context_for_mount;
extern typeof(&get_tree_keyed) samspaces_lkm_p_get_tree_keyed;
extern struct dentry *(*samspaces_lkm_p_d_alloc)(struct dentry *parent,
						 const struct qstr *name);
extern struct dentry *(*samspaces_lkm_p_d_lookup)(const struct dentry *parent,
						  const struct qstr *name);
/*
 * rlimit ucounts. 5.10 does not have the machinery at all (no
 * current_ucounts(), no UCOUNT_RLIMIT_MSGQUEUE, get_ucounts and put_ucounts are
 * static with a different shape), so the shim resolves what the running kernel
 * has and reports the rest as "not accounted" by handing back no ucounts. the
 * type argument of the original helpers does not survive into this interface
 * because its enum is named per branch.
 */
struct ucounts *samspaces_lkm_mq_ucounts_get(void);
long samspaces_lkm_mq_ucounts_charge(struct ucounts *ucounts, unsigned long bytes);
void samspaces_lkm_mq_ucounts_uncharge(struct ucounts *ucounts, unsigned long bytes);
void samspaces_lkm_mq_ucounts_put(struct ucounts *ucounts);
/*
 * 6.18 replaced netlink_getsockbyfilp(struct file *) with
 * netlink_getsockbyfd(int fd): the caller holds the fd, so the fd form is
 * preferred when the running kernel carries it
 */
/*
 * the kernel declares these itself before 6.18, the shim defines them on
 * every version, so the declarations live here for the versions that need them
 */
struct sock;
struct file;
extern struct sock *(*samspaces_lkm_p_netlink_getsockbyfilp)(struct file *filp);
extern struct sock *(*samspaces_lkm_p_netlink_getsockbyfd)(int fd);
extern typeof(&netlink_attachskb) samspaces_lkm_p_netlink_attachskb;
extern typeof(&netlink_sendskb) samspaces_lkm_p_netlink_sendskb;
extern typeof(&netlink_detachskb) samspaces_lkm_p_netlink_detachskb;
extern typeof(&schedule_hrtimeout_range_clock) samspaces_lkm_p_schedule_hrtimeout_range_clock;
#ifdef CONFIG_COMPAT
extern typeof(&get_compat_sigevent) samspaces_lkm_p_get_compat_sigevent;
#define get_compat_sigevent(e, u) samspaces_lkm_mq_get_compat_sigevent((e), (u))
#endif

/* 6.18 replaced getname(name) with getname_uflags(name, 0) */
struct filename *samspaces_lkm_getname(const char __user *name);
/*
 * every runtime resolved pointer is called from an out of line wrapper. old
 * CFI cannot see through an inlined helper, and the annotation only covers the
 * function body it is placed on
 */
void samspaces_lkm_mq_putname(struct filename *name);
unsigned int samspaces_lkm_mq_get_next_ino(void);
int samspaces_lkm_mq_vfs_mkobj(struct dentry *dentry, umode_t mode,
			   int (*f)(struct dentry *, umode_t, void *), void *data);
struct fs_context *samspaces_lkm_mq_fs_context_for_mount(
				struct file_system_type *type, unsigned int sb_flags);
int samspaces_lkm_mq_get_tree_keyed(struct fs_context *fc,
				int (*fill_super)(struct super_block *sb,
						  struct fs_context *fc),
				void *key);
struct sock *samspaces_lkm_mq_netlink_getsockbyfilp(struct file *filp);
struct sock *samspaces_lkm_mq_netlink_getsockbyfd(int fd);
int samspaces_lkm_mq_netlink_attachskb(struct sock *sk, struct sk_buff *skb,
				   long *timeo, struct sock *ssk);
int samspaces_lkm_mq_netlink_sendskb(struct sock *sk, struct sk_buff *skb);
void samspaces_lkm_mq_netlink_detachskb(struct sock *sk, struct sk_buff *skb);
int samspaces_lkm_mq_schedule_hrtimeout_range_clock(ktime_t *expires, u64 delta,
						const enum hrtimer_mode mode,
						clockid_t clock_id);
#ifdef CONFIG_COMPAT
int samspaces_lkm_mq_get_compat_sigevent(struct sigevent *event,
				     const struct compat_sigevent __user *u);
#endif

#define putname(n)			samspaces_lkm_mq_putname(n)
#define get_next_ino()			samspaces_lkm_mq_get_next_ino()
#define vfs_mkobj(d, m, f, a)		samspaces_lkm_mq_vfs_mkobj((d), (m), (f), (a))
#define fs_context_for_mount(t, f)	samspaces_lkm_mq_fs_context_for_mount((t), (f))
#define get_tree_keyed(c, f, k)		samspaces_lkm_mq_get_tree_keyed((c), (f), (k))
#define put_ucounts(u)			samspaces_lkm_mq_ucounts_put(u)
#define netlink_getsockbyfilp(f)	samspaces_lkm_mq_netlink_getsockbyfilp(f)
#define netlink_attachskb(s, b, t, ss)	samspaces_lkm_mq_netlink_attachskb((s), (b), (t), (ss))
#define netlink_sendskb(s, b)		samspaces_lkm_mq_netlink_sendskb((s), (b))
#define netlink_detachskb(s, b)		samspaces_lkm_mq_netlink_detachskb((s), (b))
#define schedule_hrtimeout_range_clock(e, d, m, c) \
					samspaces_lkm_mq_schedule_hrtimeout_range_clock((e), (d), (m), (c))

#define simple_statfs		samspaces_lkm_mq_simple_statfs
#define simple_lookup		samspaces_lkm_mq_simple_lookup
#define kill_litter_super	samspaces_lkm_mq_kill_sb

extern const struct dentry_operations samspaces_lkm_mq_dops;
int samspaces_lkm_mq_simple_statfs(struct dentry *dentry, struct kstatfs *buf);
struct dentry *samspaces_lkm_mq_simple_lookup(struct inode *dir,
					  struct dentry *dentry,
					  unsigned int flags);
void samspaces_lkm_mq_kill_sb(struct super_block *sb);

int samspaces_lkm_mqueue_shim_init(void);
bool samspaces_lkm_mqueue_ready(void);
void samspaces_lkm_mqueue_shim_retract(void);

#define SAMSPACES_LKM_DFLT_QUEUESMAX	256
#define SAMSPACES_LKM_MIN_MSGMAX		1
#define SAMSPACES_LKM_DFLT_MSG		10U
#define SAMSPACES_LKM_DFLT_MSGMAX		10
#define SAMSPACES_LKM_HARD_MSGMAX		65536
#define SAMSPACES_LKM_MIN_MSGSIZEMAX	128
#define SAMSPACES_LKM_DFLT_MSGSIZE		8192U
#define SAMSPACES_LKM_DFLT_MSGSIZEMAX	8192
#define SAMSPACES_LKM_HARD_MSGSIZEMAX	(16 * 1024 * 1024)

int samspaces_lkm_mq_init_ns(struct ipc_namespace *ns);
void samspaces_lkm_mq_clear_sbinfo(struct ipc_namespace *ns);
void samspaces_lkm_mq_put_mnt(struct ipc_namespace *ns);
int __init samspaces_lkm_mqueue_fs_init(void);
void samspaces_lkm_mqueue_fs_exit(void);

bool samspaces_lkm_setup_mq_sysctls(struct ipc_namespace *ns);
void samspaces_lkm_retire_mq_sysctls(struct ipc_namespace *ns);

#endif
