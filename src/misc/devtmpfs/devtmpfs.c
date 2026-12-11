// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * devtmpfs, ported from drivers/base/devtmpfs.c (android16-6.12) because this
 * device kernel is built with CONFIG_DEVTMPFS off.
 *
 * The shape is upstream's. An internal mount holds the node tree, a kernel
 * thread owns it, and the driver core feeds it one request per device. A mount
 * of "devtmpfs" by anyone returns that same superblock, which is what makes it
 * one /dev for the whole system.
 *
 * Four things differ from upstream, all deliberate.
 *
 *   - Upstream mounts the result over /dev during boot. This module is loaded
 *     long after the platform's device manager has built /dev, and mounting over
 *     it would hide the nodes already there, labels included. The filesystem is
 *     registered and fully usable, and nothing is mounted by itself.
 *   - Upstream resolves the names the driver core reports as relative paths
 *     inside a chroot its worker thread makes for itself. That needs
 *     ksys_unshare(), init_mount() and init_chroot(), and the first version of
 *     this port found out why it cannot be copied: path_init() returns early for
 *     the string "/" without following the mount just put there, so the chroot
 *     silently did not happen and every node landed in the host root. The names
 *     are walked as dentries inside the internal mount here, which cannot
 *     resolve anywhere else.
 *   - Upstream is built in and never tears down. This keeps a reference to the
 *     module in the superblock (.owner below), which is the kernel's own way of
 *     saying "my superblock points at my memory": rmmod is refused while any
 *     mount of devtmpfs is still alive, including one that was lazily unmounted
 *     and is waiting for its deferred cleanup. The internal mount is what keeps
 *     a superblock alive in the quiet case, so it is dropped by an explicit
 *     release step (/sys/module/samspaces_devtmpfs/parameters/release) before
 *     unloading, the same discipline as unmounting a filesystem before rmmod.
 *   - Upstream sees every device register from early boot. This walks the
 *     devices that already exist first, through devices_kset.
 *
 * devtmpfs_create_node() and devtmpfs_delete_node() are what device_add() and
 * device_del() call, and those two calls are compiled out with the same option,
 * so this hooks those two functions instead. device_get_devnode() lives in
 * drivers/base/core.c and is present either way, so it is called, not ported.
 */

#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/device.h>
#include <linux/kobject.h>
#include <linux/kthread.h>
#include <linux/wait.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/shmem_fs.h>
#include <linux/mount.h>
#include <uapi/linux/mount.h>
#include <linux/stat.h>
#include <linux/mnt_idmapping.h>
#include <linux/uaccess.h>

#include "misc.h"
#include "misc_proc.h"
#include "ds_hook.h"
#include "devtmpfs.h"

SAMSPACES_DEVTMPFS_ENTRY __nocfi noinline int samspaces_devtmpfs_device_add(struct device *dev);
SAMSPACES_DEVTMPFS_ENTRY __nocfi noinline void samspaces_devtmpfs_device_del(struct device *dev);

struct samspaces_devtmpfs_ksym {
	struct vfsmount *(*vfs_kern_mount)(struct file_system_type *type, int flags,
					   const char *name, void *data);
	int (*register_filesystem)(struct file_system_type *fs);
	int (*unregister_filesystem)(struct file_system_type *fs);
	int (*reconfigure_single)(struct super_block *s, int flags, void *data);
	void (*deactivate_locked_super)(struct super_block *s);
	void (*kern_unmount)(struct vfsmount *mnt);
	int (*shmem_init_fs_context)(struct fs_context *fc);
	void (*kill_litter_super)(struct super_block *sb);

	struct dentry *(*lookup_one_len)(const char *name, struct dentry *base, int len);
	/* namespaced export (VFS_internal_...), so resolved rather than imported */
	struct dentry *(*dget_parent)(struct dentry *dentry);
	int (*vfs_mknod)(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, umode_t mode, dev_t dev);
	int (*vfs_mkdir)(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, umode_t mode);
	int (*notify_change)(struct mnt_idmap *idmap, struct dentry *dentry,
			     struct iattr *attr, struct inode **delegated_inode);
	int (*vfs_unlink)(struct mnt_idmap *idmap, struct inode *dir,
			  struct dentry *dentry, struct inode **delegated_inode);
	int (*vfs_rmdir)(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry);
	int (*vfs_getattr)(const struct path *path, struct kstat *stat,
			   u32 request_mask, unsigned int query_flags);

	const char *(*device_get_devnode)(const struct device *dev, umode_t *mode,
					  kuid_t *uid, kgid_t *gid, const char **tmp);
	const struct class *block_class;
	/* every device the driver core knows, walked once to fill the tree */
	struct kset *devices_kset;
	struct mnt_idmap *nop_mnt_idmap;
};

static struct samspaces_devtmpfs_ksym samspaces_devtmpfs_ks;

static struct task_struct *samspaces_devtmpfs_thread;
static struct vfsmount *samspaces_devtmpfs_mnt;
static bool samspaces_devtmpfs_registered;
static atomic_long_t samspaces_devtmpfs_nodes = ATOMIC_LONG_INIT(0);

static struct ds_hook samspaces_devtmpfs_add_hook;
static struct ds_hook samspaces_devtmpfs_del_hook;
static int (*samspaces_devtmpfs_add_orig)(struct device *dev);
static void (*samspaces_devtmpfs_del_orig)(struct device *dev);

/* upstream's is_blockdev(), which is a static inline in drivers/base/base.h */
static bool samspaces_devtmpfs_is_blockdev(struct device *dev)
{
	return samspaces_devtmpfs_ks.block_class &&
	       dev->class == samspaces_devtmpfs_ks.block_class;
}

static DEFINE_SPINLOCK(samspaces_devtmpfs_req_lock);

struct samspaces_devtmpfs_req {
	struct samspaces_devtmpfs_req *next;
	struct completion done;
	int err;
	const char *name;
	umode_t mode;	/* 0 means delete */
	kuid_t uid;
	kgid_t gid;
	struct device *dev;
};

static struct samspaces_devtmpfs_req *samspaces_devtmpfs_requests;

/* mount setup against teardown, so a release cannot kill the superblock mid mount */
static DEFINE_MUTEX(samspaces_devtmpfs_lock);
static atomic_t samspaces_devtmpfs_active = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(samspaces_devtmpfs_active_wq);
static bool samspaces_devtmpfs_init_done;

static SAMSPACES_DEVTMPFS_ENTRY struct dentry *
samspaces_devtmpfs_public_mount(struct file_system_type *fs_type,
				int flags, const char *dev_name,
				void *data)
{
	struct super_block *s;
	struct dentry *root;
	int err;

	mutex_lock(&samspaces_devtmpfs_lock);

	if (!samspaces_devtmpfs_mnt) {
		mutex_unlock(&samspaces_devtmpfs_lock);
		return ERR_PTR(-ENODEV);
	}

	/* one instance for the whole system, the internal superblock */
	s = samspaces_devtmpfs_mnt->mnt_sb;
	atomic_inc(&s->s_active);
	down_write(&s->s_umount);
	/* keep the shared superblock writable for kthread device hotplug */
	err = samspaces_devtmpfs_ks.reconfigure_single(s, flags & ~SB_RDONLY, data);
	if (err < 0) {
		samspaces_devtmpfs_ks.deactivate_locked_super(s);
		mutex_unlock(&samspaces_devtmpfs_lock);
		return ERR_PTR(err);
	}

	root = dget(s->s_root);
	mutex_unlock(&samspaces_devtmpfs_lock);

	return root;
}

static struct file_system_type samspaces_devtmpfs_internal_type = {
	.name		= "devtmpfs",
	.init_fs_context = NULL,	/* filled in from the kernel's shmem */
	.kill_sb	= NULL,
	/* alloc_super() refs the type owner and deactivate puts it back, so a live sb pins the module */
	.owner		= THIS_MODULE,
};

static struct file_system_type samspaces_devtmpfs_type = {
	.name		= "devtmpfs",
	.mount		= samspaces_devtmpfs_public_mount,
	.owner		= THIS_MODULE,
};

static int samspaces_devtmpfs_submit(struct samspaces_devtmpfs_req *req,
				     const char *tmp)
{
	struct task_struct *thread;

	init_completion(&req->done);

	spin_lock(&samspaces_devtmpfs_req_lock);
	thread = samspaces_devtmpfs_thread;
	if (!thread) {
		spin_unlock(&samspaces_devtmpfs_req_lock);
		kfree(tmp);
		return -ENODEV;
	}
	req->next = samspaces_devtmpfs_requests;
	samspaces_devtmpfs_requests = req;
	wake_up_process(thread);
	spin_unlock(&samspaces_devtmpfs_req_lock);

	wait_for_completion(&req->done);

	kfree(tmp);

	return req->err;
}

static int samspaces_devtmpfs_create_node(struct device *dev)
{
	const char *tmp = NULL;
	struct samspaces_devtmpfs_req req;

	if (!READ_ONCE(samspaces_devtmpfs_thread))
		return 0;

	req.mode = 0;
	req.uid = GLOBAL_ROOT_UID;
	req.gid = GLOBAL_ROOT_GID;
	req.name = samspaces_devtmpfs_ks.device_get_devnode(dev, &req.mode, &req.uid,
							    &req.gid, &tmp);
	if (!req.name)
		return -ENOMEM;

	if (req.mode == 0)
		req.mode = 0600;
	if (samspaces_devtmpfs_is_blockdev(dev))
		req.mode |= S_IFBLK;
	else
		req.mode |= S_IFCHR;

	req.dev = dev;

	return samspaces_devtmpfs_submit(&req, tmp);
}

static int samspaces_devtmpfs_delete_node(struct device *dev)
{
	const char *tmp = NULL;
	struct samspaces_devtmpfs_req req;

	if (!READ_ONCE(samspaces_devtmpfs_thread))
		return 0;

	req.name = samspaces_devtmpfs_ks.device_get_devnode(dev, NULL, NULL, NULL, &tmp);
	if (!req.name)
		return -ENOMEM;

	req.mode = 0;
	req.dev = dev;

	return samspaces_devtmpfs_submit(&req, tmp);
}

/* a request can still be queued after the unhook, so fail what is left */
static void samspaces_devtmpfs_drain(void)
{
	struct samspaces_devtmpfs_req *req, *next;

	spin_lock(&samspaces_devtmpfs_req_lock);
	req = samspaces_devtmpfs_requests;
	samspaces_devtmpfs_requests = NULL;
	spin_unlock(&samspaces_devtmpfs_req_lock);

	while (req) {
		next = req->next;
		req->err = -ENODEV;
		complete(&req->done);
		req = next;
	}
}

/* walk the name inside the internal mount, optionally create dirs, return the leaf length and its parent */
static int samspaces_devtmpfs_parent(const char *name, bool create,
				     struct dentry **parent_out,
				     const char **leaf_out)
{
	struct dentry *parent = dget(samspaces_devtmpfs_mnt->mnt_root);
	const char *s = name;
	int err = 0;

	for (;;) {
		const char *slash = strchr(s, '/');
		int len = slash ? (int)(slash - s) : (int)strlen(s);
		struct dentry *next;

		if (!len) {
			err = -EINVAL;
			break;
		}

		if (!slash) {
			/* the last component is the caller's to create */
			*parent_out = parent;
			*leaf_out = s;
			return len;
		}

		inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
		next = samspaces_devtmpfs_ks.lookup_one_len(s, parent, len);
		if (IS_ERR(next)) {
			inode_unlock(d_inode(parent));
			err = PTR_ERR(next);
			break;
		}

		if (d_really_is_negative(next)) {
			if (!create) {
				err = -ENOENT;
			} else {
				err = samspaces_devtmpfs_ks.vfs_mkdir(
					samspaces_devtmpfs_ks.nop_mnt_idmap,
					d_inode(parent), next, 0755);
				if (!err)
					/* mark as kernel-created inode */
					d_inode(next)->i_private = &samspaces_devtmpfs_thread;
			}
		} else if (!d_is_dir(next)) {
			err = -ENOTDIR;
		}
		inode_unlock(d_inode(parent));

		dput(parent);
		if (err) {
			/* parent is already released, a break would drop it twice */
			dput(next);
			return err;
		}

		parent = next;
		s = slash + 1;
	}

	dput(parent);

	return err;
}

static int samspaces_devtmpfs_handle_create(const char *nodename, umode_t mode,
					    kuid_t uid, kgid_t gid, struct device *dev)
{
	struct dentry *parent, *dentry;
	const char *leaf;
	int len, err;

	len = samspaces_devtmpfs_parent(nodename, true, &parent, &leaf);
	if (len < 0)
		return len;

	inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
	dentry = samspaces_devtmpfs_ks.lookup_one_len(leaf, parent, len);
	if (IS_ERR(dentry)) {
		err = PTR_ERR(dentry);
		goto out_unlock;
	}

	err = samspaces_devtmpfs_ks.vfs_mknod(samspaces_devtmpfs_ks.nop_mnt_idmap,
					      d_inode(parent), dentry,
					      mode, dev->devt);
	if (!err) {
		struct iattr newattrs = {};

		newattrs.ia_mode = mode;
		newattrs.ia_uid = uid;
		newattrs.ia_gid = gid;
		newattrs.ia_valid = ATTR_MODE | ATTR_UID | ATTR_GID;
		/* notify_change wants the affected inode locked by its caller */
		inode_lock(d_inode(dentry));
		samspaces_devtmpfs_ks.notify_change(samspaces_devtmpfs_ks.nop_mnt_idmap,
						    dentry, &newattrs, NULL);
		inode_unlock(d_inode(dentry));

		/* mark as kernel-created inode */
		d_inode(dentry)->i_private = &samspaces_devtmpfs_thread;
		atomic_long_inc(&samspaces_devtmpfs_nodes);
	}

	dput(dentry);
out_unlock:
	inode_unlock(d_inode(parent));
	dput(parent);

	return err;
}

/* remove the dirs a node left behind, consumes the reference handed in */
static void samspaces_devtmpfs_prune(struct dentry *dir)
{
	struct dentry *root = samspaces_devtmpfs_mnt->mnt_root;

	while (dir && dir != root) {
		struct dentry *up;
		int err;

		if (!d_really_is_positive(dir) ||
		    d_inode(dir)->i_private != &samspaces_devtmpfs_thread)
			break;

		up = samspaces_devtmpfs_ks.dget_parent(dir);
		if (up == dir) {
			dput(up);
			break;
		}
		inode_lock_nested(d_inode(up), I_MUTEX_PARENT);
		if (dir->d_parent == up && !d_unhashed(dir) &&
		    d_really_is_positive(dir) && !IS_DEADDIR(d_inode(dir)) &&
		    d_inode(dir)->i_private == &samspaces_devtmpfs_thread)
			err = samspaces_devtmpfs_ks.vfs_rmdir(
				samspaces_devtmpfs_ks.nop_mnt_idmap,
				d_inode(up), dir);
		else
			err = -ENOENT;
		inode_unlock(d_inode(up));

		dput(dir);
		dir = up;
		if (err)
			break;
	}

	dput(dir);
}

static int samspaces_devtmpfs_mynode(struct device *dev, struct inode *inode,
				     struct kstat *stat)
{
	/* did we create it */
	if (inode->i_private != &samspaces_devtmpfs_thread)
		return 0;

	/* does the dev_t match */
	if (samspaces_devtmpfs_is_blockdev(dev)) {
		if (!S_ISBLK(stat->mode))
			return 0;
	} else {
		if (!S_ISCHR(stat->mode))
			return 0;
	}

	if (stat->rdev != dev->devt)
		return 0;

	/* ours */
	return 1;
}

static int samspaces_devtmpfs_handle_remove(const char *nodename, struct device *dev)
{
	struct dentry *parent, *dentry;
	const char *leaf;
	int len, err, deleted = 0;

	len = samspaces_devtmpfs_parent(nodename, false, &parent, &leaf);
	if (len < 0)
		return len;

	inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
	dentry = samspaces_devtmpfs_ks.lookup_one_len(leaf, parent, len);
	if (IS_ERR(dentry)) {
		err = PTR_ERR(dentry);
		goto out_unlock;
	}

	if (d_really_is_positive(dentry)) {
		struct kstat stat;
		struct path p = { .mnt = samspaces_devtmpfs_mnt, .dentry = dentry };

		err = samspaces_devtmpfs_ks.vfs_getattr(&p, &stat,
							STATX_TYPE | STATX_MODE,
							AT_STATX_SYNC_AS_STAT);
		if (!err && samspaces_devtmpfs_mynode(dev, d_inode(dentry), &stat)) {
			struct iattr newattrs = {};

			/*
			 * before unlinking this node, reset permissions
			 * of possible references like hardlinks
			 */
			newattrs.ia_uid = GLOBAL_ROOT_UID;
			newattrs.ia_gid = GLOBAL_ROOT_GID;
			newattrs.ia_mode = stat.mode & ~0777;
			newattrs.ia_valid = ATTR_UID | ATTR_GID | ATTR_MODE;
			inode_lock(d_inode(dentry));
			samspaces_devtmpfs_ks.notify_change(
				samspaces_devtmpfs_ks.nop_mnt_idmap, dentry,
				&newattrs, NULL);
			inode_unlock(d_inode(dentry));

			err = samspaces_devtmpfs_ks.vfs_unlink(
				samspaces_devtmpfs_ks.nop_mnt_idmap,
				d_inode(parent), dentry, NULL);
			if (!err) {
				deleted = 1;
				if (atomic_long_read(&samspaces_devtmpfs_nodes) > 0)
					atomic_long_dec(&samspaces_devtmpfs_nodes);
			} else if (err == -ENOENT) {
				deleted = 1;
			}
		}
	} else {
		err = -ENOENT;
	}

	dput(dentry);
out_unlock:
	inode_unlock(d_inode(parent));

	if (deleted && strchr(nodename, '/'))
		samspaces_devtmpfs_prune(parent);
	else
		dput(parent);

	return err;
}

static int samspaces_devtmpfs_handle(const char *name, umode_t mode, kuid_t uid,
				     kgid_t gid, struct device *dev)
{
	if (mode)
		return samspaces_devtmpfs_handle_create(name, mode, uid, gid, dev);

	return samspaces_devtmpfs_handle_remove(name, dev);
}

static int samspaces_devtmpfs_thread_fn(void *p)
{
	while (!kthread_should_stop()) {
		spin_lock(&samspaces_devtmpfs_req_lock);
		while (samspaces_devtmpfs_requests) {
			struct samspaces_devtmpfs_req *req = samspaces_devtmpfs_requests;

			samspaces_devtmpfs_requests = NULL;
			spin_unlock(&samspaces_devtmpfs_req_lock);
			while (req) {
				struct samspaces_devtmpfs_req *next = req->next;

				req->err = samspaces_devtmpfs_handle(req->name, req->mode,
								     req->uid, req->gid,
								     req->dev);
				complete(&req->done);
				req = next;
			}
			spin_lock(&samspaces_devtmpfs_req_lock);
		}
		set_current_state(TASK_INTERRUPTIBLE);
		/* kthread_stop() between the loop test and here would be a lost wakeup */
		if (kthread_should_stop()) {
			__set_current_state(TASK_RUNNING);
			spin_unlock(&samspaces_devtmpfs_req_lock);
			break;
		}
		spin_unlock(&samspaces_devtmpfs_req_lock);
		schedule();
	}

	return 0;
}

/* devices registered before this module loaded, refs taken under the kset lock */
static void samspaces_devtmpfs_populate(void)
{
	struct kobject *kobj;
	unsigned int count = 0, i = 0;
	struct device **devs;

	if (!samspaces_devtmpfs_ks.devices_kset)
		return;

	spin_lock(&samspaces_devtmpfs_ks.devices_kset->list_lock);
	list_for_each_entry(kobj, &samspaces_devtmpfs_ks.devices_kset->list, entry)
		count++;
	spin_unlock(&samspaces_devtmpfs_ks.devices_kset->list_lock);

	if (!count)
		return;

	devs = kcalloc(count, sizeof(*devs), GFP_KERNEL);
	if (!devs)
		return;

	spin_lock(&samspaces_devtmpfs_ks.devices_kset->list_lock);
	list_for_each_entry(kobj, &samspaces_devtmpfs_ks.devices_kset->list, entry) {
		if (i == count)
			break;
		if (kref_get_unless_zero(&kobj->kref))
			devs[i++] = kobj_to_dev(kobj);
	}
	spin_unlock(&samspaces_devtmpfs_ks.devices_kset->list_lock);

	while (i--) {
		if (MAJOR(devs[i]->devt))
			samspaces_devtmpfs_create_node(devs[i]);
		put_device(devs[i]);
	}

	kfree(devs);
}

SAMSPACES_DEVTMPFS_ENTRY __nocfi noinline int samspaces_devtmpfs_device_add(struct device *dev)
{
	int (*orig)(struct device *);
	int ret;

	atomic_inc(&samspaces_devtmpfs_active);
	orig = ds_hook_call_orig(&samspaces_devtmpfs_add_hook,
				 samspaces_devtmpfs_add_orig);
	ret = orig ? orig(dev) : -ENODEV;
	ds_hook_leave(&samspaces_devtmpfs_add_hook);
	if (!ret && dev && MAJOR(dev->devt))
		samspaces_devtmpfs_create_node(dev);
	if (atomic_dec_and_test(&samspaces_devtmpfs_active))
		wake_up(&samspaces_devtmpfs_active_wq);

	return ret;
}

SAMSPACES_DEVTMPFS_ENTRY __nocfi noinline void samspaces_devtmpfs_device_del(struct device *dev)
{
	void (*orig)(struct device *);

	atomic_inc(&samspaces_devtmpfs_active);
	/* remove before device_del tears down the device fields device_get_devnode reads */
	if (dev && MAJOR(dev->devt))
		samspaces_devtmpfs_delete_node(dev);

	orig = ds_hook_call_orig(&samspaces_devtmpfs_del_hook,
				 samspaces_devtmpfs_del_orig);
	if (orig)
		orig(dev);
	ds_hook_leave(&samspaces_devtmpfs_del_hook);
	if (atomic_dec_and_test(&samspaces_devtmpfs_active))
		wake_up(&samspaces_devtmpfs_active_wq);
}

static void samspaces_devtmpfs_stop_thread(void)
{
	struct task_struct *thread;

	spin_lock(&samspaces_devtmpfs_req_lock);
	thread = samspaces_devtmpfs_thread;
	samspaces_devtmpfs_thread = NULL;
	spin_unlock(&samspaces_devtmpfs_req_lock);

	if (thread) {
		kthread_stop(thread);
		samspaces_devtmpfs_drain();
	}
}

static void samspaces_devtmpfs_unhook(void)
{
	if (samspaces_devtmpfs_del_hook.live) {
		ds_hook_remove(&samspaces_devtmpfs_del_hook);
		samspaces_devtmpfs_del_orig = NULL;
	}
	if (samspaces_devtmpfs_add_hook.live) {
		ds_hook_remove(&samspaces_devtmpfs_add_hook);
		samspaces_devtmpfs_add_orig = NULL;
	}
	wait_event(samspaces_devtmpfs_active_wq,
		   atomic_read(&samspaces_devtmpfs_active) == 0);
}

static int samspaces_devtmpfs_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "vfs_kern_mount",	(void **)&samspaces_devtmpfs_ks.vfs_kern_mount },
		{ "register_filesystem", (void **)&samspaces_devtmpfs_ks.register_filesystem },
		{ "unregister_filesystem", (void **)&samspaces_devtmpfs_ks.unregister_filesystem },
		{ "reconfigure_single",	(void **)&samspaces_devtmpfs_ks.reconfigure_single },
		{ "deactivate_locked_super", (void **)&samspaces_devtmpfs_ks.deactivate_locked_super },
		{ "kern_unmount",	(void **)&samspaces_devtmpfs_ks.kern_unmount },
		{ "shmem_init_fs_context", (void **)&samspaces_devtmpfs_ks.shmem_init_fs_context },
		{ "kill_litter_super",	(void **)&samspaces_devtmpfs_ks.kill_litter_super },
		{ "lookup_one_len",	(void **)&samspaces_devtmpfs_ks.lookup_one_len },
		{ "dget_parent",	(void **)&samspaces_devtmpfs_ks.dget_parent },
		{ "vfs_mknod",		(void **)&samspaces_devtmpfs_ks.vfs_mknod },
		{ "vfs_mkdir",		(void **)&samspaces_devtmpfs_ks.vfs_mkdir },
		{ "notify_change",	(void **)&samspaces_devtmpfs_ks.notify_change },
		{ "vfs_unlink",		(void **)&samspaces_devtmpfs_ks.vfs_unlink },
		{ "vfs_rmdir",		(void **)&samspaces_devtmpfs_ks.vfs_rmdir },
		{ "vfs_getattr",	(void **)&samspaces_devtmpfs_ks.vfs_getattr },
		{ "device_get_devnode",	(void **)&samspaces_devtmpfs_ks.device_get_devnode },
		{ "block_class",	(void **)&samspaces_devtmpfs_ks.block_class },
		{ "nop_mnt_idmap",	(void **)&samspaces_devtmpfs_ks.nop_mnt_idmap },
	};
	unsigned long devices_kset;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)samspaces_devtmpfs_sym(syms[i].name);
		if (!*syms[i].slot) {
			samspaces_devtmpfs_warn("devtmpfs: %s not found\n", syms[i].name);
			samspaces_devtmpfs_report("devtmpfs", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	/* devices_kset is a pointer, the lookup returns its address, no kset means no walk */
	devices_kset = samspaces_devtmpfs_sym("devices_kset");
	if (!devices_kset ||
	    copy_from_kernel_nofault(&samspaces_devtmpfs_ks.devices_kset,
				     (const void *)devices_kset,
				     sizeof(samspaces_devtmpfs_ks.devices_kset)) ||
	    !samspaces_devtmpfs_ks.devices_kset) {
		samspaces_devtmpfs_warn("devtmpfs: devices_kset unusable\n");
		samspaces_devtmpfs_report("devtmpfs", "unsupported", "devices_kset");
		return -ENOENT;
	}

	return 0;
}

int samspaces_devtmpfs_fs_init(void)
{
	char opts[] = "mode=0755";
	char detail[64];
	int err;

	err = samspaces_devtmpfs_resolve();
	if (err)
		return err;

	samspaces_devtmpfs_internal_type.init_fs_context =
		samspaces_devtmpfs_ks.shmem_init_fs_context;
	samspaces_devtmpfs_internal_type.kill_sb = samspaces_devtmpfs_ks.kill_litter_super;

	samspaces_devtmpfs_mnt = samspaces_devtmpfs_ks.vfs_kern_mount(
		&samspaces_devtmpfs_internal_type, 0, "devtmpfs", opts);
	if (IS_ERR(samspaces_devtmpfs_mnt)) {
		err = PTR_ERR(samspaces_devtmpfs_mnt);
		samspaces_devtmpfs_mnt = NULL;
		samspaces_devtmpfs_err("devtmpfs: internal mount failed: %d\n", err);
		samspaces_devtmpfs_report("devtmpfs", "unsupported", "internal mount failed");
		return err;
	}

	samspaces_devtmpfs_thread = kthread_run(samspaces_devtmpfs_thread_fn, NULL,
						"sdevtmpfs");
	if (IS_ERR(samspaces_devtmpfs_thread)) {
		err = PTR_ERR(samspaces_devtmpfs_thread);
		samspaces_devtmpfs_thread = NULL;
		samspaces_devtmpfs_err("devtmpfs: no thread: %d\n", err);
		samspaces_devtmpfs_report("devtmpfs", "unsupported", "no thread");
		goto out_unmount;
	}

	err = ds_hook_install_guard(&samspaces_devtmpfs_add_hook, "device_add",
				    "samspaces_devtmpfs_device_add",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&samspaces_devtmpfs_add_orig);
	if (err) {
		samspaces_devtmpfs_warn("devtmpfs: hook device_add failed: %d\n", err);
		samspaces_devtmpfs_report("devtmpfs", "unsupported", "device_add hook failed");
		goto out_stop;
	}

	err = ds_hook_install_guard(&samspaces_devtmpfs_del_hook, "device_del",
				    "samspaces_devtmpfs_device_del",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&samspaces_devtmpfs_del_orig);
	if (err) {
		samspaces_devtmpfs_warn("devtmpfs: hook device_del failed: %d\n", err);
		samspaces_devtmpfs_report("devtmpfs", "unsupported", "device_del hook failed");
		goto out_unhook_add;
	}

	samspaces_devtmpfs_populate();

	/* register after hooks + populate so mounts see the full tree immediately */
	err = samspaces_devtmpfs_ks.register_filesystem(&samspaces_devtmpfs_type);
	if (err) {
		if (err == -EBUSY) {
			samspaces_devtmpfs_warn("devtmpfs: already registered by kernel\n");
			samspaces_devtmpfs_report("devtmpfs", "unsupported", "already in kernel");
		} else {
			samspaces_devtmpfs_err("devtmpfs: register failed: %d\n", err);
			samspaces_devtmpfs_report("devtmpfs", "unsupported", "register failed");
		}
		goto out_unhook_add;
	}
	WRITE_ONCE(samspaces_devtmpfs_registered, true);
	mutex_lock(&samspaces_devtmpfs_lock);
	samspaces_devtmpfs_init_done = true;
	mutex_unlock(&samspaces_devtmpfs_lock);

	scnprintf(detail, sizeof(detail), "%ld nodes, fs registered",
		  atomic_long_read(&samspaces_devtmpfs_nodes));
	samspaces_devtmpfs_report("devtmpfs", "ready", detail);
	samspaces_devtmpfs_info("devtmpfs ready: %ld nodes\n",
			    atomic_long_read(&samspaces_devtmpfs_nodes));

	return 0;

out_unhook_add:
	samspaces_devtmpfs_unhook();
out_stop:
	samspaces_devtmpfs_stop_thread();
out_unmount:
	samspaces_devtmpfs_ks.kern_unmount(samspaces_devtmpfs_mnt);
	samspaces_devtmpfs_mnt = NULL;
	return err;
}

unsigned long samspaces_devtmpfs_nodes_count(void)
{
	long n = atomic_long_read(&samspaces_devtmpfs_nodes);

	return n > 0 ? (unsigned long)n : 0;
}

bool samspaces_devtmpfs_is_ready(void)
{
	return READ_ONCE(samspaces_devtmpfs_registered);
}

/* drop the internal mount so the superblock can die and release the module ref */
int samspaces_devtmpfs_release(void)
{
	mutex_lock(&samspaces_devtmpfs_lock);

	if (!samspaces_devtmpfs_init_done) {
		mutex_unlock(&samspaces_devtmpfs_lock);
		return -EBUSY;
	}

	if (!samspaces_devtmpfs_mnt && !samspaces_devtmpfs_registered) {
		mutex_unlock(&samspaces_devtmpfs_lock);
		samspaces_devtmpfs_report("devtmpfs", "released", "already released");
		return 0;
	}

	if (samspaces_devtmpfs_mnt &&
	    atomic_read(&samspaces_devtmpfs_mnt->mnt_sb->s_active) > 1) {
		mutex_unlock(&samspaces_devtmpfs_lock);
		samspaces_devtmpfs_warn("devtmpfs: busy (still mounted), refusing release\n");
		return -EBUSY;
	}

	samspaces_devtmpfs_unhook();
	samspaces_devtmpfs_stop_thread();

	if (samspaces_devtmpfs_registered) {
		samspaces_devtmpfs_ks.unregister_filesystem(&samspaces_devtmpfs_type);
		WRITE_ONCE(samspaces_devtmpfs_registered, false);
	}

	if (samspaces_devtmpfs_mnt) {
		samspaces_devtmpfs_ks.kern_unmount(samspaces_devtmpfs_mnt);
		samspaces_devtmpfs_mnt = NULL;
	}

	mutex_unlock(&samspaces_devtmpfs_lock);

	samspaces_devtmpfs_report("devtmpfs", "released", "internal mount dropped");
	samspaces_devtmpfs_info("devtmpfs released\n");

	return 0;
}

void samspaces_devtmpfs_fs_exit(void)
{
	int err;

	mutex_lock(&samspaces_devtmpfs_lock);

	samspaces_devtmpfs_unhook();
	samspaces_devtmpfs_stop_thread();

	if (samspaces_devtmpfs_registered) {
		/* reaching exit means no mount is left, this only reports a never registered type */
		err = samspaces_devtmpfs_ks.unregister_filesystem(&samspaces_devtmpfs_type);
		if (err)
			samspaces_devtmpfs_warn("devtmpfs: unregister: %d\n", err);
		WRITE_ONCE(samspaces_devtmpfs_registered, false);
	}

	if (samspaces_devtmpfs_mnt) {
		samspaces_devtmpfs_ks.kern_unmount(samspaces_devtmpfs_mnt);
		samspaces_devtmpfs_mnt = NULL;
	}

	mutex_unlock(&samspaces_devtmpfs_lock);
}
