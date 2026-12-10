// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/init.h>

#include "core.h"
#include "ds_compat.h"
#include "ds_hook.h"
#include "hk.h"
#include "hk_patch.h"
#include "misc.h"
#include "misc_proc.h"
#include "devtmpfs/devtmpfs.h"

bool samspaces_devtmpfs_verbose;

static unsigned long __nocfi samspaces_devtmpfs_hk_resolve(const char *name)
{
	return ds_compat_sym(name);
}

static struct hk_env samspaces_devtmpfs_hk_env = {
	.size = sizeof(samspaces_devtmpfs_hk_env),
	.resolve = samspaces_devtmpfs_hk_resolve,
	.write = hk_write_kernel,
};

module_param_named(verbose, samspaces_devtmpfs_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log symbol probes and devtmpfs events");

/*
 * write 1 to drop devtmpfs' internal mount, which is what keeps a module reference alive
 * and rmmod refused
 */
static int samspaces_devtmpfs_release_set(const char *val, const struct kernel_param *kp)
{
	bool on;

	if (kstrtobool(val, &on) || !on)
		return -EINVAL;

	return samspaces_devtmpfs_release();
}

static const struct kernel_param_ops samspaces_devtmpfs_release_ops = {
	.set	= samspaces_devtmpfs_release_set,
};

module_param_cb(release, &samspaces_devtmpfs_release_ops, NULL, 0200);
MODULE_PARM_DESC(release, "write 1 to drop the devtmpfs internal mount before unloading");

static int __init samspaces_devtmpfs_init(void)
{
	int ret;

	ret = ds_compat_init("samspaces_devtmpfs", "samspaces_devtmpfs_");
	if (ret)
		return ret;

	ret = hk_env_init(&samspaces_devtmpfs_hk_env);
	if (ret) {
		samspaces_devtmpfs_err("hk_env_init failed: %d\n", ret);
		return ret;
	}

	ds_hook_policy_apply();

	ret = samspaces_devtmpfs_proc_init();
	if (ret)
		samspaces_devtmpfs_warn("control plane unavailable: %d\n", ret);

	ret = samspaces_devtmpfs_fs_init();
	if (ret) {
		samspaces_devtmpfs_err("devtmpfs unavailable: %d\n", ret);
		samspaces_devtmpfs_proc_exit();
		ds_hook_exit();
		hk_env_exit();
		return ret;
	}

	samspaces_devtmpfs_info("loaded\n");
	return 0;
}

static void __exit samspaces_devtmpfs_exit(void)
{
	samspaces_devtmpfs_fs_exit();
	samspaces_devtmpfs_proc_exit();
	ds_hook_exit();
	hk_env_exit();
	samspaces_devtmpfs_info("unloaded\n");
}

module_init(samspaces_devtmpfs_init);
module_exit(samspaces_devtmpfs_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SamSpaces devtmpfs filesystem module for stock GKI");
MODULE_VERSION("2.1.0");
