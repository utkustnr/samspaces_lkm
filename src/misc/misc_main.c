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
#include "misc.h"
#include "misc_proc.h"
#include "devtmpfs/devtmpfs.h"

bool droid_lkm_misc_verbose;

static unsigned long __nocfi droid_lkm_misc_hk_resolve(const char *name)
{
	return ds_compat_sym(name);
}

static const struct hk_env droid_lkm_misc_hk_env = {
	.size = sizeof(droid_lkm_misc_hk_env),
	.resolve = droid_lkm_misc_hk_resolve,
};

static bool droid_lkm_misc_devtmpfs_enable = true;

module_param_named(verbose, droid_lkm_misc_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log symbol probes and every registered item");

module_param_named(devtmpfs, droid_lkm_misc_devtmpfs_enable, bool, 0444);
MODULE_PARM_DESC(devtmpfs, "offer the devtmpfs filesystem the kernel was built without");

/*
 * write 1 to drop devtmpfs' internal mount, which is what keeps a module reference alive
 * and rmmod refused
 */
static int droid_lkm_misc_release_set(const char *val, const struct kernel_param *kp)
{
	bool on;

	if (kstrtobool(val, &on) || !on)
		return -EINVAL;

	return droid_lkm_misc_devtmpfs_release();
}

static const struct kernel_param_ops droid_lkm_misc_release_ops = {
	.set	= droid_lkm_misc_release_set,
};

module_param_cb(release, &droid_lkm_misc_release_ops, NULL, 0200);
MODULE_PARM_DESC(release, "write 1 to drop the devtmpfs internal mount before unloading");

static int __init droid_lkm_misc_init(void)
{
	int ret;

	ret = ds_compat_init("droid_lkm_misc", "droid_lkm_");
	if (ret)
		return ret;

	ret = hk_env_init(&droid_lkm_misc_hk_env);
	if (ret) {
		droid_lkm_misc_err("hk_env_init failed: %d\n", ret);
		ds_compat_layout_exit();
		return ret;
	}

	ds_hook_policy_apply();

	ret = droid_lkm_misc_proc_init();
	if (ret)
		droid_lkm_misc_warn("control plane unavailable: %d\n", ret);

	if (droid_lkm_misc_devtmpfs_enable) {
		ret = droid_lkm_misc_devtmpfs_init();
		if (ret) {
			droid_lkm_misc_err("devtmpfs unavailable: %d\n", ret);
			droid_lkm_misc_proc_exit();
			ds_hook_exit();
			hk_env_exit();
			ds_compat_layout_exit();
			return ret;
		}
	} else {
		droid_lkm_misc_report("devtmpfs", "off", "devtmpfs=0");
	}

	droid_lkm_misc_info("loaded\n");
	return 0;
}

static void __exit droid_lkm_misc_exit(void)
{
	droid_lkm_misc_devtmpfs_exit();
	droid_lkm_misc_proc_exit();
	ds_hook_exit();
	hk_env_exit();
	ds_compat_layout_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_misc_init);
module_exit(droid_lkm_misc_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("container scoped kernel features missing on the stock GKI build");
