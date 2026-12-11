// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/printk.h>

#include "core.h"
#include "hk.h"
#include "hk_patch.h"
#include "ds.h"
#include "ds_caps.h"
#include "ds_features.h"
#include "ds_ti.h"
#include "ds_ipcns.h"
#include "ds_ksym.h"
#include "ds_pidns.h"
#include "ds_proc.h"
#include "ds_slot.h"
#include "ds_status.h"
#include "ipc_mqueue_compat.h"

bool samspaces_lkm_verbose;

module_param_named(verbose, samspaces_lkm_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log every hook entry (on-device crash bisect)");

static bool samspaces_lkm_mqueue_fs_up;
static bool samspaces_lkm_ready;

bool samspaces_lkm_is_ready(void)
{
	return samspaces_lkm_ready;
}

bool samspaces_lkm_mqueue_fs_is_up(void)
{
	return samspaces_lkm_mqueue_fs_up;
}

static const char *const samspaces_lkm_probe_syms[] = {
	"do_exit",
	"kernel_clone",
	"task_active_pid_ns",
	"find_ge_pid",
	"pid_task",
	"proc_alloc_inum",
	"proc_free_inum",
	"disable_pid_allocation",
	"group_send_sig_info",
	"kernel_wait4",
	"proc_ns_dir_inode_operations",
	"proc_pid_make_inode",
	"pid_dentry_operations",
	"do_mmap",
	"shmem_file_setup",
	"__arm64_sys_unshare",
	"__arm64_sys_clone",
	"__arm64_sys_clone3",
	"__arm64_sys_setns",
	"__arm64_sys_reboot",
	"sys_call_table",
	"create_new_namespaces",
	"copy_namespaces",
	"copy_process",
	"unshare_nsproxy_namespaces",
	"check_unshare_flags",
	"switch_task_namespaces",
	"free_nsproxy",
};

static void samspaces_lkm_probe_symbols(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(samspaces_lkm_probe_syms); i++)
		samspaces_lkm_dbg("sym %-30s = 0x%lx\n", samspaces_lkm_probe_syms[i],
			samspaces_lkm_sym(samspaces_lkm_probe_syms[i]));
}

static void samspaces_lkm_mqueue_fs_teardown(void)
{
	if (samspaces_lkm_mqueue_fs_up) {
		samspaces_lkm_mqueue_fs_exit();
		samspaces_lkm_mqueue_fs_up = false;
	}
}

static unsigned long __nocfi samspaces_lkm_hk_resolve(const char *name)
{
	return samspaces_lkm_sym(name);
}

/*
 * Pin writes to the kernel's own patch primitive (never a module-mapped fixmap
 * alias); under Samsung RKP, ds_hook_policy_apply() forces kprobes anyway.
 */
static struct hk_env samspaces_lkm_hk_env = {
	.size = sizeof(samspaces_lkm_hk_env),
	.resolve = samspaces_lkm_hk_resolve,
	.write = hk_write_kernel,
};

static int __init samspaces_lkm_init(void)
{
	bool trusted;
	int ret;

	ret = ds_compat_init("samspaces_lkm", "samspaces_lkm");
	if (ret)
		return ret;

	samspaces_lkm_info("params: verbose=%d skip_sysvipc=%d no_fake_ns=%d\n",
		samspaces_lkm_verbose, samspaces_lkm_slot_skip_sysvipc(),
		samspaces_lkm_slot_no_fake_ns());
	samspaces_lkm_probe_symbols();

	ret = samspaces_lkm_ksym_init();
	if (ret)
		return ret;

	samspaces_lkm_layout_init();
	trusted = samspaces_lkm_layout_trusted();

	ret = samspaces_lkm_caps_init();
	if (ret)
		goto err_layout;
	samspaces_lkm_caps_report();

	ret = samspaces_lkm_munmap_init();
	if (ret)
		goto err_layout;

	ret = hk_env_init(&samspaces_lkm_hk_env);
	if (ret) {
		samspaces_lkm_err("hk_env_init failed: %d\n", ret);
		goto err_layout;
	}
	/*
	 * the policy has to reach the engine before the first hook: the route and
	 * the write path are read once, and an install that runs first would decide
	 * on its own
	 */
	ds_hook_policy_apply();

	if (trusted) {
		ret = samspaces_lkm_pidns_init();
		if (ret)
			goto err_hk;
	} else {
		samspaces_lkm_warn("pidns stays off: kernel layout not verified\n");
	}

	if (trusted) {
		ret = samspaces_lkm_ipcns_init();
		if (ret)
			goto err_pidns;
	} else {
		samspaces_lkm_warn("ipcns stays off: kernel layout not verified\n");
	}

	if (!trusted) {
		samspaces_lkm_info("POSIX mqueue stays off: kernel layout not verified\n");
	} else if (samspaces_lkm_mqueue_fs_init()) {
		samspaces_lkm_info("POSIX mqueue stays off: %s\n",
			       samspaces_lkm_caps.posix_mqueue.reason);
	} else {
		samspaces_lkm_mqueue_fs_up = true;
	}
	/* the mqueue owner is settled above, the rest were settled at caps_init */
	samspaces_lkm_caps_report_features();

	if (trusted) {
		ret = samspaces_lkm_slot_init();
		if (ret)
			goto err_ipcns;
	} else {
		samspaces_lkm_warn("syscall slots stay off: kernel layout not verified\n");
	}

	if (trusted) {
		ret = samspaces_lkm_proc_init();
		if (ret)
			goto err_slot;
	} else {
		samspaces_lkm_warn("proc ns view stays off: kernel layout not verified\n");
	}

	if (trusted) {
		ret = samspaces_lkm_status_init();
		if (ret)
			samspaces_lkm_warn("NSpid emulation disabled: %d\n", ret);
	} else {
		samspaces_lkm_info("NSpid emulation stays off: kernel layout not verified\n");
	}

	/* every install site has run by now, so this is the load's hook verdict */
	ds_hook_report();
	samspaces_lkm_layout_report();
	if (samspaces_lkm_features_init())
		samspaces_lkm_warn("features proc file unavailable\n");

	// the legacy container path is the state the device crashed in
	if (!ds_hook_critical_ok() && !ds_hook_degrade_enabled()) {
		samspaces_lkm_err("a container critical hook did not install, refusing to load: pass degrade=1 to run without it\n");
		ret = -EOPNOTSUPP;
		samspaces_lkm_status_exit();
		goto err_slot;
	}

	samspaces_lkm_ready = true;
	/* pin module permanently once hooks/nsops/slabs are live so rmmod cannot UAF */
	if (!try_module_get(THIS_MODULE))
		samspaces_lkm_warn("failed to pin module reference\n");
	samspaces_lkm_info("ready\n");
	return 0;

err_slot:
	samspaces_lkm_ready = false;
	samspaces_lkm_features_exit();
	samspaces_lkm_proc_exit();
	samspaces_lkm_slot_exit();
	samspaces_lkm_pidns_stop_reaper();
	samspaces_lkm_task_ipc_deferred_run();
err_ipcns:
	samspaces_lkm_pidns_stop_reaper();
	samspaces_lkm_ipcns_exit();

	samspaces_lkm_mqueue_fs_teardown();
err_pidns:
	samspaces_lkm_pidns_exit();
	samspaces_lkm_keepalive_release();
err_hk:
	ds_hook_exit();
	hk_env_exit();
err_layout:
	samspaces_lkm_layout_exit();
	return ret;
}

static void __exit samspaces_lkm_exit(void)
{
	samspaces_lkm_ready = false;

	if (samspaces_lkm_pidns_busy() || samspaces_lkm_ipcns_busy())
		samspaces_lkm_warn("live container state at unload; those objects will be leaked\n");

	samspaces_lkm_status_exit();
	samspaces_lkm_features_exit();
	samspaces_lkm_proc_exit();
	samspaces_lkm_slot_exit();

	samspaces_lkm_pidns_stop_reaper();
	samspaces_lkm_task_ipc_deferred_run();
	samspaces_lkm_ipcns_exit();

	samspaces_lkm_mqueue_fs_teardown();
	samspaces_lkm_pidns_exit();
	samspaces_lkm_keepalive_release();
	ds_hook_exit();
	hk_env_exit();
	samspaces_lkm_layout_exit();
	samspaces_lkm_info("unloaded\n");
}

module_init(samspaces_lkm_init);
module_exit(samspaces_lkm_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SamSpaces namespace and IPC kernel shim for Samsung/GKI");
MODULE_AUTHOR("utkustnr, dere3046");
MODULE_VERSION("2.1.0");
