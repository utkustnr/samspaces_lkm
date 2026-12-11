// SPDX-License-Identifier: GPL-2.0-only
/*
 *  Copyright (C) 2007 IBM Corporation
 *
 *  Author: Cedric Le Goater <clg@fr.ibm.com>
 *
 * ---------------------------------------------------------------------------
 *
 */

#include <linux/nsproxy.h>
#include <linux/ipc_namespace.h>
#include <linux/sysctl.h>

#include <linux/stat.h>
#include <linux/capability.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/ipc.h>
#include <linux/msg.h>
#include <linux/shm.h>
#include <linux/sem.h>

#include "ds_caps.h"
#include "ds.h"
#include "ds_shapes.h"
#include "ipc_util.h"
#include "ipc_sysctl.h"
#include "ds_ipcns.h"
#include "ds_ti.h"

#include "ipc_mqueue_compat.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)

static int msg_max_limit_min = SAMSPACES_LKM_MIN_MSGMAX;
static int msg_max_limit_max = SAMSPACES_LKM_HARD_MSGMAX;

static int msg_maxsize_limit_min = SAMSPACES_LKM_MIN_MSGSIZEMAX;
static int msg_maxsize_limit_max = SAMSPACES_LKM_HARD_MSGSIZEMAX;

static struct ctl_table mq_sysctls[] = {
	{
		.procname	= "queues_max",
		.data		= &init_ipc_ns.mq_queues_max,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
	{
		.procname	= "msg_max",
		.data		= &init_ipc_ns.mq_msg_max,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &msg_max_limit_min,
		.extra2		= &msg_max_limit_max,
	},
	{
		.procname	= "msgsize_max",
		.data		= &init_ipc_ns.mq_msgsize_max,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &msg_maxsize_limit_min,
		.extra2		= &msg_maxsize_limit_max,
	},
	{
		.procname	= "msg_default",
		.data		= &init_ipc_ns.mq_msg_default,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &msg_max_limit_min,
		.extra2		= &msg_max_limit_max,
	},
	{
		.procname	= "msgsize_default",
		.data		= &init_ipc_ns.mq_msgsize_default,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &msg_maxsize_limit_min,
		.extra2		= &msg_maxsize_limit_max,
	},
	/*
	 * the three argument __register_sysctl_table() below 6.6 walks the table
	 * until procname is NULL, so it ends with an empty entry and the count
	 * handed to the registration excludes it.
	 */
	{ }
};

/* the sentinel is not an entry */
#define SAMSPACES_LKM_MQ_SYSCTL_COUNT	(ARRAY_SIZE(mq_sysctls) - 1)

// ipc_namespace offsets follow the allocator: the kernel's own namespace needs
// the live offset, the module's own needs the build offset
#define SAMSPACES_LKM_NS_MQ_SET(_ns)                                               \
	((struct ctl_table_set *)((char *)(_ns) +                              \
			samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_MQ_SET)))
#define SAMSPACES_LKM_NS_MQ_SYSCTLS(_ns)                                           \
	((struct ctl_table_header **)((char *)(_ns) +                          \
			samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_MQ_SYSCTLS)))
#define SAMSPACES_LKM_NS_FIELD(_ns, _id)                                           \
	((void *)((char *)(_ns) + samspaces_lkm_ipcns_off(_id)))
#define SAMSPACES_LKM_INIT_NS_FIELD(_id)                                           \
	((void *)((char *)&init_ipc_ns + samspaces_lkm_layout_build_off(_id)))

static bool samspaces_lkm_mq_sysctl_fields_ok(void)
{
	if (!samspaces_lkm_ipcns_is_kernel_owned())
		return true;
	if (!samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_SET) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_SYSCTLS) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_USER_NS) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_MAX) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_MSG_MAX) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_MAX) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_MSG_DEFAULT) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_DEFAULT))
		return false;

	return true;
}

static struct ctl_table_set *set_lookup(struct ctl_table_root *root)
{
	return SAMSPACES_LKM_NS_MQ_SET(samspaces_lkm_ipcns_current());
}

static int set_is_seen(struct ctl_table_set *set)
{
	return SAMSPACES_LKM_NS_MQ_SET(samspaces_lkm_ipcns_current()) == set;
}

static void mq_set_ownership(struct ctl_table_header *head,
			     kuid_t *uid, kgid_t *gid)
{
	struct ipc_namespace *ns =
		(struct ipc_namespace *)((char *)head->set -
			samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_MQ_SET));

	struct user_namespace *user_ns = *(struct user_namespace **)
		SAMSPACES_LKM_NS_FIELD(ns, SAMSPACES_LKM_F_IPC_NS_USER_NS);
	kuid_t ns_root_uid = make_kuid(user_ns, 0);
	kgid_t ns_root_gid = make_kgid(user_ns, 0);

	*uid = uid_valid(ns_root_uid) ? ns_root_uid : GLOBAL_ROOT_UID;
	*gid = gid_valid(ns_root_gid) ? ns_root_gid : GLOBAL_ROOT_GID;
}

static int mq_permissions(struct ctl_table_header *head, SAMSPACES_LKM_CTL_TABLE *table)
{
	int mode = table->mode;
	kuid_t ns_root_uid;
	kgid_t ns_root_gid;

	mq_set_ownership(head, &ns_root_uid, &ns_root_gid);

	if (uid_eq(current_euid(), ns_root_uid))
		mode >>= 6;

	else if (samspaces_lkm_sysctl_in_egroup_p(ns_root_gid))
		mode >>= 3;

	mode &= 7;

	return (mode << 6) | (mode << 3) | mode;
}

/*
 * 6.6 passes the table to ctl_table_root::set_ownership, 6.12 does not. adapt
 * the 6.12 shaped handler to the signature the build kernel expects.
 */
static void mq_set_ownership_compat(struct ctl_table_header *head,
				    SAMSPACES_LKM_CTL_TABLE *table, kuid_t *uid, kgid_t *gid)
{
	mq_set_ownership(head, uid, gid);
}

/* the kernel builds with -Wcast-function-type-strict, assign through void * */
#define SAMSPACES_LKM_SET_HOOK(_field, _fn)	(*(void **)&(_field) = (void *)(_fn))

static struct ctl_table_root set_root = {
	.lookup = set_lookup,
};

bool samspaces_lkm_setup_mq_sysctls(struct ipc_namespace *ns)
{
	struct ctl_table *tbl;

	if (!samspaces_lkm_sysctl_ready())
		return true;

	if (!samspaces_lkm_mq_sysctl_fields_ok()) {
		samspaces_lkm_warn("mqueue sysctls refused: the running kernel's layout does not place ipc_namespace.mq_set\n");
		return false;
	}

	/* 6.12 dropped the table argument; initialize root hooks once during host setup */
	if (!set_root.permissions) {
		if (samspaces_lkm_caps.ctl_takes_table)
			SAMSPACES_LKM_SET_HOOK(set_root.set_ownership, mq_set_ownership_compat);
		else
			SAMSPACES_LKM_SET_HOOK(set_root.set_ownership, mq_set_ownership);
		SAMSPACES_LKM_SET_HOOK(set_root.permissions, mq_permissions);
	}

	samspaces_lkm_sysctl_setup_set(SAMSPACES_LKM_NS_MQ_SET(ns), &set_root, set_is_seen);

	/*
	 * below 6.6 the table ends at the empty entry, the count is only what
	 * 6.6 and up read
	 */
	tbl = kmemdup(mq_sysctls, sizeof(mq_sysctls), GFP_KERNEL);
	if (tbl) {
		int i;

		for (i = 0; i < SAMSPACES_LKM_MQ_SYSCTL_COUNT; i++) {
			if (tbl[i].data ==
			    SAMSPACES_LKM_INIT_NS_FIELD(SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_MAX))
				tbl[i].data = SAMSPACES_LKM_NS_FIELD(ns,
					SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_MAX);

			else if (tbl[i].data ==
				 SAMSPACES_LKM_INIT_NS_FIELD(SAMSPACES_LKM_F_IPC_NS_MQ_MSG_MAX))
				tbl[i].data = SAMSPACES_LKM_NS_FIELD(ns,
					SAMSPACES_LKM_F_IPC_NS_MQ_MSG_MAX);

			else if (tbl[i].data ==
				 SAMSPACES_LKM_INIT_NS_FIELD(SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_MAX))
				tbl[i].data = SAMSPACES_LKM_NS_FIELD(ns,
					SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_MAX);

			else if (tbl[i].data ==
				 SAMSPACES_LKM_INIT_NS_FIELD(SAMSPACES_LKM_F_IPC_NS_MQ_MSG_DEFAULT))
				tbl[i].data = SAMSPACES_LKM_NS_FIELD(ns,
					SAMSPACES_LKM_F_IPC_NS_MQ_MSG_DEFAULT);

			else if (tbl[i].data ==
				 SAMSPACES_LKM_INIT_NS_FIELD(SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_DEFAULT))
				tbl[i].data = SAMSPACES_LKM_NS_FIELD(ns,
					SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_DEFAULT);
			else
				tbl[i].data = NULL;
		}

		*SAMSPACES_LKM_NS_MQ_SYSCTLS(ns) = samspaces_lkm_sysctl_register_table(
			SAMSPACES_LKM_NS_MQ_SET(ns), "fs/mqueue", tbl,
			SAMSPACES_LKM_MQ_SYSCTL_COUNT);
	}
	if (!*SAMSPACES_LKM_NS_MQ_SYSCTLS(ns)) {
		kfree(tbl);
		samspaces_lkm_sysctl_retire_set(SAMSPACES_LKM_NS_MQ_SET(ns));
		return false;
	}

	return true;
}

__nocfi noinline void samspaces_lkm_retire_mq_sysctls(struct ipc_namespace *ns)
{
	const struct ctl_table *tbl;

	if (!ns || !samspaces_lkm_sysctl_ready() ||
	    !samspaces_lkm_mq_sysctl_fields_ok())
		return;
	if (!*SAMSPACES_LKM_NS_MQ_SYSCTLS(ns))
		return;

	tbl = (*SAMSPACES_LKM_NS_MQ_SYSCTLS(ns))->ctl_table_arg;
	if (samspaces_lkm_ks.unregister_sysctl_table)
		samspaces_lkm_ks.unregister_sysctl_table(*SAMSPACES_LKM_NS_MQ_SYSCTLS(ns));
	*SAMSPACES_LKM_NS_MQ_SYSCTLS(ns) = NULL;
	samspaces_lkm_sysctl_retire_set(SAMSPACES_LKM_NS_MQ_SET(ns));
	kfree(tbl);
}

#else /* < 6.1 */

/*
 * 5.10 and 5.15 have no per namespace sysctl set. they register the ipc and
 * mqueue sysctls once at boot, and those handlers relocate table->data from
 * init_ipc_ns to current->nsproxy->ipc_ns (ipc/mq_sysctl.c: get_mq()), so the
 * kernel's own table already serves a fake ipc namespace. nothing to add here,
 * and the caller must not treat that as a failure.
 */

bool samspaces_lkm_setup_mq_sysctls(struct ipc_namespace *ns)
{
	return true;
}

void samspaces_lkm_retire_mq_sysctls(struct ipc_namespace *ns)
{
}

#endif
