// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2007 Eric Biederman <ebiederm@xmision.com>
 */


#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sysctl.h>
#include <linux/ipc.h>
#include <linux/sem.h>
#include <linux/shm.h>
#include <linux/msg.h>
#include <linux/ipc_namespace.h>
#include <linux/nsproxy.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/user_namespace.h>
#include <linux/uidgid.h>

#include "ds_caps.h"
#include "ds.h"
#include "ds_ti.h"
#include "ds_shapes.h"
#include "ds_ksym.h"
#include "ds_ipcns.h"
#include "ipc_util.h"
#include "ipc_sysctl.h"


void samspaces_lkm_shm_destroy_orphaned(struct ipc_namespace *ns);


static void (*samspaces_lkm_setup_sysctl_set_fn)(
	struct ctl_table_set *set, struct ctl_table_root *root,
	int (*is_seen)(struct ctl_table_set *));
static void (*samspaces_lkm_retire_sysctl_set_fn)(struct ctl_table_set *set);
static struct ctl_table_header *(*samspaces_lkm_register_sysctl_table_fn)(
	struct ctl_table_set *set, const char *path, struct ctl_table *table
	SAMSPACES_LKM_REG_SYSCTL_PARAM);
static int (*samspaces_lkm_in_egroup_p_fn)(kgid_t grp);

static bool samspaces_lkm_ipc_sysctls_ready;
static bool samspaces_lkm_ipc_host_sysctls_up;

/*
 * 6.1 gave an ipc namespace its own ctl_table_set, so a fake namespace needs
 * its tables installed here, one copy per namespace. 5.10 and 5.15 have no
 * such set: the module registers the shared table once on the default set and
 * the handlers relocate table->data to the namespace of the calling task, the
 * model the kernel's own ipc table uses on those kernels.
 */
/*
 * below 6.1 there is no per namespace ctl_table_set, so exactly one table is
 * registered on the default set and the data pointer is relocated to the
 * namespace of the task that reads it, which is the model the kernel's own ipc
 * table uses there. from 6.1 on the table is copied per namespace and the
 * pointer is already the right one.
 */
#define SAMSPACES_LKM_NS_FIELD(_ns, _id)                                           \
	((void *)((char *)(_ns) + samspaces_lkm_ipcns_off(_id)))
#define SAMSPACES_LKM_INIT_NS_FIELD(_id)                                           \
	((void *)((char *)&init_ipc_ns + samspaces_lkm_layout_build_off(_id)))

static inline void *samspaces_lkm_ipc_data(SAMSPACES_LKM_CTL_TABLE *table)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	return table->data;
#else
	return (char *)table->data - (char *)&init_ipc_ns +
	       (char *)samspaces_lkm_ipcns_task_ns(current);
#endif
}

// namespace from a field pointer through the running kernel offset
static struct ipc_namespace *samspaces_lkm_ipc_ns_of(void *field,
						 enum samspaces_lkm_field_id id)
{
	return (struct ipc_namespace *)((char *)field -
					samspaces_lkm_ipcns_off(id));
}

/*
 * the two standard handlers are reached through the thunk table because a stock
 * image may not export them (5.10 and 5.15 do not), and the copy carries the
 * relocated data pointer for the branches that have no per namespace table.
 */
__nocfi noinline static int samspaces_lkm_ipc_dointvec_minmax(SAMSPACES_LKM_CTL_TABLE *table, int write,
					 void *buffer, size_t *lenp,
					 loff_t *ppos)
{
	struct ctl_table copy = *table;

	if (!samspaces_lkm_ks.proc_dointvec_minmax)
		return -ENOSYS;
	copy.data = samspaces_lkm_ipc_data(table);
	return samspaces_lkm_ks.proc_dointvec_minmax(&copy, write, buffer, lenp,
						 ppos);
}

__nocfi noinline static int samspaces_lkm_ipc_doulongvec_minmax(SAMSPACES_LKM_CTL_TABLE *table,
					   int write, void *buffer,
					   size_t *lenp, loff_t *ppos)
{
	struct ctl_table copy = *table;

	if (!samspaces_lkm_ks.proc_doulongvec_minmax)
		return -ENOSYS;
	copy.data = samspaces_lkm_ipc_data(table);
	return samspaces_lkm_ks.proc_doulongvec_minmax(&copy, write, buffer, lenp,
						   ppos);
}

#define SAMSPACES_LKM_IPC_DOINTVEC_MINMAX		samspaces_lkm_ipc_dointvec_minmax
#define SAMSPACES_LKM_IPC_DOULONGVEC_MINMAX		samspaces_lkm_ipc_doulongvec_minmax

static int samspaces_lkm_sysctl_zero;
static int samspaces_lkm_sysctl_one = 1;
static int samspaces_lkm_sysctl_int_max = INT_MAX;
static int samspaces_lkm_sysctl_mni;

__nocfi noinline static int samspaces_lkm_ipc_dointvec_minmax_orphans(SAMSPACES_LKM_CTL_TABLE *table,
						 int write, void *buffer,
						 size_t *lenp, loff_t *ppos)
{
	struct ipc_namespace *ns =
		samspaces_lkm_ipc_ns_of(samspaces_lkm_ipc_data(table),
				    SAMSPACES_LKM_F_IPC_NS_SHM_RMID_FORCED);
	int err;

	struct ctl_table copy = *table;

	copy.data = samspaces_lkm_ipc_data(table);
	if (!samspaces_lkm_ks.proc_dointvec_minmax)
		return -ENOSYS;
	err = samspaces_lkm_ks.proc_dointvec_minmax(&copy, write, buffer, lenp, ppos);
	if (err < 0)
		return err;
	if (*(int *)SAMSPACES_LKM_NS_FIELD(ns, SAMSPACES_LKM_F_IPC_NS_SHM_RMID_FORCED))
		samspaces_lkm_shm_destroy_orphaned(ns);
	return err;
}

__nocfi noinline static int samspaces_lkm_ipc_auto_msgmni(SAMSPACES_LKM_CTL_TABLE *table, int write,
				     void *buffer, size_t *lenp, loff_t *ppos)
{
	struct ctl_table ipc_table;
	int dummy = 0;

	memcpy(&ipc_table, table, sizeof(ipc_table));
	ipc_table.data = &dummy;

	if (write)
		pr_info_once("writing to auto_msgmni has no effect");

	return proc_dointvec_minmax(&ipc_table, write, buffer, lenp, ppos);
}

__nocfi noinline static int samspaces_lkm_ipc_sem_dointvec(SAMSPACES_LKM_CTL_TABLE *table, int write,
				      void *buffer, size_t *lenp, loff_t *ppos)
{
	struct ctl_table copy = *table;
	struct ipc_namespace *ns;
	int ret, semmni;

	copy.data = samspaces_lkm_ipc_data(table);
	ns = samspaces_lkm_ipc_ns_of(copy.data, SAMSPACES_LKM_F_IPC_NS_SEM_CTLS);
	semmni = ((int *)SAMSPACES_LKM_NS_FIELD(ns, SAMSPACES_LKM_F_IPC_NS_SEM_CTLS))[3];
	ret = proc_dointvec(&copy, write, buffer, lenp, ppos);
	if (!ret)
		ret = sem_check_semmni(ns);
	if (ret)
		((int *)SAMSPACES_LKM_NS_FIELD(ns, SAMSPACES_LKM_F_IPC_NS_SEM_CTLS))[3] = semmni;
	return ret;
}

// one field id per table entry in the same order
static const enum samspaces_lkm_field_id samspaces_lkm_ipc_sysctl_fields[] = {
	SAMSPACES_LKM_F_IPC_NS_SHM_CTLMAX,
	SAMSPACES_LKM_F_IPC_NS_SHM_CTLALL,
	SAMSPACES_LKM_F_IPC_NS_SHM_CTLMNI,
	SAMSPACES_LKM_F_IPC_NS_SHM_RMID_FORCED,
	SAMSPACES_LKM_F_IPC_NS_MSG_CTLMAX,
	SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNI,
	SAMSPACES_LKM_FIELD_COUNT,		/* auto_msgmni keeps a NULL data */
	SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNB,
	SAMSPACES_LKM_F_IPC_NS_SEM_CTLS,
};

static struct ctl_table samspaces_lkm_ipc_sysctls[] = {
	{
		.procname	= "shmmax",
		.data		= NULL,
		.maxlen		= sizeof(size_t),
		.mode		= 0644,
		.proc_handler	= SAMSPACES_LKM_IPC_DOULONGVEC_MINMAX,
	},
	{
		.procname	= "shmall",
		.data		= NULL,
		.maxlen		= sizeof(size_t),
		.mode		= 0644,
		.proc_handler	= SAMSPACES_LKM_IPC_DOULONGVEC_MINMAX,
	},
	{
		.procname	= "shmmni",
		.data		= NULL,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= SAMSPACES_LKM_IPC_DOINTVEC_MINMAX,
		.extra1		= &samspaces_lkm_sysctl_zero,
		.extra2		= &samspaces_lkm_sysctl_mni,
	},
	{
		.procname	= "shm_rmid_forced",
		.data		= NULL,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= (proc_handler *)samspaces_lkm_ipc_dointvec_minmax_orphans,
		.extra1		= &samspaces_lkm_sysctl_zero,
		.extra2		= &samspaces_lkm_sysctl_one,
	},
	{
		.procname	= "msgmax",
		.data		= NULL,
		.maxlen		= sizeof(unsigned int),
		.mode		= 0644,
		.proc_handler	= SAMSPACES_LKM_IPC_DOINTVEC_MINMAX,
		.extra1		= &samspaces_lkm_sysctl_zero,
		.extra2		= &samspaces_lkm_sysctl_int_max,
	},
	{
		.procname	= "msgmni",
		.data		= NULL,
		.maxlen		= sizeof(unsigned int),
		.mode		= 0644,
		.proc_handler	= SAMSPACES_LKM_IPC_DOINTVEC_MINMAX,
		.extra1		= &samspaces_lkm_sysctl_zero,
		.extra2		= &samspaces_lkm_sysctl_mni,
	},
	{
		.procname	= "auto_msgmni",
		.data		= NULL,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= (proc_handler *)samspaces_lkm_ipc_auto_msgmni,
		.extra1		= &samspaces_lkm_sysctl_zero,
		.extra2		= &samspaces_lkm_sysctl_one,
	},
	{
		.procname	= "msgmnb",
		.data		= NULL,
		.maxlen		= sizeof(unsigned int),
		.mode		= 0644,
		.proc_handler	= SAMSPACES_LKM_IPC_DOINTVEC_MINMAX,
		.extra1		= &samspaces_lkm_sysctl_zero,
		.extra2		= &samspaces_lkm_sysctl_int_max,
	},
	{
		.procname	= "sem",
		.data		= NULL,
		.maxlen		= 4 * sizeof(int),
		.mode		= 0644,
		.proc_handler	= (proc_handler *)samspaces_lkm_ipc_sem_dointvec,
	},
	/*
	 * the three argument __register_sysctl_table() every branch below 6.6
	 * walks the array until procname is NULL, so the table has to end with an
	 * empty entry even though 6.6 and up take the count explicitly.
	 */
	{ }
};

/* the sentinel is not an entry */
#define SAMSPACES_LKM_IPC_SYSCTL_COUNT	(ARRAY_SIZE(samspaces_lkm_ipc_sysctls) - 1)

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)

// ipc_namespace offsets follow the allocator: the kernel's own namespace needs
// the live offset, the module's own needs the build offset
#define SAMSPACES_LKM_NS_IPC_SET(_ns)                                              \
	((struct ctl_table_set *)((char *)(_ns) +                              \
			samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_IPC_SET)))
#define SAMSPACES_LKM_NS_IPC_SYSCTLS(_ns)                                          \
	((struct ctl_table_header **)((char *)(_ns) +                          \
			samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_IPC_SYSCTLS)))
static bool samspaces_lkm_ipc_sysctl_fields_ok(void)
{
	if (!samspaces_lkm_ipcns_is_kernel_owned())
		return true;
	if (!samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_IPC_SET) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_IPC_SYSCTLS) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_USER_NS) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_SHM_CTLMAX) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_SHM_CTLALL) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_SHM_CTLMNI) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_SHM_RMID_FORCED) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MSG_CTLMAX) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNI) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNB) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_IPC_NS_SEM_CTLS))
		return false;

	return true;
}

static struct ctl_table_set *samspaces_lkm_ipc_set_lookup(struct ctl_table_root *root)
{
	return SAMSPACES_LKM_NS_IPC_SET(samspaces_lkm_ipcns_current());
}

static int samspaces_lkm_ipc_set_is_seen(struct ctl_table_set *set)
{
	return SAMSPACES_LKM_NS_IPC_SET(samspaces_lkm_ipcns_current()) == set;
}

static void samspaces_lkm_ipc_set_ownership(struct ctl_table_header *head,
					kuid_t *uid, kgid_t *gid)
{
	struct ipc_namespace *ns =
		(struct ipc_namespace *)((char *)head->set -
			samspaces_lkm_ipcns_off(SAMSPACES_LKM_F_IPC_NS_IPC_SET));
	struct user_namespace *user_ns = *(struct user_namespace **)
		SAMSPACES_LKM_NS_FIELD(ns, SAMSPACES_LKM_F_IPC_NS_USER_NS);
	kuid_t ns_root_uid = make_kuid(user_ns, 0);
	kgid_t ns_root_gid = make_kgid(user_ns, 0);

	*uid = uid_valid(ns_root_uid) ? ns_root_uid : GLOBAL_ROOT_UID;
	*gid = gid_valid(ns_root_gid) ? ns_root_gid : GLOBAL_ROOT_GID;
}

static __nocfi noinline int samspaces_lkm_ipc_permissions(struct ctl_table_header *head,
				     SAMSPACES_LKM_CTL_TABLE *table)
{
	int mode = table->mode;
	kuid_t ns_root_uid;
	kgid_t ns_root_gid;

	samspaces_lkm_ipc_set_ownership(head, &ns_root_uid, &ns_root_gid);

	if (uid_eq(current_euid(), ns_root_uid))
		mode >>= 6;
	else if (samspaces_lkm_in_egroup_p_fn &&
		 samspaces_lkm_in_egroup_p_fn(ns_root_gid))
		mode >>= 3;

	mode &= 7;
	return (mode << 6) | (mode << 3) | mode;
}

/*
 * 6.6 passes the table to ctl_table_root::set_ownership, 6.12 does not. adapt
 * the 6.12 shaped handler to the signature the build kernel expects.
 */
static void samspaces_lkm_ipc_set_ownership_compat(struct ctl_table_header *head,
					       SAMSPACES_LKM_CTL_TABLE *table,
					       kuid_t *uid, kgid_t *gid)
{
	samspaces_lkm_ipc_set_ownership(head, uid, gid);
}

/* the kernel builds with -Wcast-function-type-strict, assign through void * */
#define SAMSPACES_LKM_SET_HOOK(_field, _fn)	(*(void **)&(_field) = (void *)(_fn))

static struct ctl_table_root samspaces_lkm_ipc_set_root = {
	.lookup		= samspaces_lkm_ipc_set_lookup,
};

__nocfi noinline bool samspaces_lkm_ipc_sysctls_setup(struct ipc_namespace *ns)
{
	struct ctl_table *tbl;
	int i;

	if (!samspaces_lkm_ipc_sysctls_ready)
		return false;

	if (!samspaces_lkm_ipc_sysctl_fields_ok()) {
		samspaces_lkm_warn("ipc sysctls refused: the running kernel's layout does not place ipc_namespace.ipc_set\n");
		return false;
	}

	/* 6.12 dropped the table argument; initialize root hooks once during host setup */
	if (!samspaces_lkm_ipc_set_root.permissions) {
		if (samspaces_lkm_caps.ctl_takes_table)
			SAMSPACES_LKM_SET_HOOK(samspaces_lkm_ipc_set_root.set_ownership, samspaces_lkm_ipc_set_ownership_compat);
		else
			SAMSPACES_LKM_SET_HOOK(samspaces_lkm_ipc_set_root.set_ownership, samspaces_lkm_ipc_set_ownership);
		SAMSPACES_LKM_SET_HOOK(samspaces_lkm_ipc_set_root.permissions, samspaces_lkm_ipc_permissions);
	}

	samspaces_lkm_setup_sysctl_set_fn(SAMSPACES_LKM_NS_IPC_SET(ns),
				      &samspaces_lkm_ipc_set_root,
				      samspaces_lkm_ipc_set_is_seen);

	/*
	 * below 6.6 the table ends at the empty entry, the count is only what
	 * 6.6 and up read
	 */
	tbl = kmemdup(samspaces_lkm_ipc_sysctls, sizeof(samspaces_lkm_ipc_sysctls),
		      GFP_KERNEL);
	if (!tbl) {
		samspaces_lkm_retire_sysctl_set_fn(SAMSPACES_LKM_NS_IPC_SET(ns));
		return false;
	}

	for (i = 0; i < SAMSPACES_LKM_IPC_SYSCTL_COUNT; i++) {
		enum samspaces_lkm_field_id id = samspaces_lkm_ipc_sysctl_fields[i];

		if (id == SAMSPACES_LKM_FIELD_COUNT)
			continue;
		tbl[i].data = SAMSPACES_LKM_NS_FIELD(ns, id);
	}

	*SAMSPACES_LKM_NS_IPC_SYSCTLS(ns) = samspaces_lkm_sysctl_register_table(
		SAMSPACES_LKM_NS_IPC_SET(ns), "kernel", tbl,
		SAMSPACES_LKM_IPC_SYSCTL_COUNT);
	if (!*SAMSPACES_LKM_NS_IPC_SYSCTLS(ns)) {
		kfree(tbl);
		samspaces_lkm_retire_sysctl_set_fn(SAMSPACES_LKM_NS_IPC_SET(ns));
		return false;
	}

	return true;
}

__nocfi noinline void samspaces_lkm_ipc_sysctls_retire(struct ipc_namespace *ns)
{
	const struct ctl_table *tbl;

	if (!ns || !samspaces_lkm_ipc_sysctls_ready ||
	    !samspaces_lkm_retire_sysctl_set_fn ||
	    (samspaces_lkm_ipcns_is_kernel_owned() &&
	     !samspaces_lkm_ipc_sysctl_fields_ok()))
		return;
	if (!*SAMSPACES_LKM_NS_IPC_SYSCTLS(ns))
		return;

	tbl = (*SAMSPACES_LKM_NS_IPC_SYSCTLS(ns))->ctl_table_arg;
	if (samspaces_lkm_ks.unregister_sysctl_table)
		samspaces_lkm_ks.unregister_sysctl_table(*SAMSPACES_LKM_NS_IPC_SYSCTLS(ns));
	*SAMSPACES_LKM_NS_IPC_SYSCTLS(ns) = NULL;
	samspaces_lkm_retire_sysctl_set_fn(SAMSPACES_LKM_NS_IPC_SET(ns));
	kfree(tbl);
}

/*
 * the host ipc namespace is set up at load time; every other namespace gets
 * its tables when it is created
 */
static int samspaces_lkm_ipc_sysctls_host_setup(void)
{
	samspaces_lkm_sysctl_mni = ipc_mni;

	if (!samspaces_lkm_ipc_sysctls_setup(samspaces_lkm_ipcns_host_ns()))
		return -ENOMEM;

	samspaces_lkm_info("ipc sysctls registered for the host ipc ns (shmmax/shmall/shmmni/shm_rmid_forced/msgmax/msgmnb/msgmni/sem/auto_msgmni)\n");
	return 0;
}

static void samspaces_lkm_ipc_sysctls_host_teardown(void)
{
	samspaces_lkm_ipc_sysctls_retire(samspaces_lkm_ipcns_host_ns());
}

#else /* < 6.1 */

/* the one global table, registered on the default set */
static struct ctl_table_header *samspaces_lkm_ipc_global_header;

static __nocfi noinline int samspaces_lkm_ipc_sysctls_host_setup(void)
{
	int i;

	if (!samspaces_lkm_ks.register_sysctl ||
	    !samspaces_lkm_ks.unregister_sysctl_table) {
		samspaces_lkm_warn("register/unregister_sysctl unavailable, the SysV limits stay unexposed\n");
		return 0;
	}

	/*
	 * the handlers relocate table->data from init_ipc_ns to the caller's
	 * namespace, so use the active ipcns offset matching samspaces_lkm_ipc_ns_of()
	 */
	for (i = 0; i < SAMSPACES_LKM_IPC_SYSCTL_COUNT; i++) {
		enum samspaces_lkm_field_id id = samspaces_lkm_ipc_sysctl_fields[i];

		if (id == SAMSPACES_LKM_FIELD_COUNT)
			continue;
		samspaces_lkm_ipc_sysctls[i].data =
			(void *)((char *)&init_ipc_ns + samspaces_lkm_ipcns_off(id));
	}

	samspaces_lkm_sysctl_mni = IPCMNI;
	samspaces_lkm_ipc_global_header =
		samspaces_lkm_ks.register_sysctl("kernel", samspaces_lkm_ipc_sysctls);
	if (!samspaces_lkm_ipc_global_header) {
		samspaces_lkm_warn("global SysV sysctl registration failed, limits stay unexposed\n");
		return 0;
	}

	samspaces_lkm_info("ipc sysctls registered on the default set (shmmax/shmall/shmmni/shm_rmid_forced/msgmax/msgmnb/msgmni/sem/auto_msgmni)\n");
	return 0;
}

static __nocfi noinline void samspaces_lkm_ipc_sysctls_host_teardown(void)
{
	if (samspaces_lkm_ipc_global_header && samspaces_lkm_ks.unregister_sysctl_table) {
		samspaces_lkm_ks.unregister_sysctl_table(samspaces_lkm_ipc_global_header);
		samspaces_lkm_ipc_global_header = NULL;
	}
}

/*
 * report the feature as present: the kernel's global ipc table relocates
 * table->data to current->nsproxy->ipc_ns, so a fake namespace is served and
 * failing here would refuse to create namespaces that work fine
 */
bool samspaces_lkm_ipc_sysctls_setup(struct ipc_namespace *ns)
{
	return true;
}

void samspaces_lkm_ipc_sysctls_retire(struct ipc_namespace *ns)
{
}

#endif /* < 6.1 */

bool samspaces_lkm_ipc_sysctls_ok(void)
{
	return samspaces_lkm_ipc_sysctls_ready && samspaces_lkm_ipc_host_sysctls_up;
}


bool samspaces_lkm_sysctl_ready(void)
{
	return samspaces_lkm_ipc_sysctls_ready;
}

__nocfi noinline void samspaces_lkm_sysctl_setup_set(struct ctl_table_set *set,
				struct ctl_table_root *root,
				int (*is_seen)(struct ctl_table_set *))
{
	if (samspaces_lkm_setup_sysctl_set_fn)
		samspaces_lkm_setup_sysctl_set_fn(set, root, is_seen);
}

__nocfi noinline void samspaces_lkm_sysctl_retire_set(struct ctl_table_set *set)
{
	if (samspaces_lkm_retire_sysctl_set_fn)
		samspaces_lkm_retire_sysctl_set_fn(set);
}

__nocfi noinline struct ctl_table_header *samspaces_lkm_sysctl_register_table(
	struct ctl_table_set *set, const char *path, struct ctl_table *table,
	size_t table_size)
{
	if (!samspaces_lkm_register_sysctl_table_fn)
		return NULL;
	return samspaces_lkm_register_sysctl_table_fn(set, path, table
						  SAMSPACES_LKM_REG_SYSCTL_PASS);
}

__nocfi noinline int samspaces_lkm_sysctl_in_egroup_p(kgid_t grp)
{
	if (!samspaces_lkm_in_egroup_p_fn)
		return 0;
	return samspaces_lkm_in_egroup_p_fn(grp);
}

int samspaces_lkm_ipc_sysctls_init(void)
{
	samspaces_lkm_setup_sysctl_set_fn =
		(void *)samspaces_lkm_sym("setup_sysctl_set");
	samspaces_lkm_retire_sysctl_set_fn =
		(void *)samspaces_lkm_sym("retire_sysctl_set");
	samspaces_lkm_register_sysctl_table_fn =
		(void *)samspaces_lkm_sym("__register_sysctl_table");
	samspaces_lkm_in_egroup_p_fn = (void *)samspaces_lkm_sym("in_egroup_p");

	
	if (!samspaces_lkm_setup_sysctl_set_fn ||
	    !samspaces_lkm_retire_sysctl_set_fn ||
	    !samspaces_lkm_register_sysctl_table_fn) {
		samspaces_lkm_warn("ipc sysctls unavailable (setup=%p retire=%p reg=%p) - ipc namespaces will be created without /proc/sys/kernel/{shmmax,...}, equivalent to SYSVIPC=y + SYSVIPC_SYSCTL=n\n",
			       samspaces_lkm_setup_sysctl_set_fn,
			       samspaces_lkm_retire_sysctl_set_fn,
			       samspaces_lkm_register_sysctl_table_fn);
		return 0;
	}
	if (!samspaces_lkm_in_egroup_p_fn)
		samspaces_lkm_warn("ipc sysctls: in_egroup_p unresolved, group check disabled\n");

	samspaces_lkm_ipc_sysctls_ready = true;

	if (samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_MODULE ||
	    !samspaces_lkm_ipcns_is_kernel_owned()) {
		if (samspaces_lkm_ipc_sysctls_host_setup()) {
			samspaces_lkm_warn("host ipc sysctls registration failed - falling back to SYSVIPC_SYSCTL=n equivalent\n");
			return 0;
		}
		samspaces_lkm_ipc_host_sysctls_up = true;
	}

	return 0;
}

void samspaces_lkm_ipc_sysctls_exit(void)
{
	if (!samspaces_lkm_ipc_sysctls_ready)
		return;

	if (samspaces_lkm_ipc_host_sysctls_up) {
		samspaces_lkm_ipc_sysctls_host_teardown();
		samspaces_lkm_ipc_host_sysctls_up = false;
	}
	samspaces_lkm_ipc_sysctls_ready = false;
}
