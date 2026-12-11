// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SAMSPACES_LKM_IPCNS_H
#define SAMSPACES_LKM_IPCNS_H

#include <linux/types.h>
#include <linux/ipc_namespace.h>
#include <linux/ns_common.h>
#include <linux/proc_ns.h>

#include "ds_ti.h"

extern const struct proc_ns_operations samspaces_lkm_ipcns_ops;

int samspaces_lkm_ipcns_init(void);
void samspaces_lkm_ipcns_exit(void);


struct user_namespace;

struct ipc_namespace *samspaces_lkm_ipcns_create(struct user_namespace *user_ns);

struct ipc_namespace *samspaces_lkm_ipcns_get(struct ipc_namespace *ns);
struct ipc_namespace *samspaces_lkm_ipcns_get_not_zero(struct ipc_namespace *ns);
void samspaces_lkm_ipcns_put(struct ipc_namespace *ns);

bool samspaces_lkm_ipcns_is_ours(struct ipc_namespace *ns);

extern bool samspaces_lkm_ipcns_kernel_owned;
extern u32 samspaces_lkm_ipcns_ids_stride;

static inline bool samspaces_lkm_ipcns_is_kernel_owned(void)
{
	return samspaces_lkm_ipcns_kernel_owned;
}

struct ipc_namespace *samspaces_lkm_copy_ipcs_wrap(unsigned long flags,
					       struct user_namespace *user_ns,
					       struct ipc_namespace *old_ns);
void samspaces_lkm_put_ipcns_wrap(struct ipc_namespace *ns);


bool samspaces_lkm_ipcns_is_host(struct ipc_namespace *ns);
struct ipc_namespace *samspaces_lkm_ipcns_host_ns(void);


bool samspaces_lkm_ipcns_busy(void);
bool samspaces_lkm_ipcns_ready(void);


bool samspaces_lkm_ipcns_task_is_host(struct task_struct *task);


bool samspaces_lkm_ipcns_in_use(struct ipc_namespace *ns);


struct ipc_namespace *samspaces_lkm_ipcns_current(void);
struct ipc_namespace *samspaces_lkm_ipcns_task_ns(struct task_struct *task);

/* sem, msg and shm share one array in that order */
#define SAMSPACES_LKM_IPC_IDS_COUNT	3

/*
 * a namespace the kernel allocated follows the running kernel layout, the
 * module's own follow this build, so members go through here
 */
static inline u32 samspaces_lkm_ipcns_off(enum samspaces_lkm_field_id id)
{
	return samspaces_lkm_ipcns_kernel_owned ?
		samspaces_lkm_layout_off(id) :
		samspaces_lkm_layout_build_off(id);
}

static inline void *samspaces_lkm_ipcns_field(struct ipc_namespace *ns,
					      enum samspaces_lkm_field_id id)
{
	return (char *)ns + samspaces_lkm_ipcns_off(id);
}

static inline u32 samspaces_lkm_ipcns_ids_size(void)
{
	return samspaces_lkm_ipcns_ids_stride;
}

static inline struct ipc_ids *samspaces_lkm_ipcns_ids(struct ipc_namespace *ns,
						      int which)
{
	void *ids = samspaces_lkm_ipcns_field(ns, SAMSPACES_LKM_F_IPC_NS_IDS);

	return (struct ipc_ids *)((char *)ids +
				  which * (int)samspaces_lkm_ipcns_ids_stride);
}

#define samspaces_lkm_ns_int(_ns, _id)                                             \
	(*(int *)samspaces_lkm_ipcns_field((_ns), (_id)))
#define samspaces_lkm_ns_uint(_ns, _id)                                            \
	(*(unsigned int *)samspaces_lkm_ipcns_field((_ns), (_id)))
#define samspaces_lkm_ns_ulong(_ns, _id)                                           \
	(*(unsigned long *)samspaces_lkm_ipcns_field((_ns), (_id)))
#define samspaces_lkm_ns_size(_ns, _id)                                            \
	(*(size_t *)samspaces_lkm_ipcns_field((_ns), (_id)))
#define samspaces_lkm_ns_int_ptr(_ns, _id)                                         \
	((int *)samspaces_lkm_ipcns_field((_ns), (_id)))
#define samspaces_lkm_ns_ptr(_ns, _id, _type)                                      \
	(*(_type **)samspaces_lkm_ipcns_field((_ns), (_id)))

struct vfsmount;

static inline struct user_namespace *
samspaces_lkm_ipcns_user_ns(struct ipc_namespace *ns)
{
	return samspaces_lkm_ns_ptr(ns, SAMSPACES_LKM_F_IPC_NS_USER_NS,
				struct user_namespace);
}

static inline void samspaces_lkm_ipcns_set_user_ns(struct ipc_namespace *ns,
					       struct user_namespace *user_ns)
{
	samspaces_lkm_ns_ptr(ns, SAMSPACES_LKM_F_IPC_NS_USER_NS,
			 struct user_namespace) = user_ns;
}

static inline struct vfsmount *samspaces_lkm_ipcns_mq_mnt(struct ipc_namespace *ns)
{
	return samspaces_lkm_ns_ptr(ns, SAMSPACES_LKM_F_IPC_NS_MQ_MNT, struct vfsmount);
}

static inline void samspaces_lkm_ipcns_set_mq_mnt(struct ipc_namespace *ns,
					      struct vfsmount *mnt)
{
	samspaces_lkm_ns_ptr(ns, SAMSPACES_LKM_F_IPC_NS_MQ_MNT, struct vfsmount) = mnt;
}

#endif /* SAMSPACES_LKM_IPCNS_H */
