/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SAMSPACES_LKM_DS_TI_H
#define SAMSPACES_LKM_DS_TI_H

#include <linux/types.h>
#include <linux/version.h>

// offsets come from the running kernel BTF
// a field the running kernel does not place where the headers do is refused
enum samspaces_lkm_field_id {
	SAMSPACES_LKM_F_IPC_NS_IDS,
	SAMSPACES_LKM_F_IPC_NS_MQ_MNT,
	SAMSPACES_LKM_F_IPC_NS_USER_NS,
	SAMSPACES_LKM_F_IPC_NS_UCOUNTS,
	SAMSPACES_LKM_F_IPC_NS_NS,
	SAMSPACES_LKM_F_PID_NS_IDR,
	SAMSPACES_LKM_F_PID_NS_LEVEL,
	SAMSPACES_LKM_F_PID_NS_PARENT,
	SAMSPACES_LKM_F_PID_NS_PID_CACHEP,
	SAMSPACES_LKM_F_PID_NS_CHILD_REAPER,
	SAMSPACES_LKM_F_PID_NS_USER_NS,
	SAMSPACES_LKM_F_PID_NS_UCOUNTS,
	SAMSPACES_LKM_F_PID_NS_PID_ALLOCATED,
	SAMSPACES_LKM_F_PID_NS_NS,
	SAMSPACES_LKM_F_PID_NS_REBOOT,
	SAMSPACES_LKM_F_NSPROXY_IPC_NS,
	SAMSPACES_LKM_F_NSPROXY_PID_NS_FOR_CHILDREN,
	SAMSPACES_LKM_F_NSPROXY_UTS_NS,
	SAMSPACES_LKM_F_NSPROXY_MNT_NS,
	SAMSPACES_LKM_F_NSPROXY_NET_NS,
	SAMSPACES_LKM_F_TASK_PID,
	SAMSPACES_LKM_F_TASK_TGID,
	SAMSPACES_LKM_F_TASK_COMM,
	SAMSPACES_LKM_F_TASK_NSPROXY,
	SAMSPACES_LKM_F_TASK_THREAD_PID,
	SAMSPACES_LKM_F_TASK_TASKS,
	SAMSPACES_LKM_F_TASK_REAL_CRED,
	SAMSPACES_LKM_F_TASK_CRED,
	SAMSPACES_LKM_F_TASK_SIGNAL,
	SAMSPACES_LKM_F_TASK_SIGHAND,
	SAMSPACES_LKM_F_TASK_MM,
	SAMSPACES_LKM_F_TASK_FS,
	SAMSPACES_LKM_F_TASK_FLAGS,
	SAMSPACES_LKM_F_SEQ_FILE_BUF,
	SAMSPACES_LKM_F_SEQ_FILE_COUNT,
	SAMSPACES_LKM_F_SEQ_FILE_SIZE,
	SAMSPACES_LKM_F_PID_LEVEL,
	SAMSPACES_LKM_F_PID_NUMBERS,
	SAMSPACES_LKM_F_UPID_NR,
	SAMSPACES_LKM_F_UPID_NS,
	SAMSPACES_LKM_F_CRED_USER_NS,
	SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_MAX,
	SAMSPACES_LKM_F_IPC_NS_MQ_MSG_MAX,
	SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_MAX,
	SAMSPACES_LKM_F_IPC_NS_MQ_MSG_DEFAULT,
	SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_DEFAULT,
	SAMSPACES_LKM_F_IPC_NS_SEM_CTLS,
	SAMSPACES_LKM_F_IPC_NS_USED_SEMS,
	SAMSPACES_LKM_F_IPC_NS_MSG_CTLMAX,
	SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNB,
	SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNI,
	SAMSPACES_LKM_F_IPC_NS_SHM_CTLMAX,
	SAMSPACES_LKM_F_IPC_NS_SHM_CTLALL,
	SAMSPACES_LKM_F_IPC_NS_SHM_CTLMNI,
	SAMSPACES_LKM_F_IPC_NS_SHM_RMID_FORCED,
	SAMSPACES_LKM_F_IPC_NS_SHM_TOT,
	SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_COUNT,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	// per ns sysctl sets exist from 6.1 on
	SAMSPACES_LKM_F_IPC_NS_MQ_SET,
	SAMSPACES_LKM_F_IPC_NS_IPC_SET,
	SAMSPACES_LKM_F_IPC_NS_MQ_SYSCTLS,
	SAMSPACES_LKM_F_IPC_NS_IPC_SYSCTLS,
#endif
	SAMSPACES_LKM_FIELD_COUNT
};

// sizes needed to walk a flexible array
enum samspaces_lkm_type_id {
	SAMSPACES_LKM_T_UPID,
	SAMSPACES_LKM_T_PID_NAMESPACE,
	SAMSPACES_LKM_T_IPC_IDS,
	SAMSPACES_LKM_TYPE_COUNT
};

struct seq_file;

void samspaces_lkm_layout_init(void);
void samspaces_lkm_layout_exit(void);
void samspaces_lkm_layout_report(void);
bool samspaces_lkm_layout_trusted(void);
void samspaces_lkm_layout_show(struct seq_file *m);
u32 samspaces_lkm_pidns_size(void);

// running kernel sizeof or 0 when refused
u32 samspaces_lkm_layout_type_size(enum samspaces_lkm_type_id id);

/*
 * the table is the only way a namespace member is reached, so verifying the
 * ones the port asks for covers every access
 */
bool samspaces_lkm_layout_ipcns_ok(u8 need);
bool samspaces_lkm_layout_type_ok(enum samspaces_lkm_type_id id);

// compact offset caches populated once at layout init for single-load hot paths
extern u32 samspaces_lkm_live_offs[SAMSPACES_LKM_FIELD_COUNT];
extern u32 samspaces_lkm_build_offs[SAMSPACES_LKM_FIELD_COUNT];

// running kernel offset or 0 when refused
// callers check samspaces_lkm_layout_ok() first
static inline u32 samspaces_lkm_layout_off(enum samspaces_lkm_field_id id)
{
	return (unsigned int)id < SAMSPACES_LKM_FIELD_COUNT ?
		samspaces_lkm_live_offs[id] : 0;
}

static inline u32 samspaces_lkm_layout_build_off(enum samspaces_lkm_field_id id)
{
	return (unsigned int)id < SAMSPACES_LKM_FIELD_COUNT ?
		samspaces_lkm_build_offs[id] : 0;
}

bool samspaces_lkm_layout_ok(enum samspaces_lkm_field_id id);

#endif /* SAMSPACES_LKM_DS_TI_H */
