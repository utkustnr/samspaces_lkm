// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/bitops.h>
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/ipc_namespace.h>
#include <linux/pid_namespace.h>
#include <linux/pid.h>
#include <linux/seq_file.h>

#include "ds.h"
#include "ds_ti.h"
#include "ds_compat.h"
#ifdef SAMSPACES_LKM_LAYOUT_MANUAL
#include "ds_layout_manual.h"
#endif

// build offset kept so a kernel that disagrees with the headers is visible
// _need is the port that asks for the field
#define SAMSPACES_LKM_FIELD_N(_id, _type, _member, _need)                          \
	[_id] = { .type = #_type, .member = #_member,                                 \
		  .build = offsetof(struct _type, _member),                                  \
		  .build_size = sizeof(((struct _type *)0)->_member),                        \
		  .need = _need },
// an array has no member width, its size is the stride
#define SAMSPACES_LKM_FIELD_ARR_N(_id, _type, _member, _need)                      \
	[_id] = { .type = #_type, .member = #_member,                                 \
		  .build = offsetof(struct _type, _member), .need = _need },
#define SAMSPACES_LKM_FIELD(_id, _type, _member)                                   \
	SAMSPACES_LKM_FIELD_N(_id, _type, _member, DS_COMPAT_NEED_ANY)
#define SAMSPACES_LKM_FIELD_SYSV(_id, _type, _member)                              \
	SAMSPACES_LKM_FIELD_N(_id, _type, _member, DS_COMPAT_NEED_SYSV)
#define SAMSPACES_LKM_FIELD_MQ(_id, _type, _member)                                \
	SAMSPACES_LKM_FIELD_N(_id, _type, _member, DS_COMPAT_NEED_MQUEUE)
#define SAMSPACES_LKM_FIELD_ARR(_id, _type, _member)                               \
	SAMSPACES_LKM_FIELD_ARR_N(_id, _type, _member, DS_COMPAT_NEED_ANY)
#define SAMSPACES_LKM_FIELD_SYSV_ARR(_id, _type, _member)                          \
	SAMSPACES_LKM_FIELD_ARR_N(_id, _type, _member, DS_COMPAT_NEED_SYSV)

static struct ds_compat_field samspaces_lkm_fields[SAMSPACES_LKM_FIELD_COUNT] = {
	SAMSPACES_LKM_FIELD_ARR(SAMSPACES_LKM_F_IPC_NS_IDS, ipc_namespace, ids)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_MNT, ipc_namespace, mq_mnt)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_IPC_NS_USER_NS, ipc_namespace, user_ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_IPC_NS_UCOUNTS, ipc_namespace, ucounts)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_IPC_NS_NS, ipc_namespace, ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_IDR, pid_namespace, idr)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_LEVEL, pid_namespace, level)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_PARENT, pid_namespace, parent)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_PID_CACHEP, pid_namespace, pid_cachep)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_CHILD_REAPER, pid_namespace, child_reaper)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_USER_NS, pid_namespace, user_ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_UCOUNTS, pid_namespace, ucounts)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_PID_ALLOCATED, pid_namespace, pid_allocated)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_NS, pid_namespace, ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_NS_REBOOT, pid_namespace, reboot)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_NSPROXY_IPC_NS, nsproxy, ipc_ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_NSPROXY_PID_NS_FOR_CHILDREN, nsproxy, pid_ns_for_children)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_NSPROXY_UTS_NS, nsproxy, uts_ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_NSPROXY_MNT_NS, nsproxy, mnt_ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_NSPROXY_NET_NS, nsproxy, net_ns)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_PID, task_struct, pid)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_TGID, task_struct, tgid)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_COMM, task_struct, comm)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_NSPROXY, task_struct, nsproxy)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_THREAD_PID, task_struct, thread_pid)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_TASKS, task_struct, tasks)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_REAL_CRED, task_struct, real_cred)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_CRED, task_struct, cred)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_GROUP_LEADER, task_struct, group_leader)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_REAL_PARENT, task_struct, real_parent)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_SIGNAL, task_struct, signal)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_SIGHAND, task_struct, sighand)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_MM, task_struct, mm)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_FS, task_struct, fs)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_FLAGS, task_struct, flags)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_TASK_SE, task_struct, se)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_SEQ_FILE_BUF, seq_file, buf)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_SEQ_FILE_COUNT, seq_file, count)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_SEQ_FILE_SIZE, seq_file, size)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_PID_LEVEL, pid, level)
	SAMSPACES_LKM_FIELD_ARR(SAMSPACES_LKM_F_PID_NUMBERS, pid, numbers)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_UPID_NR, upid, nr)
	SAMSPACES_LKM_FIELD(SAMSPACES_LKM_F_UPID_NS, upid, ns)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_MAX, ipc_namespace, mq_queues_max)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_MSG_MAX, ipc_namespace, mq_msg_max)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_MAX, ipc_namespace, mq_msgsize_max)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_MSG_DEFAULT, ipc_namespace, mq_msg_default)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_MSGSIZE_DEFAULT, ipc_namespace, mq_msgsize_default)
	SAMSPACES_LKM_FIELD_SYSV_ARR(SAMSPACES_LKM_F_IPC_NS_SEM_CTLS, ipc_namespace, sem_ctls)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_USED_SEMS, ipc_namespace, used_sems)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_MSG_CTLMAX, ipc_namespace, msg_ctlmax)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNB, ipc_namespace, msg_ctlmnb)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_MSG_CTLMNI, ipc_namespace, msg_ctlmni)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_SHM_CTLMAX, ipc_namespace, shm_ctlmax)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_SHM_CTLALL, ipc_namespace, shm_ctlall)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_SHM_CTLMNI, ipc_namespace, shm_ctlmni)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_SHM_RMID_FORCED, ipc_namespace, shm_rmid_forced)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_SHM_TOT, ipc_namespace, shm_tot)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_QUEUES_COUNT, ipc_namespace, mq_queues_count)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_SET, ipc_namespace, mq_set)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_IPC_SET, ipc_namespace, ipc_set)
	SAMSPACES_LKM_FIELD_MQ(SAMSPACES_LKM_F_IPC_NS_MQ_SYSCTLS, ipc_namespace, mq_sysctls)
	SAMSPACES_LKM_FIELD_SYSV(SAMSPACES_LKM_F_IPC_NS_IPC_SYSCTLS, ipc_namespace, ipc_sysctls)
#endif
};

#define SAMSPACES_LKM_TYPE(_id, _type)                                            	[_id] = { .name = #_type, .build = sizeof(struct _type) },

static struct ds_compat_type samspaces_lkm_types[SAMSPACES_LKM_TYPE_COUNT] = {
	SAMSPACES_LKM_TYPE(SAMSPACES_LKM_T_UPID, upid)
	SAMSPACES_LKM_TYPE(SAMSPACES_LKM_T_PID_NAMESPACE, pid_namespace)
	SAMSPACES_LKM_TYPE(SAMSPACES_LKM_T_IPC_IDS, ipc_ids)
};

static struct ds_compat_layout samspaces_lkm_layout = {
	.module = "samspaces_lkm",
	.fields = samspaces_lkm_fields,
	.nfields = ARRAY_SIZE(samspaces_lkm_fields),
	.types = samspaces_lkm_types,
	.ntypes = ARRAY_SIZE(samspaces_lkm_types),
};

#ifdef SAMSPACES_LKM_LAYOUT_MANUAL
struct samspaces_lkm_manual_field {
	const char *type;
	const char *member;
	u32 off;
};

struct samspaces_lkm_manual_type {
	const char *type;
	u32 size;
};

static const struct samspaces_lkm_manual_field samspaces_lkm_manual_fields[] = {
#define SAMSPACES_LKM_MANUAL_FIELD(_type, _member, _off) { #_type, #_member, _off },
	SAMSPACES_LKM_MANUAL_OFFSETS(SAMSPACES_LKM_MANUAL_FIELD)
#undef SAMSPACES_LKM_MANUAL_FIELD
	{ NULL, NULL, 0 }
};

static const struct samspaces_lkm_manual_type samspaces_lkm_manual_types[] = {
#define SAMSPACES_LKM_MANUAL_TYPE(_type, _size) { #_type, _size },
	SAMSPACES_LKM_MANUAL_TYPES(SAMSPACES_LKM_MANUAL_TYPE)
#undef SAMSPACES_LKM_MANUAL_TYPE
	{ NULL, 0 }
};

static void samspaces_lkm_layout_manual(struct ds_compat_layout *l)
{
	unsigned int i, j;

	for (i = 0; samspaces_lkm_manual_fields[i].type; i++) {
		const struct samspaces_lkm_manual_field *m = &samspaces_lkm_manual_fields[i];
		bool found = false;

		for (j = 0; j < l->nfields; j++) {
			if (strcmp(l->fields[j].type, m->type) ||
			    strcmp(l->fields[j].member, m->member))
				continue;
			l->fields[j].live = m->off;
			l->fields[j].state = DS_COMPAT_MANUAL;
			found = true;
			break;
		}
		if (!found)
			samspaces_lkm_warn("manual table: %s.%s not in the layout\n",
				       m->type, m->member);
	}
	for (i = 0; samspaces_lkm_manual_types[i].type; i++) {
		const struct samspaces_lkm_manual_type *m = &samspaces_lkm_manual_types[i];
		bool found = false;

		for (j = 0; j < l->ntypes; j++) {
			if (strcmp(l->types[j].name, m->type))
				continue;
			l->types[j].live = m->size;
			l->types[j].state = DS_COMPAT_MANUAL;
			found = true;
			break;
		}
		if (!found)
			samspaces_lkm_warn("manual table: sizeof(%s) not in the layout\n",
				       m->type);
	}
}
#endif

static bool samspaces_lkm_layout_trusted_flag;

static bool samspaces_lkm_layout_verified(u8 state)
{
	if (state == DS_COMPAT_OK || state == DS_COMPAT_VERIFIED ||
	    state == DS_COMPAT_ANCHORED)
		return true;
#ifdef SAMSPACES_LKM_LAYOUT_MANUAL
	if (state == DS_COMPAT_MANUAL)
		return true;
#endif
#if defined(SAMSPACES_LKM_LAYOUT_FALLBACK) || defined(SAMSPACES_LKM_LAYOUT_FORCE_BUILD)
	return state == DS_COMPAT_BUILD;
#else
	return false;
#endif
}

static bool samspaces_lkm_layout_field_verified(const char *type, const char *member)
{
	unsigned int i;

	for (i = 0; i < samspaces_lkm_layout.nfields; i++) {
		if (!strcmp(samspaces_lkm_layout.fields[i].type, type) &&
		    !strcmp(samspaces_lkm_layout.fields[i].member, member))
			return samspaces_lkm_layout_verified(samspaces_lkm_layout.fields[i].state);
	}
	return false;
}

static bool samspaces_lkm_layout_type_verified(enum samspaces_lkm_type_id id)
{
	if (id >= SAMSPACES_LKM_TYPE_COUNT)
		return false;
	return samspaces_lkm_layout_verified(samspaces_lkm_types[id].state);
}

/*
 * the fields the module dereferences itself. an offset the backend did not
 * verify is not a fallback: the compiler already baked the build offset into
 * those accesses
 */
static bool samspaces_lkm_layout_required_ok(void)
{
	static const struct {
		const char *type;
		const char *member;
	} req[] = {
		{ "task_struct", "comm" },
		{ "task_struct", "pid" },
		{ "task_struct", "tgid" },
		{ "task_struct", "real_cred" },
		{ "task_struct", "cred" },
		{ "task_struct", "nsproxy" },
		{ "task_struct", "thread_pid" },
		{ "task_struct", "tasks" },
		{ "task_struct", "mm" },
		{ "task_struct", "fs" },
		{ "task_struct", "signal" },
		{ "task_struct", "sighand" },
		{ "task_struct", "flags" },
		{ "nsproxy", "uts_ns" },
		{ "nsproxy", "ipc_ns" },
		{ "nsproxy", "mnt_ns" },
		{ "nsproxy", "pid_ns_for_children" },
		{ "nsproxy", "net_ns" },
		{ "pid", "level" },
		{ "pid", "numbers" },
		{ "upid", "nr" },
		{ "upid", "ns" },
		{ "pid_namespace", "idr" },
		{ "pid_namespace", "level" },
		{ "pid_namespace", "parent" },
		{ "pid_namespace", "pid_cachep" },
		{ "pid_namespace", "pid_allocated" },
		{ "pid_namespace", "ns" },
		{ "pid_namespace", "user_ns" },
		{ "pid_namespace", "ucounts" },
		{ "pid_namespace", "child_reaper" },
		{ "pid_namespace", "reboot" },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(req); i++) {
		if (!samspaces_lkm_layout_field_verified(req[i].type, req[i].member)) {
			samspaces_lkm_info("layout: required %s.%s is not verified\n",
				       req[i].type, req[i].member);
			return false;
		}
	}
	if (!samspaces_lkm_layout_type_verified(SAMSPACES_LKM_T_UPID) ||
	    !samspaces_lkm_layout_type_verified(SAMSPACES_LKM_T_PID_NAMESPACE)) {
		samspaces_lkm_info("layout: required type size is not verified\n");
		return false;
	}
	return true;
}

bool samspaces_lkm_layout_ipcns_ok(u8 need)
{
	unsigned int i;

	if (!samspaces_lkm_layout_type_ok(SAMSPACES_LKM_T_IPC_IDS))
		return false;

	for (i = 0; i < SAMSPACES_LKM_FIELD_COUNT; i++) {
		const struct ds_compat_field *f = &samspaces_lkm_fields[i];

		if (strcmp(f->type, "ipc_namespace"))
			continue;
		if (f->need != DS_COMPAT_NEED_ANY && f->need != need)
			continue;
		if (samspaces_lkm_layout_ok(i))
			continue;
		samspaces_lkm_info("layout: %s.%s is not verified\n",
			       f->type, f->member);
		return false;
	}
	return true;
}

void samspaces_lkm_layout_init(void)
{
	samspaces_lkm_layout_trusted_flag = false;
#ifdef SAMSPACES_LKM_LAYOUT_TEST_BUILD_SHIFT
	{
		unsigned int i;

		for (i = 0; i < samspaces_lkm_layout.nfields; i++) {
			struct ds_compat_field *f = &samspaces_lkm_layout.fields[i];

			if (!strcmp(f->type, "ipc_namespace") ||
			    !strcmp(f->type, "seq_file"))
				continue;
			f->build += SAMSPACES_LKM_LAYOUT_TEST_BUILD_SHIFT;
		}
		for (i = 0; i < samspaces_lkm_layout.ntypes; i++)
			samspaces_lkm_layout.types[i].build +=
				SAMSPACES_LKM_LAYOUT_TEST_BUILD_SHIFT;
	}
#endif
	ds_compat_layout_init(&samspaces_lkm_layout);
#ifdef SAMSPACES_LKM_LAYOUT_FORCE_BUILD
	ds_compat_layout_force_build(&samspaces_lkm_layout);
#elif defined(SAMSPACES_LKM_LAYOUT_FALLBACK)
	ds_compat_layout_fallback(&samspaces_lkm_layout);
#endif
#ifdef SAMSPACES_LKM_LAYOUT_MANUAL
	samspaces_lkm_layout_manual(&samspaces_lkm_layout);
#endif
	samspaces_lkm_layout_trusted_flag = samspaces_lkm_layout_required_ok();
	if (!samspaces_lkm_layout_trusted_flag)
		samspaces_lkm_warn("layout: kernel owned fields are not verified, namespace features stay off\n");
}

void samspaces_lkm_layout_exit(void)
{
	ds_compat_layout_exit();
}

bool samspaces_lkm_layout_trusted(void)
{
	return samspaces_lkm_layout_trusted_flag;
}

void samspaces_lkm_layout_show(struct seq_file *m)
{
	unsigned int i;

	seq_puts(m, "layout                       state      live/build\n");
	for (i = 0; i < samspaces_lkm_layout.nfields; i++) {
		const struct ds_compat_field *f = &samspaces_lkm_layout.fields[i];
		char name[48];

		snprintf(name, sizeof(name), "%s.%s", f->type, f->member);
		seq_printf(m, "%-28s %-10s %u/%u\n", name,
			   ds_compat_state_name(f->state), f->live, f->build);
	}
	for (i = 0; i < samspaces_lkm_layout.ntypes; i++) {
		const struct ds_compat_type *t = &samspaces_lkm_layout.types[i];

		seq_printf(m, "sizeof(%-20s) %-10s %u/%u\n", t->name,
			   ds_compat_state_name(t->state), t->live, t->build);
	}
}

u32 samspaces_lkm_layout_build_off(enum samspaces_lkm_field_id id)
{
	if (id >= SAMSPACES_LKM_FIELD_COUNT)
		return 0;

	return samspaces_lkm_fields[id].build;
}

u32 samspaces_lkm_layout_off(enum samspaces_lkm_field_id id)
{
	if (id >= SAMSPACES_LKM_FIELD_COUNT)
		return 0;
	return samspaces_lkm_fields[id].live;
}

static bool samspaces_lkm_layout_state_ok(u8 state)
{
	return state == DS_COMPAT_OK || state == DS_COMPAT_VERIFIED ||
	       state == DS_COMPAT_ANCHORED || state == DS_COMPAT_MANUAL ||
	       state == DS_COMPAT_BUILD;
}

bool samspaces_lkm_layout_ok(enum samspaces_lkm_field_id id)
{
	if (id >= SAMSPACES_LKM_FIELD_COUNT)
		return false;
	return samspaces_lkm_layout_state_ok(samspaces_lkm_fields[id].state);
}

void *samspaces_lkm_layout_ptr(void *base, enum samspaces_lkm_field_id id)
{
	if (!base || !samspaces_lkm_layout_ok(id))
		return NULL;
	return (char *)base + samspaces_lkm_layout_off(id);
}

u32 samspaces_lkm_layout_type_size(enum samspaces_lkm_type_id id)
{
	if (id >= SAMSPACES_LKM_TYPE_COUNT)
		return 0;
	return samspaces_lkm_types[id].live;
}

bool samspaces_lkm_layout_type_ok(enum samspaces_lkm_type_id id)
{
	if (id >= SAMSPACES_LKM_TYPE_COUNT)
		return false;
	return samspaces_lkm_layout_state_ok(samspaces_lkm_types[id].state);
}

u32 samspaces_lkm_pidns_size(void)
{
	u32 live = 0;

	if (samspaces_lkm_layout_type_ok(SAMSPACES_LKM_T_PID_NAMESPACE))
		live = samspaces_lkm_layout_type_size(SAMSPACES_LKM_T_PID_NAMESPACE);
	if (live < sizeof(struct pid_namespace))
		live = sizeof(struct pid_namespace);
	return live;
}

void samspaces_lkm_layout_report(void)
{
	ds_compat_layout_report(&samspaces_lkm_layout);
}
