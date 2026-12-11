// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "ds.h"
#include "ds_ksym.h"
#include "ds_status.h"
#include "ds_ti.h"
#include "ds_hook.h"

// block inserted where task_state prints it
// task_state is inlined so a hook cannot reach inside
static bool samspaces_lkm_status_enable = true;
module_param_named(nspid, samspaces_lkm_status_enable, bool, 0444);
MODULE_PARM_DESC(nspid, "emulate the NStgid/NSpid/NSpgid/NSsid lines the kernel omits, on by default");

static bool samspaces_lkm_status_append;
module_param_named(nspid_append, samspaces_lkm_status_append, bool, 0444);
MODULE_PARM_DESC(nspid_append,
	"append the NS block at the end of the file instead of the position the kernel prints it in");

static void (*samspaces_lkm_seq_puts_fn)(struct seq_file *m, const char *s);
static int (*samspaces_lkm_seq_write_fn)(struct seq_file *m, const void *p,
				     size_t size);
static void (*samspaces_lkm_seq_putc_fn)(struct seq_file *m, char c);
static void (*samspaces_lkm_seq_dec_fn)(struct seq_file *m, const char *delimiter,
				    unsigned long long num);

static pid_t (*samspaces_lkm_task_nr_ns_fn)(struct task_struct *task,
					enum pid_type type,
					struct pid_namespace *ns);

static struct ds_hook samspaces_lkm_status_hook;
static bool samspaces_lkm_status_hooked;
static int (*samspaces_lkm_status_orig)(struct seq_file *m, struct pid_namespace *ns,
				    struct pid *pid, struct task_struct *task);

// insert stays off until init finds the seq_file offsets
static bool samspaces_lkm_status_can_insert;
static bool samspaces_lkm_status_seq_bad;
static u32 samspaces_lkm_sf_buf, samspaces_lkm_sf_count, samspaces_lkm_sf_size;
static u32 samspaces_lkm_pid_level_off, samspaces_lkm_pid_numbers_off;
static u32 samspaces_lkm_upid_ns_off, samspaces_lkm_upid_stride;

static __nocfi noinline void samspaces_lkm_put_str(struct seq_file *m, const char *s)
{
	if (samspaces_lkm_seq_puts_fn)
		samspaces_lkm_seq_puts_fn(m, s);
	else
		samspaces_lkm_seq_write_fn(m, s, strlen(s));
}

static struct pid_namespace *samspaces_lkm_ns_at(struct pid *pid, int level)
{
	char *base = (char *)pid + samspaces_lkm_pid_numbers_off;

	return *(struct pid_namespace **)(base + level * samspaces_lkm_upid_stride +
					  samspaces_lkm_upid_ns_off);
}

static int samspaces_lkm_pid_level_of(struct pid *pid)
{
	return *(int *)((char *)pid + samspaces_lkm_pid_level_off);
}

static int samspaces_lkm_ns_level_of(struct pid_namespace *ns)
{
	return *(int *)((char *)ns + samspaces_lkm_layout_off(SAMSPACES_LKM_F_PID_NS_LEVEL));
}

// same bytes as array.c
// the trailing newline belongs to the caller
static __nocfi noinline int samspaces_lkm_ns_block(char *buf, size_t size,
					 struct task_struct *task,
			      struct pid_namespace *ns, struct pid *pid)
{
	static const struct {
		const char *tag;
		enum pid_type type;
	} lines[] = {
		{ "NStgid:", PIDTYPE_TGID },
		{ "NSpid:", PIDTYPE_PID },
		{ "NSpgid:", PIDTYPE_PGID },
		{ "NSsid:", PIDTYPE_SID },
	};
	int from = samspaces_lkm_ns_level_of(ns);
	int to = samspaces_lkm_pid_level_of(pid);
	int len = 0;
	unsigned int i;
	int g;

	for (i = 0; i < ARRAY_SIZE(lines); i++) {
		len += scnprintf(buf + len, size - len, "\n%s", lines[i].tag);
		for (g = from; g <= to; g++) {
			pid_t nr = samspaces_lkm_task_nr_ns_fn(task, lines[i].type,
							   samspaces_lkm_ns_at(pid, g));

			len += scnprintf(buf + len, size - len, "\t%d", nr);
		}
		if (len >= (int)size - 1)
			return -ENOSPC;
	}

	return len;
}

// append fallback
static __nocfi noinline void samspaces_lkm_ns_lines(struct seq_file *m,
					       struct task_struct *task,
			       struct pid_namespace *ns, struct pid *pid,
			       enum pid_type type)
{
	int from = samspaces_lkm_ns_level_of(ns);
	int to = samspaces_lkm_pid_level_of(pid);
	int g;

	for (g = from; g <= to; g++)
		samspaces_lkm_seq_dec_fn(m, "\t",
				     (unsigned long long)samspaces_lkm_task_nr_ns_fn(
					     task, type, samspaces_lkm_ns_at(pid, g)));
}

static __nocfi noinline void samspaces_lkm_status_append_block(struct seq_file *m,
					  struct task_struct *task,
					  struct pid_namespace *ns,
					  struct pid *pid)
{
	samspaces_lkm_put_str(m, "NStgid:");
	samspaces_lkm_ns_lines(m, task, ns, pid, PIDTYPE_TGID);
	samspaces_lkm_put_str(m, "\nNSpid:");
	samspaces_lkm_ns_lines(m, task, ns, pid, PIDTYPE_PID);
	samspaces_lkm_put_str(m, "\nNSpgid:");
	samspaces_lkm_ns_lines(m, task, ns, pid, PIDTYPE_PGID);
	samspaces_lkm_put_str(m, "\nNSsid:");
	samspaces_lkm_ns_lines(m, task, ns, pid, PIDTYPE_SID);
	samspaces_lkm_seq_putc_fn(m, '\n');
}

// insert before the newline that ends the Groups line
static bool samspaces_lkm_status_at(const char *buf, unsigned long count,
				unsigned long *at)
{
	const char *p = buf;
	const char *end = buf + count;

	while (p + 8 < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p - 8));

		if (!nl)
			return false;
		if (!memcmp(nl + 1, "Groups:", 7)) {
			const char *eol = memchr(nl + 8, '\n', (size_t)(end - (nl + 8)));

			if (!eol)
				return false;
			*at = (unsigned long)(eol - buf);
			return true;
		}
		p = nl + 1;
	}

	return false;
}

static bool samspaces_lkm_status_insert(struct seq_file *m, struct task_struct *task,
				    struct pid_namespace *ns, struct pid *pid)
{
	char block[512];
	char *buf;
	unsigned long count, size, at;
	int len;

	buf = *(char **)((char *)m + samspaces_lkm_sf_buf);
	count = *(unsigned long *)((char *)m + samspaces_lkm_sf_count);
	size = *(unsigned long *)((char *)m + samspaces_lkm_sf_size);

	/*
	 * the build offsets are the only source for the seq_file prefix, so the
	 * pointers get one sanity pass before the buffer is moved
	 */
	if (!buf || count > size || size < PAGE_SIZE || size > (1U << 20)) {
		if (!samspaces_lkm_status_seq_bad) {
			samspaces_lkm_status_seq_bad = true;
			samspaces_lkm_status_can_insert = false;
			samspaces_lkm_warn("NSpid emulation: seq_file layout refused (buf=%p count=%lu size=%lu), appending from now on\n",
				       buf, count, size);
		}
		return false;
	}

	if (!samspaces_lkm_status_at(buf, count, &at))
		return false;

	/* kernel with CONFIG_PID_NS=y already emits NStgid right after Groups */
	if (at + 8 <= count && !memcmp(buf + at + 1, "NStgid:", 7))
		return true;

	len = samspaces_lkm_ns_block(block, sizeof(block), task, ns, pid);
	if (len <= 0 || count + len >= size)
		return false;

	memmove(buf + at + len, buf + at, count - at);
	memcpy(buf + at, block, len);
	*(unsigned long *)((char *)m + samspaces_lkm_sf_count) = count + len;

	return true;
}

SAMSPACES_LKM_ENTRY __nocfi noinline int samspaces_lkm_status_wrap(struct seq_file *m,
					   struct pid_namespace *ns,
					   struct pid *pid,
					   struct task_struct *task)
{
	int ret;

	ret = ds_hook_call_orig(&samspaces_lkm_status_hook, samspaces_lkm_status_orig)(
		m, ns, pid, task);
	ds_hook_leave(&samspaces_lkm_status_hook);
	if (ret || !task || !pid || !ns)
		return ret;

	if (samspaces_lkm_status_can_insert &&
	    samspaces_lkm_status_insert(m, task, ns, pid))
		return ret;

	samspaces_lkm_status_append_block(m, task, ns, pid);
	return ret;
}

// gki kernel has CONFIG_PID_NS off so proc_pid_status emits no NS lines
int samspaces_lkm_status_init(void)
{
	int ret;

	if (!samspaces_lkm_status_enable) {
		samspaces_lkm_info("NSpid emulation off: nspid=0\n");
		return 0;
	}

	samspaces_lkm_seq_puts_fn = (void *)samspaces_lkm_sym("__seq_puts");
	samspaces_lkm_seq_write_fn = (void *)samspaces_lkm_sym("seq_write");
	samspaces_lkm_seq_putc_fn = (void *)samspaces_lkm_sym("seq_putc");
	samspaces_lkm_seq_dec_fn = (void *)samspaces_lkm_sym("seq_put_decimal_ull");
	samspaces_lkm_task_nr_ns_fn = (void *)samspaces_lkm_sym("__task_pid_nr_ns");

	if ((!samspaces_lkm_seq_puts_fn && !samspaces_lkm_seq_write_fn) ||
	    !samspaces_lkm_seq_putc_fn || !samspaces_lkm_seq_dec_fn ||
	    !samspaces_lkm_task_nr_ns_fn) {
		samspaces_lkm_warn("NSpid emulation skipped, helpers missing (puts=%p write=%p putc=%p dec=%p nr_ns=%p)\n",
			       samspaces_lkm_seq_puts_fn, samspaces_lkm_seq_write_fn,
			       samspaces_lkm_seq_putc_fn, samspaces_lkm_seq_dec_fn,
			       samspaces_lkm_task_nr_ns_fn);
		return -ENODATA;
	}

	// struct pid offsets are needed by both paths
	// a zero offset here reads pid->count as a level
	if (!samspaces_lkm_layout_ok(SAMSPACES_LKM_F_PID_LEVEL) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_PID_NUMBERS) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_UPID_NS) ||
	    !samspaces_lkm_layout_ok(SAMSPACES_LKM_F_PID_NS_LEVEL) ||
	    !samspaces_lkm_layout_type_ok(SAMSPACES_LKM_T_UPID)) {
		samspaces_lkm_warn("NSpid emulation skipped, struct pid layout refused\n");
		return -ENODATA;
	}

	samspaces_lkm_pid_level_off = samspaces_lkm_layout_off(SAMSPACES_LKM_F_PID_LEVEL);
	samspaces_lkm_pid_numbers_off = samspaces_lkm_layout_off(SAMSPACES_LKM_F_PID_NUMBERS);
	samspaces_lkm_upid_ns_off = samspaces_lkm_layout_off(SAMSPACES_LKM_F_UPID_NS);
	samspaces_lkm_upid_stride = samspaces_lkm_layout_type_size(SAMSPACES_LKM_T_UPID);

	if (samspaces_lkm_layout_ok(SAMSPACES_LKM_F_SEQ_FILE_BUF) &&
	    samspaces_lkm_layout_ok(SAMSPACES_LKM_F_SEQ_FILE_COUNT) &&
	    samspaces_lkm_layout_ok(SAMSPACES_LKM_F_SEQ_FILE_SIZE)) {
		samspaces_lkm_sf_buf = samspaces_lkm_layout_off(SAMSPACES_LKM_F_SEQ_FILE_BUF);
		samspaces_lkm_sf_count = samspaces_lkm_layout_off(SAMSPACES_LKM_F_SEQ_FILE_COUNT);
		samspaces_lkm_sf_size = samspaces_lkm_layout_off(SAMSPACES_LKM_F_SEQ_FILE_SIZE);
		samspaces_lkm_status_can_insert = !samspaces_lkm_status_append;
	}

	if (ds_hook_kprobe_only()) {
		ret = ds_hook_install_kprobe(&samspaces_lkm_status_hook,
					     "proc_pid_status",
					     "samspaces_lkm_status_wrap",
					     (void **)&samspaces_lkm_status_orig);
	} else {
		ret = ds_hook_install_text(&samspaces_lkm_status_hook, "proc_pid_status",
					   "samspaces_lkm_status_wrap",
					   (void **)&samspaces_lkm_status_orig);
		if (ret) {
			samspaces_lkm_warn("NSpid emulation: proc_pid_status text route refused (%d), trying kprobe\n",
				       ret);
			ret = ds_hook_install_kprobe(&samspaces_lkm_status_hook,
						     "proc_pid_status",
						     "samspaces_lkm_status_wrap",
						     (void **)&samspaces_lkm_status_orig);
		}
	}
	if (ret) {
		samspaces_lkm_warn("NSpid emulation skipped, proc_pid_status hook failed (%d)\n",
			       ret);
		return ret;
	}

	samspaces_lkm_status_hooked = true;

	if (samspaces_lkm_status_can_insert)
		samspaces_lkm_info("NSpid emulation: block goes where the kernel prints it, after Groups: (nspid_append=0)\n");
	else if (samspaces_lkm_status_append)
		samspaces_lkm_warn("NSpid emulation: block is appended at the end of the file (nspid_append=1)\n");
	else
		samspaces_lkm_warn("NSpid emulation: block is appended at the end, the seq_file offsets are not in BTF\n");
	samspaces_lkm_info("NSpid emulation: proc_pid_status 0x%016lx wrapped (orig=0x%016lx)\n",
		       samspaces_lkm_status_hook.addr, samspaces_lkm_status_hook.orig);
	return 0;
}

bool samspaces_lkm_status_ready(void)
{
	return samspaces_lkm_status_hooked;
}

bool samspaces_lkm_status_can_insert_pos(void)
{
	return samspaces_lkm_status_can_insert;
}

void samspaces_lkm_status_exit(void)
{
	if (samspaces_lkm_status_hooked) {
		ds_hook_remove(&samspaces_lkm_status_hook);
		samspaces_lkm_status_hooked = false;
	}
}
