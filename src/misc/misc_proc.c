// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * The control plane, and the plumbing the proc files this module adds share.
 *
 * Droidspaces has to be able to ask what is available instead of probing for
 * behaviour it might not get, and an operator has to be able to see which
 * feature was refused and on which symbol. /proc/samspaces_devtmpfs/status is that
 * answer: one line per feature, filled in by the init path that owns it, and
 * open for reading to everyone because it describes the kernel rather than any
 * one container.
 *
 * It is read only. The nodes that take a write, the cgroup limits in stage 4
 * above all, arrive with their enforcement and refuse a container task at the
 * point where the write would take effect, not here.
 */

#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "misc.h"
#include "misc_proc.h"
#include "devtmpfs/devtmpfs.h"

#define SAMSPACES_DEVTMPFS_REPORT_SLOTS 24
#define SAMSPACES_DEVTMPFS_REPORT_NAME 28
#define SAMSPACES_DEVTMPFS_REPORT_STATE 14
#define SAMSPACES_DEVTMPFS_REPORT_DETAIL 72

static struct {
	bool used;
	char name[SAMSPACES_DEVTMPFS_REPORT_NAME];
	char state[SAMSPACES_DEVTMPFS_REPORT_STATE];
	char detail[SAMSPACES_DEVTMPFS_REPORT_DETAIL];
} samspaces_devtmpfs_report_slots[SAMSPACES_DEVTMPFS_REPORT_SLOTS];

static DEFINE_MUTEX(samspaces_devtmpfs_report_lock);

static struct proc_dir_entry *samspaces_devtmpfs_dir;
static struct proc_dir_entry *(*samspaces_devtmpfs_proc_mkdir)(const char *name,
		struct proc_dir_entry *parent);
static struct proc_dir_entry *(*samspaces_devtmpfs_proc_create)(const char *name,
		umode_t mode, struct proc_dir_entry *parent,
		const struct proc_ops *ops);
static int (*samspaces_devtmpfs_proc_remove_subtree)(const char *name,
		struct proc_dir_entry *parent);

void samspaces_devtmpfs_report(const char *name, const char *state, const char *detail)
{
	unsigned int i;

	if (!name || !state)
		return;

	mutex_lock(&samspaces_devtmpfs_report_lock);

	for (i = 0; i < SAMSPACES_DEVTMPFS_REPORT_SLOTS; i++) {
		if (samspaces_devtmpfs_report_slots[i].used &&
		    strcmp(samspaces_devtmpfs_report_slots[i].name, name))
			continue;
		break;
	}

	if (i == SAMSPACES_DEVTMPFS_REPORT_SLOTS) {
		samspaces_devtmpfs_warn("report full, dropped: %s\n", name);
		mutex_unlock(&samspaces_devtmpfs_report_lock);
		return;
	}

	samspaces_devtmpfs_report_slots[i].used = true;
	strscpy(samspaces_devtmpfs_report_slots[i].name, name,
		sizeof(samspaces_devtmpfs_report_slots[i].name));
	strscpy(samspaces_devtmpfs_report_slots[i].state, state,
		sizeof(samspaces_devtmpfs_report_slots[i].state));
	strscpy(samspaces_devtmpfs_report_slots[i].detail, detail ? detail : "",
		sizeof(samspaces_devtmpfs_report_slots[i].detail));

	mutex_unlock(&samspaces_devtmpfs_report_lock);
}

ssize_t samspaces_devtmpfs_proc_read_text(char __user *ubuf, size_t count,
				      loff_t *ppos, const char *text, int len)
{
	if (*ppos < 0)
		return -EINVAL;

	if (len <= 0 || *ppos >= len)
		return 0;

	if (count > len - *ppos)
		count = len - *ppos;

	if (copy_to_user(ubuf, text + *ppos, count))
		return -EFAULT;

	*ppos += count;

	return count;
}

loff_t samspaces_devtmpfs_proc_llseek(struct file *file, loff_t offset, int whence)
{
	loff_t pos;

	switch (whence) {
	case SEEK_SET:
		pos = offset;
		break;
	case SEEK_CUR:
		pos = file->f_pos + offset;
		break;
	/* these files carry no size, so SEEK_END is the start plus offset */
	case SEEK_END:
		pos = offset;
		break;
	default:
		return -EINVAL;
	}

	if (pos < 0)
		return -EINVAL;

	file->f_pos = pos;

	return pos;
}

static int samspaces_devtmpfs_report_text(char *buf, int size)
{
	int len = 0;
	unsigned int i;

	mutex_lock(&samspaces_devtmpfs_report_lock);

	for (i = 0; i < SAMSPACES_DEVTMPFS_REPORT_SLOTS; i++) {
		if (!samspaces_devtmpfs_report_slots[i].used)
			continue;
		if (len >= size - 1)
			break;

		if (!strcmp(samspaces_devtmpfs_report_slots[i].name, "devtmpfs") &&
		    samspaces_devtmpfs_is_ready()) {
			len += scnprintf(buf + len, size - len,
				"%-24s %-14s %lu nodes, fs registered\n",
				"devtmpfs", "ready",
				samspaces_devtmpfs_nodes_count());
		} else {
			len += scnprintf(buf + len, size - len, "%-24s %-14s %s\n",
				samspaces_devtmpfs_report_slots[i].name,
				samspaces_devtmpfs_report_slots[i].state,
				samspaces_devtmpfs_report_slots[i].detail);
		}
	}

	mutex_unlock(&samspaces_devtmpfs_report_lock);

	return len;
}

static ssize_t samspaces_devtmpfs_status_read(struct file *file, char __user *ubuf,
					  size_t count, loff_t *ppos)
{
	char *buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	ssize_t ret;

	if (!buf)
		return -ENOMEM;

	ret = samspaces_devtmpfs_proc_read_text(ubuf, count, ppos, buf,
					    samspaces_devtmpfs_report_text(buf, PAGE_SIZE));
	kfree(buf);

	return ret;
}

static ssize_t samspaces_devtmpfs_version_read(struct file *file, char __user *ubuf,
					   size_t count, loff_t *ppos)
{
	static const char version[] = __stringify(SAMSPACES_DEVTMPFS_ABI) "\n";

	return samspaces_devtmpfs_proc_read_text(ubuf, count, ppos, version,
					     sizeof(version) - 1);
}

static const struct proc_ops samspaces_devtmpfs_status_ops = {
	.proc_read	= samspaces_devtmpfs_status_read,
	.proc_lseek	= samspaces_devtmpfs_proc_llseek,
};

static const struct proc_ops samspaces_devtmpfs_version_ops = {
	.proc_read	= samspaces_devtmpfs_version_read,
	.proc_lseek	= samspaces_devtmpfs_proc_llseek,
};

static int samspaces_devtmpfs_proc_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "proc_mkdir",		(void **)&samspaces_devtmpfs_proc_mkdir },
		{ "proc_create",	(void **)&samspaces_devtmpfs_proc_create },
		{ "remove_proc_subtree", (void **)&samspaces_devtmpfs_proc_remove_subtree },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)samspaces_devtmpfs_sym(syms[i].name);
		if (!*syms[i].slot) {
			samspaces_devtmpfs_warn("control plane: %s not found\n",
					    syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

int samspaces_devtmpfs_proc_init(void)
{
	int ret;

	samspaces_devtmpfs_report("module", "ready", "samspaces_devtmpfs abi "
			      __stringify(SAMSPACES_DEVTMPFS_ABI));
	samspaces_devtmpfs_report("kallsyms", klnum_val ? "ready" : "unsupported",
			      klnum_val ? "resolved by name" : "recovery failed");

	ret = samspaces_devtmpfs_proc_resolve();
	if (ret) {
		samspaces_devtmpfs_report("control plane", "unsupported",
				      "procfs symbols not found");
		return ret;
	}

	samspaces_devtmpfs_dir = samspaces_devtmpfs_proc_mkdir("samspaces_devtmpfs", NULL);
	if (!samspaces_devtmpfs_dir) {
		samspaces_devtmpfs_report("control plane", "unsupported", "mkdir failed");
		return -ENOMEM;
	}

	if (!samspaces_devtmpfs_proc_create("status", 0444, samspaces_devtmpfs_dir,
					&samspaces_devtmpfs_status_ops) ||
	    !samspaces_devtmpfs_proc_create("version", 0444, samspaces_devtmpfs_dir,
					&samspaces_devtmpfs_version_ops)) {
		samspaces_devtmpfs_proc_remove_subtree("samspaces_devtmpfs", NULL);
		samspaces_devtmpfs_dir = NULL;
		samspaces_devtmpfs_report("control plane", "unsupported", "create failed");
		return -ENOMEM;
	}

	return 0;
}

void samspaces_devtmpfs_proc_exit(void)
{
	if (!samspaces_devtmpfs_dir)
		return;

	/* int, not void, KCFI hashes the return type too */
	samspaces_devtmpfs_proc_remove_subtree("samspaces_devtmpfs", NULL);
	samspaces_devtmpfs_dir = NULL;
}
