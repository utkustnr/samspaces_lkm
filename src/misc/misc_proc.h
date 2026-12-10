// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SAMSPACES_DEVTMPFS_PROC_H
#define SAMSPACES_DEVTMPFS_PROC_H

#include <linux/types.h>
#include <linux/fs.h>

/*
 * the interface version Droidspaces probes for, bump when a file under
 * /proc/samspaces_devtmpfs changes meaning
 */
#define SAMSPACES_DEVTMPFS_ABI 1

/*
 * one line of the health surface by name, a later call replaces an earlier one, so a feature
 * that only becomes known after init can still say what it is. what was refused and why is
 * reported here too
 */
void samspaces_devtmpfs_report(const char *name, const char *state, const char *detail);

int samspaces_devtmpfs_proc_init(void);
void samspaces_devtmpfs_proc_exit(void);

/* the plumbing the proc files this module adds share */
ssize_t samspaces_devtmpfs_proc_read_text(char __user *ubuf, size_t count,
				      loff_t *ppos, const char *text, int len);
loff_t samspaces_devtmpfs_proc_llseek(struct file *file, loff_t offset, int whence);

#endif
