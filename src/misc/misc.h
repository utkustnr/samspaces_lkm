// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SAMSPACES_DEVTMPFS_H
#define SAMSPACES_DEVTMPFS_H

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/printk.h>

#include "core.h"
#include "ds_compat.h"

#define SAMSPACES_DEVTMPFS_TAG "samspaces_devtmpfs"

/* reached indirectly so hook entries need a BTI landing pad on non-BTI KDIRs */
#ifdef CONFIG_ARM64_BTI_KERNEL
#define SAMSPACES_DEVTMPFS_ENTRY
#else
#define SAMSPACES_DEVTMPFS_ENTRY __attribute__((target("branch-protection=bti")))
#endif

#define samspaces_devtmpfs_info(fmt, ...) pr_info("[" SAMSPACES_DEVTMPFS_TAG "] " fmt, ##__VA_ARGS__)
#define samspaces_devtmpfs_warn(fmt, ...) pr_warn("[" SAMSPACES_DEVTMPFS_TAG "] " fmt, ##__VA_ARGS__)
#define samspaces_devtmpfs_err(fmt, ...) pr_err("[" SAMSPACES_DEVTMPFS_TAG "] " fmt, ##__VA_ARGS__)

extern bool samspaces_devtmpfs_verbose;
#define samspaces_devtmpfs_dbg(fmt, ...)                                                 \
	do {                                                                         \
		if (samspaces_devtmpfs_verbose)                                          \
			pr_info("[" SAMSPACES_DEVTMPFS_TAG "/dbg] " fmt, ##__VA_ARGS__); \
	} while (0)

/* the GKI gate rejects part of the export list, so unexported and risky symbols are resolved by name */
static inline unsigned long __nocfi samspaces_devtmpfs_sym(const char *name)
{
	return ds_compat_sym(name);
}

#endif
