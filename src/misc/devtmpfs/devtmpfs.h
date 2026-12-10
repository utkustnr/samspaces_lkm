// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SAMSPACES_DEVTMPFS_DEVTMPFS_H
#define SAMSPACES_DEVTMPFS_DEVTMPFS_H

#include <linux/types.h>

int samspaces_devtmpfs_fs_init(void);
int samspaces_devtmpfs_release(void);
void samspaces_devtmpfs_fs_exit(void);
unsigned long samspaces_devtmpfs_nodes_count(void);
bool samspaces_devtmpfs_is_ready(void);

#endif
