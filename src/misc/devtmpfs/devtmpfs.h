// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_DEVTMPFS_H
#define DROID_LKM_MISC_DEVTMPFS_H

#include <linux/types.h>

int droid_lkm_misc_devtmpfs_init(void);
int droid_lkm_misc_devtmpfs_release(void);
void droid_lkm_misc_devtmpfs_exit(void);
unsigned long droid_lkm_misc_devtmpfs_nodes_count(void);
bool droid_lkm_misc_devtmpfs_is_ready(void);

#endif
