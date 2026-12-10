// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */


#ifndef SAMSPACES_LKM_PROC_H
#define SAMSPACES_LKM_PROC_H

#include <linux/types.h>

int samspaces_lkm_proc_init(void);
void samspaces_lkm_proc_exit(void);
bool samspaces_lkm_proc_ready(void);

#endif
