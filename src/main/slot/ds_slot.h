// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */


#ifndef SAMSPACES_LKM_SLOT_H
#define SAMSPACES_LKM_SLOT_H

int samspaces_lkm_slot_init(void);
void samspaces_lkm_slot_exit(void);

bool samspaces_lkm_slot_skip_sysvipc(void);
bool samspaces_lkm_slot_no_fake_ns(void);
bool samspaces_lkm_slot_ready(void);
bool samspaces_lkm_slot_clone_ready(void);
bool samspaces_lkm_slot_gate_enabled(void);
int samspaces_lkm_slot_ipc_count(void);
int samspaces_lkm_slot_ipc32_count(void);
int samspaces_lkm_slot_ipc_total(void);

#endif
