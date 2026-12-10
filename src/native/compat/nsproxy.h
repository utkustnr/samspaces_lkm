// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#ifndef SAMSPACES_LKM_COMPAT_NSPROXY_H
#define SAMSPACES_LKM_COMPAT_NSPROXY_H

struct nsproxy;

int samspaces_native_nsproxy_init(void);
void samspaces_native_nsproxy_exit(void);
void samspaces_native_nsproxy_defer_free(struct nsproxy *ns);
void samspaces_native_nsproxy_set_free(void (*free_nsproxy)(struct nsproxy *ns));

#endif
