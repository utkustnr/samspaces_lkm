// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#ifndef SAMSPACES_LKM_COMPAT_PID_NAMESPACE_H
#define SAMSPACES_LKM_COMPAT_PID_NAMESPACE_H

#include <linux/types.h>

struct pid_namespace;

struct pid_namespace *samspaces_native_pid_namespace_get(struct pid_namespace *ns);
bool samspaces_native_pid_namespace_put_ref(struct pid_namespace *ns);
void samspaces_native_pid_namespace_destroy(struct pid_namespace *ns);

#endif
