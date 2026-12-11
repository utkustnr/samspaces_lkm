# SamSpaces (`samspaces_lkm`)

Out-of-tree Android GKI kernel modules providing missing Linux container kernel features on **stock Samsung Galaxy** (and other GKI-compliant Android) kernels for [Droidspaces](https://github.com/ravindu644/Droidspaces-OSS), without kernel recompilation, custom boot images, or KMI breaks.

Forked from [`Dere3046/_patchHarmony`](https://github.com/Dere3046/_patchHarmony) and hardened specifically for stock Samsung GKI kernels (EL2 RKP, `CONFIG_KDP_CRED`, `CONFIG_LTO_NONE`, PAC+BTI, kCFI).

---

## Feature Set

### `samspaces_lkm.ko` — Core Container Namespaces & IPC
- **PID Namespaces (`CONFIG_PID_NS`)**
  - Full `unshare(CLONE_NEWPID)`, `clone`/`clone3` (64-bit & 32-bit compat), and `setns()` support.
  - `/proc/<pid>/ns/{pid,pid_for_children}` entries, container `reboot()` containment (`CAP_SYS_BOOT`), PID 1 child-reaper zapping, and `kernel.ns_last_pid` sysctl.
  - Inline `NStgid` / `NSpid` / `NSpgid` / `NSsid` emulation in `/proc/<pid>/status`.
- **IPC Namespaces (`CONFIG_IPC_NS`), SysV IPC (`CONFIG_SYSVIPC`), & POSIX Message Queues (`CONFIG_POSIX_MQUEUE`)**
  - Automatically detects whether `ipc_ns`, `sysvipc`, and `posix_mqueue` are already provided by the running kernel and only takes over what is missing.
  - Full 64-bit and 32-bit compat SysV IPC (`msg*`, `sem*`, `shm*`, including `CLONE_SYSVSEM` undo-list sharing) and POSIX `mqueue` (`mq_*` + `mqueue` filesystem), including 32-bit Y2038 `time64` syscalls (`418`, `419`, `420`).
  - Per-namespace `/proc/sys/kernel/*` (SysV), `/proc/sys/fs/mqueue/*`, and `/proc/sysvipc/{msg,sem,shm}` interfaces.
- **Runtime Layout Verification & Diagnostics**
  - Uses kernel BTF (with non-BTF anchor fallback) to verify struct offsets at load time before installing hooks.
  - Exposes full live status, verified offsets, and installed hook routes at `/proc/samspaces_lkm/features`.

### `samspaces_devtmpfs.ko` — Container Device Filesystem *(6.6 / 6.12)*
- Registers `devtmpfs` on stock GKI kernels that ship with `CONFIG_DEVTMPFS=n`, allowing containers to mount a live `/dev` with real block/char device nodes without touching Android's host `/dev`.
- Pre-populates existing devices from `devices_kset` and tracks live hotplug add/remove events via `device_add` / `device_del` kprobes.
- Detects built-in kernel `devtmpfs` cleanly and exposes live node/state diagnostics at `/proc/samspaces_devtmpfs/status`.
- Supports safe runtime release and unload (refuses with `-EBUSY` while still mounted in a container):
  ```sh
  echo 1 > /sys/module/samspaces_devtmpfs/parameters/release && rmmod samspaces_devtmpfs
  ```

### Root Module & WebUI (Magisk / KernelSU / APatch)
- Single unified flashable ZIP bundling all supported GKI KMI builds and a built-in WebUI.
- Automatic KMI detection, boot-loop guard (deferred until `sys.boot_completed=1`), per-module boot toggles, manual hold-to-load & safe `devtmpfs` unload controls, live hook/feature inspection, and log viewer.

---

## How SamSpaces Differs from Upstream (`Dere3046/_patchHarmony`)

| Area | Upstream `_patchHarmony` | SamSpaces (`samspaces_lkm`) |
| :--- | :--- | :--- |
| **Samsung RKP / EL2 write-protection** | Attempts inline text / `sys_call_table` writes (and fixmap alias fallback), failing with `-EFAULT` / EL2 aborts on stock Samsung GKI. | Auto-detects Samsung RKP (`rkp_started` / `uh_call` / `rkp_init`), forces kprobe-only mode with zero kernel text writes, removes unsafe fixmap alias fallback, and kprobes per-entry `COND_SYSCALL` stubs. |
| **`CONFIG_DEVTMPFS`** | Not packaged / experimental unported dump. | Full `samspaces_devtmpfs.ko` (6.6 & 6.12) ported to `ds_hook`/`ds_compat`, with live status, hotplug tracking, safe mount-checked release, and WebUI toggle + unload support. |
| **Scope & packaging** | Ships Oplus/MTK vendor module (`vendorcompat`), dual PID backends (`native` vs `main`), and multi-flavor ZIPs. | Focused on GKI-compliant Samsung devices: drops vendor Oplus/MTK code and the native PID backend for a single unified module & WebUI. |
| **Clone / `clone3` & `nsproxy` hooking** | Hooks `__arm64_sys_clone` + `__arm64_sys_clone3` (mutating userspace `clone_args` via `put_user`) and `switch_task_namespaces` (`count == 1` TOCTOU). | Single `kernel_clone(struct kernel_clone_args *)` hook masking flags on the kernel stack (zero user-memory mutation, fast pre-handler, covers 32-bit compat) + atomic `free_nsproxy()` hook (eliminates TOCTOU and failed-`setns` leaks). |
| **IPC & Namespace Completeness** | Missing `CLONE_SYSVSEM` wiring, 32-bit Y2038 `time64` IPC syscalls, and child `user_ns` propagation on `CLONE_NEWUSER`. | Wires `CLONE_SYSVSEM` undo sharing, 32-bit `time64` IPC syscalls (`418`/`419`/`420`), BTF-backed child `user_ns` propagation (`CONFIG_KDP_CRED` safe), and unused error-path `pidns` reclamation. |
| **RKP Performance** | Task-guarded hot kprobes, out-of-line layout/ipcns offset calls, 1 Hz idle reaper wakeup loop, unguarded `clone3` redirects. | Caller-guarded hot kprobes, inlined compact BTF & `ipcns` stride accessors, event-driven reaper wakeups, and zero redirect on normal `clone`/`clone3` or thread exits. |
| **Security, Stability & Portability** | Gaps in `CAP_SYS_ADMIN`/`CAP_SYS_BOOT` checks, `shmdt`/`setns`/`mqueue` UAF & deadlock edge cases, BTI stripping PAC, and `6.18` / non-BTF anchor drift. | Full capability enforcement, fixed VFS/SysV/mqueue/kprobe lifecycle bugs, permanent unload pin for `samspaces_lkm`, conditional BTI preserving PAC, `5.10`–`6.18` portability, hardened `service.sh` & WebUI, and case-insensitive Zero Warning Gate CI. |

---

## Common Module Parameters

Pass via WebUI or `insmod samspaces_lkm.ko <param>=<val>`:

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `route` | `0` | Hook route: `0` auto (forces kprobe under RKP), `1` text-only, `2` kprobe-only |
| `gate` | `0` | `0` = serve all processes globally; `1` = restrict to Droidspaces containers only |
| `nspid` | `1` | Emulate `NStgid`/`NSpid`/`NSpgid`/`NSsid` in `/proc/<pid>/status` |
| `mqueue` | `1` | Enable POSIX `mqueue` shim when missing from the kernel |
| `skip_sysvipc` | `0` | Skip wiring the 18 SysV/mqueue syscall entries |
| `degrade` | `0` | Allow loading even if a critical hook fails to install |
| `verbose` | `0` | Verbose kernel debug logging (`dmesg`) |

---

## Support Matrix

| Kernel Version | Android Version | KMI Target | `samspaces_lkm.ko` | `samspaces_devtmpfs.ko` |
| :--- | :--- | :--- | :---: | :---: |
| **5.10** | Android 12 | `android12-5.10` | Yes | — |
| **5.10** | Android 13 | `android13-5.10` | Yes | — |
| **5.15** | Android 13 | `android13-5.15` | Yes | — |
| **5.15** | Android 14 | `android14-5.15` | Yes | — |
| **6.1** | Android 14 | `android14-6.1` | Yes | — |
| **6.6** | Android 15 | `android15-6.6` | Yes | Yes |
| **6.12** | Android 16 | `android16-6.12` | Yes | Yes |
| **6.18** | Android 17 | `android17-6.18` | Yes | — |

---

## Credits

See [CREDITS.md](CREDITS.md) and [CONTRIBUTORS.md](CONTRIBUTORS.md).

## License

[GPL-2.0](LICENSE)
