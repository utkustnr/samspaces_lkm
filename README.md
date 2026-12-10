# SamSpaces (`samspaces_lkm`)

Out-of-tree kernel modules providing missing container kernel features on stock
Samsung / Android GKI kernels for [Droidspaces](https://github.com/ravindu644/Droidspaces-OSS),
without kernel recompilation or KMI/struct-layout breaks.

## Modules

- **`samspaces_lkm.ko`** — `CONFIG_PID_NS`, `CONFIG_IPC_NS`, `CONFIG_SYSVIPC`, and `CONFIG_POSIX_MQUEUE`
  - Auto-detects Samsung RKP (`rkp_started`) and forces kprobe-only hooking with zero kernel text writes.
  - Supports `CONFIG_LTO_NONE` / per-entry `COND_SYSCALL` stubs and both 64-bit & 32-bit compat IPC syscalls.
  - Exposes live diagnostics at `/proc/samspaces_lkm/features`.
- **`samspaces_devtmpfs.ko`** *(6.6 / 6.12)* — `CONFIG_DEVTMPFS`
  - Registers `devtmpfs`, pre-populates existing devices from `devices_kset`, and tracks hotplug via `device_add` / `device_del` kprobes without touching Android's `/dev`.
  - Exposes live status at `/proc/samspaces_devtmpfs/status`.
  - Unload cleanly via:
    ```sh
    echo 1 > /sys/module/samspaces_devtmpfs/parameters/release && rmmod samspaces_devtmpfs
    ```

## Support Matrix

| Kernel Version | Android Version | Target |
| :--- | :--- | :--- |
| **5.10** | Android 12 | `android12-5.10` |
| **5.10** | Android 13 | `android13-5.10` |
| **5.15** | Android 13 | `android13-5.15` |
| **5.15** | Android 14 | `android14-5.15` |
| **6.1** | Android 14 | `android14-6.1` |
| **6.6** | Android 15 | `android15-6.6` |
| **6.12** | Android 16 | `android16-6.12` |
| **6.18** | Android 17 | `android17-6.18` |

## Credits

See [CREDITS.md](CREDITS.md) and [CONTRIBUTORS.md](CONTRIBUTORS.md).

## License

[GPL-2.0](LICENSE)
