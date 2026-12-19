<!-- ryeos:signed:2026-12-18T17:55:52Z:718c273dbcb321767eaca2f4e0e55570268fb90de40188e10f12d18667e3a2a1:ed25519.ZwauWc1eSY7tOP4qPTvzoYDvFl8jfajz9EriNc/1BSeJy+nDR0k3WBL+g/9iDziXsIPeba64zbr2efq6neERBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core
tags: [platform, linux, containers, compatibility, portability, support]
version: "1.2.1"
description: >
  Supported RyeOS host, architecture, packaging, container, isolation, and
  filesystem boundaries.
---

# Platform Support

RyeOS uses *portable verified execution* to describe signed execution data:
items, bundles, threads, CAS objects, and authorization can move between
compatible nodes without borrowing ambient trust from the destination. It does
not mean every distribution currently runs on every operating system or CPU.

## Supported production runtime

| Platform | Package/image support | Node execution support | Notes |
|---|---|---|---|
| Linux 6.9+, x86-64, glibc | Supported | Supported | Current bundle binaries target `x86_64-unknown-linux-gnu`. Core supplies the exact self-contained native isolation adapter; node policy decides whether to select it. |
| Linux 6.9+ x86-64 container (`linux/amd64`) | Supported | Supported | The host kernel supplies the node's pidfd contract. Disabled isolation needs no extra capability; enforced mode needs the documented namespace, seccomp, and AppArmor profile. Published images are single-platform. |
| Linux AArch64 | Not yet distributed | Not yet supported as a complete node distribution | Host-triple vocabulary exists, but official bundles do not ship AArch64 binaries. |
| Linux musl | Not yet distributed | Not yet supported as a complete node distribution | Official bundle binaries currently target glibc. |
| macOS and other Unix systems | Not distributed | Not supported | Some libraries have Unix fallbacks, but the complete distribution depends on Linux-target payloads and Linux-only activation/durability guarantees. The current enforced isolation bundle is Linux-only. |
| Windows | Not distributed | Not supported | Process isolation and several filesystem guarantees do not have a production backend. |

The host floor is Linux 6.9 or newer and glibc 2.34 or newer. The glibc number
is the highest any shipped binary needs, and the release build checks that the
floor equals it. The kernel is a separate requirement, for the process control
the node uses, and is usually the one that binds. Tested and promised: Debian 13
or newer, Ubuntu 26.04, Ubuntu 24.04 with the HWE kernel (its stock 6.8 kernel
is below the floor), Fedora, Arch and Void. Any other host that meets both floors
runs without that promise. Debian 12 (stock kernel 6.1) and Ubuntu 22.04 (5.15)
have a new enough glibc but need a newer kernel. `ryeos init` refuses a host below the floor before it writes anything,
naming what is missing (`kernel_feature_missing`, `glibc_below_floor` or
`glibc_missing`); `ryeos node doctor` reports the same in its `host_floor` row;
and the release installer checks it before it fetches anything. A host whose
glibc is older than the binaries need is stopped by the dynamic loader before
`ryeos` runs, which is why the installer checks first.

The init system is reported as found (runit, systemd or none) in the
`host_floor` doctor row. runit and systemd each have a host-service adapter: where a
host class needs a host service on another init system, `ryeos init` warns,
and `ryeos node host setup` and `ryeos start` refuse it with
`host_service_init_unsupported`.

The supported Linux node requires kernel 6.9 or newer, including
`PIDFD_SIGNAL_PROCESS_GROUP` (Linux 6.9) and `SO_PEERPIDFD` (Linux 6.5). Node
startup probes both and refuses to start with the typed error
`kernel_feature_missing`, naming the feature (`so_peerpidfd` or
`pidfd_signal_process_group`) and its kernel floor, when either is unavailable;
there is no reusable numeric-PID signal fallback. It also requires atomic bundle replacement through
`renameat2(RENAME_EXCHANGE)`. When isolation policy is `mode: enforce`, the
selected registered bundle must provide a trusted adapter and artifacts for the
host triple. RyeOS does not ship one by default. The host must permit every
kernel operation required by the selected backend's declared capabilities.
Executable captures are sealed memfds. The node probes `memfd_create(MFD_EXEC)`
once and requests the flag when the kernel accepts it (Linux 6.3 and newer).
Where the kernel does not know the flag (older kernels, gVisor), a memfd is
executable by construction, so it is created without the flag; the node reports
this as `exec:sealed_memfd` with basis `memfd_exec_flag=unsupported_executable_by_default`
(`memfd_exec_flag=supported` otherwise). The choice always comes from that
probe, never from retrying a failed create. The probe also creates one memfd
without the flag. Under `vm.memfd_noexec=2` the kernel (`mm/memfd.c`,
`check_sysctl_memfd_noexec`) refuses a memfd without `MFD_NOEXEC_SEAL` with
`EACCES` (Linux 6.3 refuses a flagless memfd with `EINVAL` but passes
`MFD_EXEC`). Either way no executable memfd can exist, and the node reports
`exec:sealed_memfd` as missing (`memfd_exec_forbidden`) and refuses executable
captures with that code.
Setuid, setgid, and file-capability executables are refused before RyeOS copies
the verified bytes into an immutable private capture. See [Execution
Isolation](node/execution-isolation.md).

## Native host service

A standard node on a bare machine runs under a native host service
(`ryeos node host setup`). The service manager is probed, never configured, and `ryeos node doctor` reports it in its `host_service_manager` row:

| Service manager | Support | Requirements |
|---|---|---|
| runit | Supported | the runit service and activation directories, `svlogd` and `chpst`, and a root-owned `runsvdir` supervising `/etc/runit/runsvdir/default` (directly or through a link). It is chosen even when systemd is PID 1. |
| systemd (PID 1, no supervising runit) | Supported | systemd 254 or newer (`DelegateSubgroup=`), the cgroup-v2 unified hierarchy, and polkit 0.106 or newer, which evaluates `rules.d` rules. Debian 12 (systemd 252) is refused with `systemd_delegate_subgroup_unsupported`. |
| neither | Refused | `host_service_manager_unsupported` |

Host setup prints the manager it uses and why.

## Compatibility boundaries

- Native bundle executables require matching payloads under
  `.ryeos/bin/<target-triple>/`.
- Portable descriptors, CAS, signatures, and protocols do not emulate a
  missing native runtime.
- A missing selected isolation backend is permitted only while node policy is disabled;
  enforce mode fails closed.
- Release workflows currently publish `linux/amd64` images and
  `x86_64-unknown-linux-gnu` bundle payloads.
- Compiling a source checkout on another platform does not make that platform
  a supported node. Security and durability primitives fail closed where they
  guard execution or bundle activation.

Production support is declared only when the full path exists: signed bundle
artifacts, durable installation, release packaging, CI coverage, and a tested
enforced-isolation profile where that capability is claimed.

Isolation backends must not expose implementation-specific flags through node
policy or map unlike host primitives to one broad claim. RyeOS matches typed isolation requirements
against node-owned backend capabilities and reports exactly which boundary was
realized. Until a platform has a
packaged adapter, backend integration tests, and the rest of the node's
durability requirements, it remains unsupported rather than silently falling
back to direct execution.
