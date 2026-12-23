# ax10 — native (C) AX10 UniFi agent

A small self-contained C reimplementation of `ax10informd` + the apply half of
`ax10ctl`, built to fit the device's 128 KB `icons` persistence partition. It
links the AX10's own libraries dynamically, so the binary is only our code
(~34 KB stripped):

- glibc 2.26 (`/lib/ld-linux.so.3`, armel soft-float)
- `libcrypto.so.1.0.0` (OpenSSL 1.0.2) — MD5 + AES-128 CBC/GCM
- `libz.so.1.2.7` — zlib

## What it does

- UBNT L2 discovery broadcast (UDP 10001)
- UniFi inform: TNBU frame (40-byte header + zlib + AES-128 CBC/GCM, GCM with a
  16-byte nonce and AAD = header), adopt re-key, stays adopted with a stored
  key, echoes the pushed `cfgversion` so provisioning completes ("Connected"
  instead of "Getting started")
- applies the pushed `system_cfg`: 802.1q uplink subifs, a bridge per VLAN, one
  hostapd per radio (primary VAP + `bss=` children), and `wl bss up` for the
  extra BSS **with retries** (the timing bug that aborted the Go apply)

Validated against a live UniFi controller (adopts, decodes GCM replies) and its
`hostapd.conf` output is byte-identical to the proven Go `ax10ctl`.

## Build (on the build host, not dev-code)

Needs the cross toolchain and a link dir of the device's `.so` files:

- `CC = ~/x-tools/ax10-cc` — Bootlin `armv5-eabi--glibc--stable-2018.02`
  (GCC 6.4, glibc 2.26), wrapped to set `LD_LIBRARY_PATH` to its bundled host
  libs (`libmpfr.so.4` etc.).
- `LIBDIR = ~/x-tools/ax10-libs` — the device's `libcrypto.so.1.0.0`,
  `libz.so.1.2.7`, `libc`/`ld` plus `libcrypto.so`/`libz.so` symlinks, pulled
  from the AX10.

```sh
make                     # -> ax10 (debug), ax10.stripped (~34 KB, for the device)
make CC=/path/to/cross-gcc LIBDIR=/path/to/device-libs
```

## Subcommands (validation)

```sh
ax10 selftest            # AES-CBC/GCM + zlib round-trip
ax10 plan    <cfg>       # computed plan from a system_cfg
ax10 hostapd <cfg> <wlN> # the hostapd.conf for a radio
```

## Agent (default)

```sh
ax10 -key-file <f> -url http://<controller>:8080/inform \
     -broadcast -mac-iface br-lan -apply -applied-cfg <f> \
     -save-authkey <f> -dump <f> -every 8 [-daemon]
```

A stored key (`-key`/`-key-file`) means already-adopted: it informs as adopted
(GCM) from the first packet, so no re-adopt. `-daemon` forks+setsids so it
survives the launching shell (the boot hotplug context has no `nohup`/`setsid`).
