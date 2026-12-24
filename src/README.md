# libunifi — native UniFi device agent (C)

A clean, multi-file C rewrite of the single-file `csrc/ax10.c` agent, organised
as a small library (`libunifi`) behind a **platform HAL** so the exact same
agent logic runs either **simulated on the host** (no hardware, unit-tested) or
**against the real AX10**. Dynamically links the device's own OpenSSL 1.0.2 +
zlib, so the binary stays tiny enough for the 128 KB `icons` persistence
partition.

## Layout

```
src/
  include/unifi/      public API, one header per module
  lib/unifi/          protocol + device model (pure, portable, HAL-driven)
      buf json log crypto      primitives
      syscfg inform discovery  UniFi protocol
      plan hostapd apply       AX10/Broadcom device model
      client agent             inform session + run loop
  lib/platform/
      ax10/           real hardware backend  (system(), sockets, ioctl, /sys)
      sim/            simulation backend     (records cmds, fake controller)
  apps/ax10/          the `ax10` executable (wiring + CLI)
tests/                host/sim unit tests (CTest)
fixtures/             sample system_cfg (placeholder values only)
cmake/                cross-compile toolchain file
```

The `unifi_platform` interface (a struct of function pointers + context — the
Strategy/Bridge pattern) is the one seam between logic and the world. Every
module is an object with `*_new` / `*_free` lifecycle and clear ownership, and
the abstractions mirror the Go reference (`inform`/`plan`/`syscfg`/`hostapd`/
`apply`/`discovery`).

Conventions follow the house style of `zeescep` (zeeos-next/zeeagent): opaque
types with `_new()`/`_free()` (free is NULL-safe), borrowed accessors return
`get0`-style references owned by the parent, owned returns documented as
caller-frees, layered downward-only dependencies, and `#pragma once` +
`extern "C"` public headers under `src/include/unifi/`.

## Build — host (simulation + tests)

```sh
cmake -B build -DCMAKE_BUILD_TYPE=MinSizeRel
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Run the agent against the simulator (no hardware; prints the commands it would
have issued):

```sh
./build/ax10 --sim -apply -cfg fixtures/sample.cfg
./build/ax10 plan    fixtures/sample.cfg
./build/ax10 hostapd fixtures/sample.cfg wl0
./build/ax10 selftest
```

## Build — device (cross, armv7 soft-float / glibc 2.26 / OpenSSL 1.0.2)

```sh
cmake -B build-arm -DCMAKE_TOOLCHAIN_FILE=cmake/arm-ax10.toolchain.cmake \
      -DUNIFI_BUILD_TESTS=OFF
cmake --build build-arm -j
```

See `cmake/arm-ax10.toolchain.cmake` for the toolchain + device-.so paths it
expects on the build host.

## On-device run (persistence payload)

```sh
ax10 -daemon -key-file /tmp/ax10.key -cfg /tmp/ax10.cfg \
     -url 'http://<controller>:8080/inform' -broadcast \
     -mac-iface br-lan -apply -dump /tmp/ax10.pushed.cfg -every 8
```
