# unifi-ax10

Native, **device-side UniFi agent** for the TP-Link Archer AX10 (Archer AX10
HW V1 / Broadcom BCM6750; armv7 soft-float, glibc 2.26, OpenSSL 1.0.2). It makes
stock-firmware hardware **adopt into and be managed by a real UniFi Network
controller** — Wi-Fi, VLANs and config driven from the console — by implementing
the device side of UniFi's inform + discovery protocol in C.

Small by design: it links the device's own libcrypto/libz and fits the 128 KB
`icons` persistence partition (~34 KB binary).

> The Go reference implementation / differential-test oracle lives in a separate
> repo, **nebuloss/unifi-ax10-go**. It is not deployed (a Go binary is far too
> large for the partition); it exists as the readable spec. The full pre-split
> history of this repo is preserved in the `archive/pre-split` tag.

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
Strategy/Bridge pattern) is the one seam between logic and the world; two
backends (`ax10`, `sim`) implement it, so the same agent runs on real hardware
or simulated. Every module is an object with `*_new` / `*_free` lifecycle and
clear ownership. Conventions follow the house style of `zeescep`: opaque types,
NULL-safe `_free`, borrowed (`get0`) vs caller-owned returns, layered
downward-only dependencies, `#pragma once` + `extern "C"` public headers.

## Build — host (simulation + tests)

```sh
cmake -B build -DCMAKE_BUILD_TYPE=MinSizeRel
cmake --build build -j
ctest --test-dir build --output-on-failure

./build/ax10 --sim -apply -cfg fixtures/sample.cfg   # dry-run the whole agent
./build/ax10 plan    fixtures/sample.cfg
./build/ax10 hostapd fixtures/sample.cfg wl0
./build/ax10 selftest
```

## Build — device (cross: armv7 / glibc 2.26 / OpenSSL 1.0.2)

```sh
cmake -B build-arm -DCMAKE_TOOLCHAIN_FILE=cmake/arm-ax10.toolchain.cmake \
      -DUNIFI_BUILD_TESTS=OFF
cmake --build build-arm -j
```

## On-device run (persistence payload)

```sh
ax10 -daemon -key-file /tmp/ax10.key -cfg /tmp/ax10.cfg \
     -url 'http://<controller>:8080/inform' -broadcast \
     -mac-iface br-lan -apply -dump /tmp/ax10.pushed.cfg -every 8
```
