# unifi-ax10

A device-side agent that makes a **stock TP-Link Archer AX10** (HW v1, Broadcom
BCM6750, 32-bit ARMv7) adoptable and manageable by a **UniFi Network
controller** — Wi-Fi, VLANs and telemetry driven from the UniFi console — with
no firmware reflash.

This is the *application*. The device bootstrap and persistence layer (getting
the agent onto the stock firmware and running it at boot) lives in the companion
repo **`beachhead`**.

## What it does

The agent speaks the UniFi *inform* protocol directly, so the controller sees
the AX10 as an ordinary managed access point:

- **inform codec** — UniFi TNBU framing + AES-128-CBC/GCM + zlib, device
  authkey handling (`inform.go`).
- **adopt + re-key** — pending → adopt → switch to the controller's authkey,
  then stay informed (`cmd/ax10informd`).
- **config translation** — the controller's `system_cfg` → the device's native
  plan: VLAN sub-interfaces, bridges, and Wi-Fi VAPs mapped to the right radio
  by band (`syscfg.go`, `plan.go`).
- **wireless + network apply** — generate `hostapd.conf` and drive the stock
  firmware's own `hostapd`; VLAN sub-ifs via Broadcom `vlanctl`; bridges via
  `brctl` (`hostapd.go`, `apply.go`). Dry-run by default; `--commit` to execute.
- **reboot-watchdog auto-revert** — every apply change is non-persistent, so a
  reboot is a guaranteed full revert to stock. The watchdog arms an auto-reboot
  that only a confirmation cancels (`watchdog.go`), making the cutover safe.
- **telemetry** — parse `iwinfo` into radio + per-station state for the inform
  report (`collect.go`).

## Layout

| Path | What |
|---|---|
| `inform.go` | UniFi inform wire codec (CBC/GCM + zlib) |
| `syscfg.go`, `plan.go` | `system_cfg` → native VLAN / bridge / VAP plan |
| `hostapd.go` | `hostapd.conf` generator |
| `collect.go` | `iwinfo` telemetry parser |
| `exec.go` | on-device command runner |
| `cmd/ax10ctl` | CLI: `plan` / `hostapd` / `collect` |
| `cmd/ax10informd` | the inform daemon |

## Build

Pure Go, no cgo. Cross-compile for the AX10 (ARMv7):

```sh
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags="-s -w" ./cmd/ax10ctl
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags="-s -w" ./cmd/ax10informd
```

Test:

```sh
go test ./...
```

## Status

Experimental. The full controller path — inform → pending → adopt → re-key →
`system_cfg` push → native plan — is proven against an emulated controller, and
the telemetry collector is validated against real hardware. Applying the plan to
a live device (the cutover) is gated behind a maintenance-window workflow with
SSH recovery and auto-revert; apply is log-only until then.

## Target device

TP-Link Archer AX10 / AX1500, HW v1 — Broadcom BCM6750 (BCM63178), ARMv7
Cortex-A7, Linux 4.1.x, stock TP-Link firmware (OpenWrt-derived userland:
`netifd`, `uci`, `wifi` / `brcmwifi`, `hostapd`, `vlanctl` / `ethswctl`).
