# UniFi device "Terminal" (Debug console) — protocol & gating

Ground-truth reverse-engineering of why a UniFi Network controller offers (or hides)
the per-device **Terminal / "Debug"** console, and whether our inform-impersonated
AP (model `U7LT`, type `uap`) can get it.

**Controller analysed:** self-hosted **UniFi Network `11.1.65.0` (build `gc40f3d5e8`)**,
UniFi OS, in LXC `100` (`adm-unifi`, 10.0.0.3). All inspection was read-only.
Sources cross-checked against the controller's own webapp JS + decompiled `ace.jar`,
plus public projects (delian/node-unifiapi, Kane610/aiounifi, unpoller/unifi) and the
user's `adm-warpgate` bastion (LXC 101).

---

## TL;DR — the decisive finding

The Terminal button and its backend are gated on **a single firmware-capability bit:**

```
fw_caps & UTERM  where UTERM = 0x4 (bit 2)
```

- **Not** gated on `device.type` / model (a `uap` is treated the same as `usw`/`uxg`).
- **Not** gated on `x_has_ssh_hostkey`, `ssh_session_table`, or any SSH host key.
- The two on-site devices that show the Terminal (USW Pro XG, UXG Fiber) show it only
  because they advertise `fw_caps & 0x4`; our AP reports `fw_caps = 3` (`0x1|0x2`), so
  the bit is missing → button hidden **and** the backend refuses the session command.

> This corrects an earlier wrong conclusion that the Terminal was device-type-locked
> and therefore unreachable for an AP. It is reachable, capability-gated.

**But:** the Terminal transport is **WebRTC** (browser ↔ device data channel), with the
**device as the WebRTC offerer**. Flipping the bit makes the button appear and the
controller accept `build-ssh-session`, but a *functional* terminal additionally requires
the device to implement the WebRTC-SSH peer. There is **no direct controller→device:22
SSH** in this path.

---

## 1. `fw_caps` bitmask (from the controller's own JS enum)

`webapps/ROOT/app-unifi/react/js/swai.*.js`, module `599078`:

```js
const w = (e=0,t=0) => (e & t) >>> 0 == t >>> 0;   // (e & t) == t
const m = { SSH:1, STA_STAT:2, UTERM:4, DNSMASQ:8, QCASWITCH:16, FWUPDATE:32,
            DPI:64, LAG:128, OWRTSWITCH:256, SNMP:8192, SNMPV3:16384,
            ELITE_DEVICE:131072, HOTSPOT_2:8388608, RADIUS_FILTER_ID:536870912 };
```

Our agent currently reports `fw_caps = 3` = `SSH(1) | STA_STAT(2)`. Missing: **`UTERM(4)`**.

## 2. UI gating — the button

`react/js/44394.*.js` (device-actions menu); `Vq` = the UTERM tester from module `599078`:

```js
Oe = useMemo(() => (0,A.Vq)(e.fw_caps) && !L, [e.fw_caps, L]);  // Vq(x)=(x&4)===4 ; L=hideDebug (default undefined)
... Oe ? <Tooltip tooltipId="DEVICE_ACTIONS_DEBUG_INFO"><DebugButton device={e}/></Tooltip> : null
```

`DebugButton` is `isDisabled` unless the device state is `CONNECTED`, and on press dispatches
`openModal(DEVICE_DEBUG_TERMINAL)` → lazy-loads an **xterm.js** terminal bound to a
`rtcDataChannel` (WebRTC). No SSH socket is opened by the browser.

⇒ **Button shown ⇔ `(fw_caps & 4) === 4` and device `CONNECTED`.** (`hideDebug` prop is
not set in normal use.)

## 3. Backend gating — the session commands

`ace.jar → BOOT-INF/lib/internal-dependencies.jar`:

- Capability test — `com/ubnt/data/jiZFeNMu.class`:
  ```java
  public int getFirmwareCapabilities(){ return getInt("fw_caps"); }
  public boolean hasFirmwareCapability(int n){ return (n & getFirmwareCapabilities()) == n; }
  ```
  (verified: `hasQCASwitch()=16`, `hasUDPI()=64`, `hasOWRTSwitch()=256` match the JS enum.)

- `build-ssh-session` — `com/ubnt/service/devmgr/c/b/OuIpOqSaRLhB.class` (and the identical
  guard in `EKaKs` = `ssh-sdp-answer`, `FlCLGc` = `close-ssh-session`):
  ```java
  if (!dev.consideredConnected() || !dev.hasFirmwareCapability(4))   // THE GATE
      throw new JxjEnX("api.err.InvalidTarget", ...);
  dev.setWatched(true); dev.setWatchedTimeout(now+60s);
  deviceManager.send(dev,"cmd",{ "cmd":"build-ssh-session","uuid":..,"stun":..,"turn":..,
                                 "ttl":..,"username":..,"password":..,"channel_type":.. });
  ```
  None of the three reads any SSH host-key field. `channel_type ∈ {TERMINAL, TRAFFIC_FLOW}`,
  default `TERMINAL`.

## 4. WebRTC terminal transport (device is the caller/offerer)

1. Browser → `POST /api/s/<site>/cmd/devmgr {cmd:build-ssh-session, uuid, stun, turn, ttl, username, password, channel_type}`.
   Controller validates `connected && fw_caps&4`, forwards the cmd to the device via inform, marks it `watched` 60 s.
2. **Device** builds the `RTCPeerConnection`, **creates the data channel, generates the SDP offer**, and
   reports it back **in its inform** as `ssh_sdp_offer` + `ssh_sdp_offer_id` (and maintains `ssh_session_table`).
3. Controller ingests that (only if `fw_caps&4`, see §5) and relays it to the browser as the websocket event `device:sdp-offer`.
4. Browser → `cmd:ssh-sdp-answer {uuid, sdpanswer}`; controller relays to device.
5. ICE/DTLS/SCTP complete **peer-to-peer device ↔ browser** (STUN, or TURN relay); the data channel carries the shell;
   device bridges it to a local pty. `cmd:close-ssh-session {uuid}` (or 30 s idle) tears down.

TURN creds come from `POST /api/s/<site>/cmd/sdn {cmd:get-turn-credentials}`.

## 5. Why the controller "ignores" our SSH fields

`com/ubnt/service/devmgr/RAQlR.class` ingests `ssh_sdp_offer` / `ssh_session_table`
**inside `if (dev.hasFirmwareCapability(4)) { … }`** — skipped entirely for a device without
UTERM. So reporting them without the bit is pointless. Separately:

```java
out.put("x_has_ssh_hostkey", StringUtils.isNotEmpty(dev.getString("x_ssh_hostkey")));
out.remove("x_ssh_hostkey");                       // device-supplied value stripped
```

`x_has_ssh_hostkey` is a **controller-derived** boolean (is a stored `x_ssh_hostkey`
non-empty), and `x_ssh_hostkey` is only ever set TOFU on the **SSH-adoption** path
(`shouldAdoptOverSsh()`), which an L3/inform-adopted device never takes — the controller
logs `discovered via L3 inform, skip SSH adoption`. This is why ours stays `false` and why
the controller never connects to our `:22`. **All of this is irrelevant to the Terminal.**

`grep warpgate` over all 25k controller classes = **0 hits** — warpgate is *not* used by the
Network app's Terminal.

## 6. Inform / command schema (as implemented)

- Commands: `deviceManager.send(dev,"cmd", {cmd:...})` under `_type=cmd`. Observed `cmd`
  values: `adopt, set-param, restart, power-cycle, speed-test, spectrum-scan, locate,
  build-ssh-session, ssh-sdp-answer, close-ssh-session`. Reboot also arrives as top-level
  `_type:"reboot"` (see agent `client.c`).
- Inform transport: device POSTs `application/x-binary` to `/inform` (`:8080`); `TNBU` magic,
  plaintext MAC at offset 8–13, AES-CBC/GCM, optional zlib/snappy; JSON v1 payload.
- The device SDP-offer carrier (`ssh_sdp_offer` + `ssh_sdp_offer_id`) is the one field no
  public emulator implements.

## 7. The warpgate path (separate, direct SSH — the user's own bastion)

`adm-warpgate` (LXC 101, warp-tech/warpgate v0.27.5) is the **user's human-operated jump host**,
not a controller component. It SSHes to a device's `:22` with its `client-ed25519` key as user
`unifi`; devices accept it because the controller's **Device-SSH-Authentication** is set to that
key, so it is pushed into every managed device's config:

```
sshd.auth.key.1.value=<warpgate ed25519 pubkey>   sshd.auth.key.1.comment=warpgate
users.1.name=unifi                                 sshd.auth.passwd=enabled
```

Targets: `uxg` (10.0.0.254), `usw` (10.0.0.7), `onu`; a `u7` AP target existed previously.
Our AP already has the warpgate pubkey in `/etc/dropbear/authorized_keys` (installed by the
agent's console-SSH sync). Adding our AP as a warpgate target → a working browser terminal at
`https://<warpgate>:8888`, independent of the Network-app Terminal button. Open hurdle: the
device's dropbear presents only a legacy `ssh-rsa` host key (fine for TOFU in russh; modern
OpenSSH needs `+ssh-rsa`).

## 8. Options for our impersonation

| Path | Effort | Result |
|------|--------|--------|
| **Set `fw_caps |= 0x4`** | 1 line in `build_payload` | Debug button **appears**; `build-ssh-session` accepted — but **clicking hangs** (no device-side WebRTC) |
| **Device-side WebRTC-SSH** | Large (ICE/DTLS/SCTP + SDP offer + pty bridge) | Fully functional native Terminal. Impractical in the ~60 KB C/BearSSL agent; feasible only via the Go agent + `pion/webrtc` |
| **Warpgate target** | Minimal (add target; maybe modern host key) | Real working browser SSH terminal via the existing bastion; reuses the installed key |

**Recommendation:** the warpgate target is the pragmatic working terminal and matches how the
switch/gateway are actually reached. The `fw_caps` flip alone yields only a non-functional button.

## 9. Provenance

- Version: `webapps/ROOT/app-unifi/.version` = `11.1.65.0`; bundle `hybrid-swai-11.1.65.0-gc40f3d5e8.js`.
- JS: `swai.546ac2efa93ad08b7244.js` (enum/tester/transport), `44394.79a464bd542f0b55eb2d.js`
  (button gate), `77875.*.js` (xterm+WebRTC).
- Java: `ace.jar → BOOT-INF/lib/internal-dependencies.jar`: `com/ubnt/data/jiZFeNMu`,
  `com/ubnt/service/devmgr/RAQlR`, `.../devmgr/c/b/{OuIpOqSaRLhB,EKaKs,FlCLGc}`.
- Network app runs in a podman container inside LXC 100; files reached via `/proc/<jvm-pid>/root`.
