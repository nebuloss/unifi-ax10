# Design plan: hostapd liveness, channel selection, RF/interference scan

**Status: feature 1 (liveness watchdog) IMPLEMENTED, DEPLOYED & reboot-persistent
(2026-12-29); features 2 & 3 remain plans — for review before any device
changes.** The device is the family's sole AP; any step that restarts a
radio, pins a channel, or runs an active scan interrupts live clients, so every
such step is gated on explicit approval and called out below as **[DISRUPTIVE]**.
Read-only grounding steps are marked **[READ-ONLY]**.

This covers three asks, smallest/safest first:

1. **hostapd liveness watchdog** — recover a crashed radio automatically.
2. **Channel selection** — apply a controller-chosen channel/width instead of
   always letting the driver auto-pick.
3. **Interference / RF scan** — answer `cmd:scan` / `spectrum-scan` and report
   neighbours + per-channel noise so the controller's *RF Environment* works.

They are sequenced this way because (1) directly prevents a repeat of the
2026-12-29 outage, is low-risk, and needs no new wire-format grounding; (2) and
(3) are larger and need on-device verification of Broadcom behaviour first.

---

## 0. What already exists (so we don't rebuild it)

Grounded against the current tree (`feat/channel-scan-liveness`, = `main`):

| Capability | State | Where |
|---|---|---|
| Per-radio RF telemetry: channel, width, tx-power, noise, temp, `cu_*` airtime | **Done** | `sysinfo.c:225 unifi_collect_radio_stats` → `wl chanspec/chanim_stats/txpwr1/phy_tempsense` |
| `radio_table` + `athstats{cu_total,cu_self_rx,cu_self_tx,cu_interf}` + `radio_table_stats` in the inform | **Done** | `client.c:201 emit_radio_tables` |
| Numeric `radio.N.channel` parsed and carried to the VAP | **Done** | `plan.c:106-107`, copied `plan.c:236` |
| Numeric channel written to `hostapd.conf` and applied on change | **Partial** | `hostapd.c:99-111`; restart-on-diff `apply.c:174 radio_changed`, `apply.c:190 unifi_reconcile` |
| `cmd:kick/block/unblock-sta`, `set/unset-locate`, reboot | **Done** | `client.c:363-384 handle_reply`, `agent.c:318 apply_commands`, `command.c` |

So the **passive airtime/interference bars already populate** (`cu_*` from
`chanim_stats`). What's missing is the three items below.

**Key constraints that shape all three (grounded):**

- **hostapd is a stripped v2.9 build**: `ht_capab` / `vht_*` / `ieee80211n` are
  **absent** — emitting them stops the radio (enforced by `test_hostapd`). So
  **channel width cannot be set through hostapd**; it must go through the
  Broadcom `wl chanspec`. (`unifi-protocol-schema` memory; `hostapd.c` already
  avoids these.)
- **Two channel owners fight**: `hostapd` (nl80211) picks a control channel, and
  Broadcom `acsd2` + the `wl` driver own the real chanspec/ACS. Today we write a
  channel into the conf and hope; whether that actually pins the radio vs. acsd2
  overriding it is **unverified** and is the central open question for feature 2.
- **The command path is single-slot**: `client.c` keeps one `pending_cmd` +
  `pending_mac` (`client.c:43`), taken once per inform (`take_command`,
  `client.c:507`). Scan needs its own small state, see feature 3.
- **Platform HAL**: `p->run_capture(p, cmd)` returns stdout (heap, caller frees);
  `unifi_platform_run(p, fmt, ...)` fires a command. Both already used
  throughout; unit tests drive a mock platform (`tests/test_agent_sim.c`,
  `tests/test_sysinfo.c`). Pure parsers are tested off-device against
  `fixtures/`.

---

## 1. hostapd liveness watchdog  *(DONE — implemented, deployed, validated)*

**Shipped 2026-12-29** (`unifi_heal_radios`/`unifi_hostapd_running` in apply.c,
wired into the agent loop; `test_heal` + sim `ps` model). Built on dev-build
(14/14 tests pass), deployed to the live AP (agent binary md5 8018ac37, icons
md5 6e5d3220 with the boot hook preserved byte-identical), and validated live:
killing the 5 GHz hostapd was detected and relaunched within ~5 s (one inform),
clients reassociated, and 2.4 GHz was untouched — with zero spurious relaunches
in steady state.

### Problem (observed 2026-12-29)
After a boot the 5 GHz `hostapd` had crashed/failed while 2.4 GHz stayed up. The
agent's reconcile only restarts a radio when its **generated conf text changes**
(`apply.c:174`); it never checks whether hostapd is actually *running*. So a
dead authenticator is invisible: the radio keeps beaconing (driver) but no one
can associate. The whole network's 5 GHz was down until a manual relaunch.

### Design
Add a per-inform liveness pass over the managed radios of the live config.

- New `apply.c` helper, e.g. `unifi_heal_radios(p, const unifi_plan *pl)`:
  for each managed radio (`unifi_plan_managed_radios`), if its conf file
  `/tmp/<radio>_ax10.conf` exists (so the radio *should* be up) **but** no
  process matches `hostapd -B /tmp/<radio>_ax10.conf`, call the existing
  `start_radio(p, pl, radio)` to relaunch it.
- Liveness probe (capture): `ps w | grep '[h]ostapd -B /tmp/<radio>_ax10.conf'`
  — same match string `start_radio`/`stop_radio` already use (`apply.c:78,108`),
  so there is one source of truth for the process identity.
- Call site: `agent.c unifi_agent_run`, once per iteration after
  `apply_commands` (compute the plan from `a->applied_cfg`, like `apply_commands`
  already does via `plan_vap_ifnames`). Only runs when `a->apply` and a config
  is live.

### Why it's safe
- It only ever **adds** a missing hostapd; it never stops or reconfigures a
  running one, so a healthy radio and its clients are untouched.
- `start_radio` is already the idempotent bring-up used by apply/reconcile.
- The inform interval (~10–30 s) is ample grace after a legitimate restart, so a
  just-launched hostapd reads as alive on the next pass — no restart race.

### Open design choice
A conf that makes hostapd crash on launch would cause a relaunch **every**
inform. v1 keeps it simple (relaunch each cycle — at least the radio keeps
trying); a later refinement could add per-radio backoff + a "giving up" log. I
recommend shipping v1 simple and logging each heal loudly so a crash-loop is
obvious in logs.

### Tests
- **Unit (`tests/test_agent_sim.c` / a new `test_heal`)** against the mock
  platform:
  - conf present + `ps` returns no pid ⇒ expect a `hostapd -B /tmp/wl0_ax10.conf`
    run to be issued.
  - conf present + `ps` returns a pid ⇒ expect **no** restart command.
  - conf absent (radio not managed) ⇒ no action.
- **[DISRUPTIVE] live**: on the AP, `kill` the 5 GHz hostapd, confirm the agent
  relaunches it within one inform and 5 GHz clients re-associate; confirm the
  2.4 GHz radio is not touched (no client drop, `wl -i wl1 assoclist` stable).

### Effort / risk
Small (~1 file + helper + tests). Risk: **low**. No wire-format grounding needed.

---

## 2. Channel selection (+ width, DFS)

### Current behaviour (grounded)
`hostapd.c:99-111`: if `radio.N.channel` is numeric → `channel=N` in the conf; if
it's `auto` (our controller's default) → a comment plus a **hard-coded default**
(`channel=1` for 2.4 GHz, `channel=36` for 5 GHz). Meanwhile the Broadcom
driver/acsd2 actually pick the channel (2.4 GHz landed on ch9 in testing). So in
`auto`, the beacon's DS-param channel can disagree with the real channel. This
is **cosmetic today** — clients associated fine with the mismatch (verified
2026-12-29 via a real client) — but it's wrong and it muddies feature 3's
reporting.

### Wire format
`radio.N.channel` = `auto` or an integer (grounded: our push uses `auto`). Width
is encoded in `radio.N.ieee_mode` (e.g. `11nght20`, `11naht40`, `11acvht80`) —
**`plan.c:band_of` currently extracts only the band and discards the width
suffix**. tx-power keys (`txpower`, `txpower_mode`) are also `auto` for us and
are out of scope here.

> **[READ-ONLY] grounding gap**: confirm the exact integer + width keys the
> controller emits when a channel/width is pinned in the UI. Our live push only
> ever shows `auto`. Plan: read it from the controller's config schema
> (webapp/mca) the same way the Terminal protocol was reversed, **or** make one
> controller-side change and capture the resulting `system_cfg` the agent
> receives (`a->dump_cfg`). The capture is a controller write (not an AP change)
> but it does cause a radio restart when applied — so it is **[DISRUPTIVE]** and
> gated.

### Design
1. **Parse width**: extend `plan.c` to pull `20/40/80(/160)` out of `ieee_mode`
   and store `width` on the radio/VAP (new field in `unifi_vap` /
   `unifi_plan.h`).
2. **Apply a pinned channel through `wl`, not just hostapd**: because the
   stripped hostapd can't set width and acsd2 may override, pin the chanspec on
   the driver in `apply.c start_radio` when the channel is numeric:
   `wl -i <radio> chanspec <ch>/<width>` (+ likely stop/disable acsd2 for that
   radio so it doesn't re-select). Keep `channel=N` in the conf so hostapd's
   control channel matches. Exact sequence is the main **verification** item
   below.
3. **Fix `auto` honestly**: resolve `auto` to the driver's *live* channel at
   apply time (we already read it via `wl chanspec`, `sysinfo.c:147`) and pass a
   resolved channel into `unifi_hostapd_conf`, keeping that function pure (it
   takes a number, never the string `auto`). This removes the hard-coded default
   and the beacon mismatch.
   - **Caveat for reconcile**: `radio_changed` (`apply.c:174`) diffs conf text.
     If `auto` embedded the volatile live channel, the conf would change whenever
     the driver roamed → spurious radio restarts (client drops). So the conf
     used *for the diff* must stay stable for `auto` (e.g. keep an `auto`
     placeholder in the compared conf and only substitute the resolved channel
     in the conf actually written, or exclude the channel line from the diff when
     the controller value is `auto`). This is a real subtlety, not an
     afterthought.
4. **DFS (5 GHz 52–144)**: selecting a DFS channel triggers CAC (radio silent
   ~60 s for radar scan) and can bounce to another channel on radar. v1 options,
   in order of preference: (a) support non-DFS channels first and refuse/log a
   DFS request; (b) later, handle CAC explicitly. Pinning a DFS channel on the
   family's only AP is the riskiest path and should be last.

### Device-verification experiments (before writing apply code)
- **[READ-ONLY]** Is `acsd2` running and does it own both radios?
  `ps | grep acsd`; `wl -i wl0 chanspec`, `wl -i wl1 chanspec`.
- **[DISRUPTIVE]** Does `channel=N` in the conf alone actually move the radio, or
  does acsd2 revert it? Set a non-DFS 5 GHz channel via the conf path on one
  radio, watch `wl -i wl0 chanspec` for ~60 s.
- **[DISRUPTIVE]** Does `wl -i <radio> chanspec <ch>/<width>` pin it, and does it
  coexist with the running nl80211 hostapd (no BSS teardown)? Confirm clients
  stay/reconnect and the inform reports the new channel/width.
- Do all of the above on **5 GHz first** (our wired-heavy house keeps 5 GHz
  clients; a brief bump is tolerable), off-peak, with approval.

### Code touchpoints
`plan.h`/`plan.c` (width field + parse), `hostapd.c` (pure, takes resolved
channel; drop the hard-coded default), `apply.c start_radio` (chanspec pin +
auto-resolve + acsd handling), `apply.c radio_changed` (stable diff for auto).

### Tests
- **Unit**: `test_plan` — `ieee_mode` → width; numeric vs `auto` channel.
  `test_hostapd` — numeric channel emitted; **no** `ht_capab`/`vht_*` ever (keep
  the existing guard); auto path takes a resolved number. `test_reconcile` — an
  `auto` radio whose live channel drifts does **not** trigger a restart; a
  genuine pinned-channel change does.
- **[DISRUPTIVE] live**: push a fixed non-DFS channel+width, verify radio moves,
  clients reconnect, inform + controller UI show it; revert to `auto`.

### Effort / risk
Medium. Risk: **medium** (channel change bumps clients; DFS is high-risk and
deferred). Needs the grounding capture + the acsd2/chanspec verification first.

---

## 3. Interference / RF scan (`scan_table` + `spectrum_table`)

### Current behaviour (grounded)
`cmd:scan` and `cmd:spectrum-scan` arrive under `_type:"cmd"` but fall through to
the `else { refusing cmd }` branch (`client.c:378-379`) — so clicking *Scan* /
opening *RF Environment* in the controller does nothing for our AP. The passive
`cu_*` airtime bars already work (feature 0); what's missing is the neighbour
list and per-channel view a scan produces.

### Wire format
- **Command** (controller→device): `_type:"cmd"`, `cmd:"scan"` or
  `cmd:"spectrum-scan"` (grounded in `unifi-protocol-schema`). No `mac`.
- **Report** (device→controller, next inform): `scan_table` / `spectrum_table`
  under the radio (grounded: "under radio, off by default"). **Exact field
  names need grounding** — candidates from the unpoller/aiounifi schemas:
  `scan_table:[{bssid,essid,channel,rssi/signal,security,age,...}]`,
  `spectrum_table` per-channel. This is the one real grounding gap for feature 3.

> **[READ-ONLY] grounding**: pin the field names from the controller's
> device-model schema (webapp) / unpoller structs, and confirm whether the
> tables sit inside each `radio_table` entry or alongside it. Do this before
> coding the emitter.

### Design
1. **Accept the command** (`client.c handle_reply`): add `cmd=="scan"` and
   `cmd=="spectrum-scan"` → set a `pending_scan` flag (and which kind). New
   accessor `unifi_client_take_scan()` mirroring `take_command`.
2. **Run the scan** (`agent.c`, on `take_scan`): for each managed radio,
   `wl -i <radio> scan` then (after a short settle, ~2–3 s) `wl -i <radio>
   scanresults`. Scans are user-triggered and infrequent, so a brief blocking
   settle in the loop is acceptable; alternatively store "scan running" and read
   results on the next inform (non-blocking). Recommend the simple blocking
   version for v1.
3. **Parse + cache** results into a new `scan_table` structure (pure parser in
   `sysinfo.c`/`collect.c` with a fixture + unit test), then **emit on the next
   inform** inside `emit_radio_tables` (`client.c:201`) per radio.
4. **`spectrum_table`**: this chip has **no true spectrum analyzer**. Best-effort
   = synthesize per-channel entries from the scan (AP count per channel) plus
   `chanim` noise. `wl chanim_stats` normally reports only the operating channel;
   whether a scan leaves multi-channel rows readable is a **verification** item.
   v1 may ship `scan_table` (neighbours) and a minimal/omitted `spectrum_table`,
   and iterate.

### The big risk: active scan vs. the live BSS  **[DISRUPTIVE]**
`wl scan` on an AP interface does an **off-channel** scan — the BSS pauses while
the radio visits other channels, so associated clients see a gap, and there's a
real question of whether it cleanly resumes or drops the BSS on this vendor
build. This **must** be verified on the AP before the feature is trusted:
- **[DISRUPTIVE] verify**: with clients associated, run `wl -i wl0 scan`; wait;
  `wl -i wl0 scanresults`; confirm (a) results are non-empty and parseable, (b)
  the BSS/hostapd survive and clients are still (or quickly re-)associated, (c)
  `wl -i wl0 assoclist` recovers. If the BSS doesn't cleanly survive, gate scans
  behind "no associated clients" or decline the command rather than disrupt the
  home network.

### Code touchpoints
`client.c` (accept cmd + `take_scan` + emit tables), `sysinfo.c`/`collect.c`
(scan trigger + `scanresults` parser + optional per-channel chanim),
`agent.c` (drive the scan on `take_scan`), new header fields, `fixtures/` +
`tests/`.

### Tests
- **Unit**: a `scanresults` fixture → parsed `scan_table` (bssid/ssid/channel/
  rssi); `test_command`/`test_inform` — a `scan` cmd sets the pending flag and
  the emitter produces well-formed JSON.
- **[DISRUPTIVE] live**: click *Scan* in the controller, confirm neighbours
  appear in *RF Environment*, and clients survive.

### Effort / risk
Medium–high. Risk: **medium** (active scan hiccup, gated on the BSS-survival
check). `scan_table` is very doable; `spectrum_table` is best-effort on this
silicon.

---

## Recommended sequencing

1. **Feature 1 (liveness)** — implement + unit-test now; one short
   **[DISRUPTIVE]** live kill-and-recover check. Directly prevents a repeat of
   the 2026-12-29 outage.
2. **Feature 3 scan_table** — grounding (field names) is read-only; the only
   disruptive step is the one-off BSS-survival check. High visibility payoff
   (RF Environment populates).
3. **Feature 2 (channel, non-DFS)** — after the acsd2/chanspec verification.
   Most behavioural risk per change.
4. **Later**: `spectrum_table` best-effort; DFS channel support.

Each feature lands as its own commit(s) on this branch with its unit tests, and
no device change happens without an explicit go-ahead on the specific
**[DISRUPTIVE]** step.

## Grounding still owed before coding each
- **F1**: none (ready to implement).
- **F2**: controller's pinned-channel/width keys (read schema or one gated
  capture); acsd2 ownership + whether conf-`channel=N` / `wl chanspec` pins the
  radio (gated on-AP checks).
- **F3**: `scan_table`/`spectrum_table` field names + placement (read-only
  schema); does `wl scan` leave the BSS intact (one gated on-AP check).
