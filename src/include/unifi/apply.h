/* unifi/apply.h - actuate (or revert) a plan through a platform HAL.
 *
 * Builds the shell commands and hostapd.conf files for a plan and runs them via
 * the platform: 802.1q subifs, a bridge per VLAN, one hostapd per radio, then
 * `wl bss up` (with retries) for the extra BSS children. On the real platform
 * these change the device; on the simulator they are recorded. */
#pragma once

#include "plan.h"
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

void unifi_apply(unifi_platform *p, const unifi_plan *plan);
void unifi_revert(unifi_platform *p, const unifi_plan *plan);

/* Actuate only the difference between the live plan (old) and a pushed one
 * (neu): add/remove changed subifs and bridges, and start/restart/stop only the
 * radios whose config actually changed. A radio whose generated hostapd config
 * is byte-identical is left running untouched, so a re-provision no longer
 * tears down stable BSSes or their dynamic child vifs. Reconciling a plan with
 * itself emits no commands. */
void unifi_reconcile(unifi_platform *p, const unifi_plan *old, const unifi_plan *neu);

/* Liveness watchdog. For each managed radio in the plan, check whether its
 * hostapd is still running and relaunch it (via the same bring-up apply uses) if
 * it has died. It only ever adds a missing hostapd -- a running radio and its
 * clients are never touched -- so it safely recovers a crashed authenticator
 * (the 2026-12-29 5GHz outage) without disturbing a healthy one. The caller must
 * not run it in the same round it just (re)started a radio: a freshly launched
 * hostapd may not be in the process list yet, and relaunching it would collide
 * on the control socket. No-op when the platform cannot capture output. */
void unifi_heal_radios(unifi_platform *p, const unifi_plan *plan);

/* Pure, off-device-testable: does a 'hostapd -B <conf_path>' process appear in
 * the given `ps` output? (conf_path is our generated conf, e.g.
 * /tmp/wl0_ax10.conf, so the vendor hostapd on a different conf never matches.) */
int unifi_hostapd_running(const char *ps_output, const char *conf_path);

#ifdef __cplusplus
}
#endif
