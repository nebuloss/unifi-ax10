/* unifi/sshd.h - honor the controller's pushed SSH config (the console Terminal).
 *
 * The UniFi console opens a device shell by SSHing -- through its "warpgate"
 * bastion -- to the device on :22, authenticating with an ed25519 key it pushes
 * in system_cfg (sshd.auth.key.N, comment "warpgate"). This installs that key
 * and brings up a dropbear on :22, kept separate from the management SSH port so
 * reconfiguring it can never disturb our own access. */
#pragma once

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Reconcile device SSH to the sshd.* section of the pushed system_cfg. When SSH
 * is enabled, merge the controller's authorized key(s) into the device
 * authorized_keys -- preserving every key already there (our management access)
 * -- and start a key-only dropbear on :22 once. *state remembers whether the :22
 * listener was already started this run; pass a zero-initialized int kept across
 * calls. Returns 1 if it just started the :22 listener, else 0. No-op (returns 0)
 * when SSH is disabled or not pushed: it never tears the listener down. */
int unifi_sshd_sync(unifi_platform *p, const char *system_cfg, int *state);

#ifdef __cplusplus
}
#endif
