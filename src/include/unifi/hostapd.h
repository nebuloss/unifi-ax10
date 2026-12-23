/* unifi/hostapd.h - render a hostapd.conf from the plan.
 *
 * Config generation only: the device keeps its vendor hostapd binary (Broadcom
 * nl80211/wl-coupled). Never emits ieee80211n/ht_capab/vht_* (that build
 * rejects them). */
#ifndef UNIFI_HOSTAPD_H
#define UNIFI_HOSTAPD_H

#include "plan.h"

/* Render the hostapd.conf for one radio: the first VAP as interface=, the rest
 * as bss= children. Returns a malloc'd NUL-terminated string the caller frees,
 * or NULL if the radio has no managed VAP. */
char *unifi_hostapd_conf(const unifi_plan *plan, const char *radio);

#endif /* UNIFI_HOSTAPD_H */
