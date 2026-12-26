/* unifi/plan.h - device model: turn a pushed system_cfg into a concrete plan.
 *
 * This is the AX10/Broadcom model: VLAN uplink subifs, one bridge per VLAN,
 * and VAPs allocated to the wlN.{1,3} slots of each radio (wl0=5 GHz, wl1=2.4
 * GHz). It is pure logic (no hardware access); apply.c actuates it via a
 * platform HAL. */
#pragma once

#include "syscfg.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UNIFI_MAX_SUBIF 16
#define UNIFI_MAX_VID   16
#define UNIFI_MAX_VAP   16

typedef struct {
	char parent[32];   /* uplink device, e.g. eth0 */
	int  vid;
	char name[40];     /* eth0.<vid> */
} unifi_subif;

typedef struct {
	char devname[40];  /* controller VAP devname (e.g. ra0, rai0) */
	char phy[24];      /* owning phy */
	char band[4];      /* "2g" / "5g" */
	char radio[8];     /* "wl0" / "wl1" */
	char ifname[16];   /* allocated slot, e.g. wl0.1 */
	char bridge[20];   /* brv<vid> or br-lan */
	char ssid[64];
	char security[20]; /* open / wpa2-psk / wpa3-sae / ... */
	char psk[128];
	char channel[8];
	char country[8];
	int  hidden;
	int  has_psk;
	int  vid;
	int  bss_transition; /* 802.11v BTM  (aaa.N.bss_transition=enabled) */
	int  rrm;            /* 802.11k RRM  (aaa.N.11k.status=enabled)     */
	int  pmf;            /* mgmt-frame protection: 0 off / 1 opt / 2 req */
	int  ft;             /* 802.11r fast transition requested           */
} unifi_vap;

typedef struct {
	unifi_subif subifs[UNIFI_MAX_SUBIF];
	int         nsubif;
	int         vids[UNIFI_MAX_VID];
	int         nvid;
	unifi_vap   vaps[UNIFI_MAX_VAP];
	int         nvap;
	char        notes[1024];
} unifi_plan;

/* Compute the plan from a parsed system_cfg. The plan is plain data (no heap),
 * so no free is needed. */
void unifi_plan_compute(const unifi_cfg *cfg, unifi_plan *plan);

/* The managed radios (wl0/wl1 carrying >=1 VAP), sorted; returns the count. */
int  unifi_plan_managed_radios(const unifi_plan *plan, char out[4][8]);

#ifdef __cplusplus
}
#endif
