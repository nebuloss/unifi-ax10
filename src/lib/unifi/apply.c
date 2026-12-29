#include "unifi/apply.h"
#include "unifi/hostapd.h"
#include "unifi/log.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static void conf_paths(const char *radio, char vendor[64], char ours[64])
{
	snprintf(vendor, 64, "/tmp/%s.1_hapd.conf", radio);
	snprintf(ours, 64, "/tmp/%s_ax10.conf", radio);
}

int unifi_hostapd_running(const char *ps_output, const char *conf_path)
{
	if (!ps_output || !conf_path || !*conf_path)
		return 0;
	char needle[80];
	snprintf(needle, sizeof needle, "hostapd -B %s", conf_path);
	return strstr(ps_output, needle) != NULL;
}

/* The managed VAPs on a radio, sorted by allocated ifname. */
static int radio_vaps(const unifi_plan *pl, const char *radio, const unifi_vap *aps[8])
{
	int n = 0;
	for (int i = 0; i < pl->nvap; i++)
		if (strcmp(pl->vaps[i].radio, radio) == 0 && pl->vaps[i].ifname[0] &&
		    pl->vaps[i].vid > 0 && n < 8)
			aps[n++] = &pl->vaps[i];
	for (int a = 0; a < n; a++)
		for (int b = a + 1; b < n; b++)
			if (strcmp(aps[b]->ifname, aps[a]->ifname) < 0) {
				const unifi_vap *t = aps[a];
				aps[a] = aps[b];
				aps[b] = t;
			}
	return n;
}

/* --- per-resource actuators ------------------------------------------------ */
/* Each creates/removes exactly one resource and is idempotent on the device.
 * unifi_apply/unifi_revert run all of them; unifi_reconcile runs only the ones
 * whose resource actually differs between the live plan and the pushed one. */

static void add_subif(unifi_platform *p, const unifi_subif *s)
{
	unifi_platform_run(p, "ip link add link %s name %s type vlan id %d 2>/dev/null; true",
	                   s->parent, s->name, s->vid);
	unifi_platform_run(p, "ip link set %s up", s->name);
}

static void del_subif(unifi_platform *p, const unifi_subif *s)
{
	unifi_platform_run(p, "ip link del %s 2>/dev/null; true", s->name);
}

/* A bridge per VLAN, with the plan's uplink subif for that vid enslaved. */
static void add_bridge(unifi_platform *p, const unifi_plan *pl, int vid)
{
	const char *sub = NULL;
	for (int x = 0; x < pl->nsubif; x++)
		if (pl->subifs[x].vid == vid) {
			sub = pl->subifs[x].name;
			break;
		}
	unifi_platform_run(p, "brctl addbr brv%d 2>/dev/null; true", vid);
	if (sub)
		unifi_platform_run(p, "brctl addif brv%d %s 2>/dev/null; true", vid, sub);
	unifi_platform_run(p, "ifconfig brv%d up", vid);
}

static void del_bridge(unifi_platform *p, int vid)
{
	unifi_platform_run(p, "ifconfig brv%d down 2>/dev/null; true", vid);
	unifi_platform_run(p, "brctl delbr brv%d 2>/dev/null; true", vid);
}

/* Bring up one radio's hostapd (primary VAP + bss= children) from the plan. */
static void start_radio(unifi_platform *p, const unifi_plan *pl, const char *radio)
{
	char *conf = unifi_hostapd_conf(pl, radio);
	if (!conf)
		return;
	char vendor[64], ours[64];
	conf_paths(radio, vendor, ours);
	unifi_platform_run(p, "kill $(ps w | grep '[h]ostapd -B %s' | awk '{print $1}') 2>/dev/null; true",
	                   vendor);
	const unifi_vap *aps[8];
	int n = radio_vaps(pl, radio, aps);
	/* Make sure every extra bss= child vif actually exists before hostapd binds
	 * to it. On brcm these are dynamic vifs owned by whichever hostapd is up; a
	 * boot race (we take over before the radio finished creating them) or a prior
	 * teardown can leave one absent, after which 'wl ... bss up' fails with
	 * "adapter not found" and the BSS is lost for good -- the stuck "2 vaps" on
	 * 2.4GHz (wl1.3). 'wlconf <if> up' instantiates and configures the vif from
	 * nvram (the vendor's own primitive) and is a no-op when it already exists,
	 * so it self-heals both the boot race and a teardown. */
	for (int i = 1; i < n; i++)
		unifi_platform_run(p, "for t in 1 2 3; do wlconf %s up 2>/dev/null && break; sleep 1; done; true",
		                   aps[i]->ifname);
	unifi_platform_write_file(p, ours, conf, strlen(conf), 0600);
	free(conf);
	unifi_platform_run(p, "hostapd -B %s", ours);
	/* Children still come up 'down' on brcm; nudge them up (fails right after
	 * hostapd launch, so retry). */
	for (int i = 1; i < n; i++)
		unifi_platform_run(p, "for t in 1 2 3 4 5 6; do wl -i %s bss up 2>/dev/null && break; sleep 1; done; true",
		                   aps[i]->ifname);
}

/* Stop one radio's hostapd and hand the radio back to the vendor conf. */
static void stop_radio(unifi_platform *p, const unifi_plan *pl, const char *radio)
{
	char vendor[64], ours[64];
	conf_paths(radio, vendor, ours);
	unifi_platform_run(p, "kill $(ps w | grep '[h]ostapd -B %s' | awk '{print $1}') 2>/dev/null; true",
	                   ours);
	unifi_platform_run(p, "hostapd -B %s 2>/dev/null; true", vendor);
	const unifi_vap *aps[8];
	int n = radio_vaps(pl, radio, aps);
	for (int i = 1; i < n; i++)
		unifi_platform_run(p, "wl -i %s bss down 2>/dev/null; true", aps[i]->ifname);
}

/* --- whole-plan apply / revert --------------------------------------------- */

void unifi_apply(unifi_platform *p, const unifi_plan *pl)
{
	for (int i = 0; i < pl->nsubif; i++)
		add_subif(p, &pl->subifs[i]);
	for (int i = 0; i < pl->nvid; i++)
		add_bridge(p, pl, pl->vids[i]);
	char radios[4][8];
	int nr = unifi_plan_managed_radios(pl, radios);
	for (int r = 0; r < nr; r++)
		start_radio(p, pl, radios[r]);
}

void unifi_revert(unifi_platform *p, const unifi_plan *pl)
{
	char radios[4][8];
	int nr = unifi_plan_managed_radios(pl, radios);
	for (int r = 0; r < nr; r++)
		stop_radio(p, pl, radios[r]);
	for (int i = 0; i < pl->nvid; i++)
		del_bridge(p, pl->vids[i]);
	for (int i = 0; i < pl->nsubif; i++)
		del_subif(p, &pl->subifs[i]);
}

/* --- reconcile: actuate only the delta between two plans ------------------- */

static int has_vid(const int *vids, int n, int vid)
{
	for (int i = 0; i < n; i++)
		if (vids[i] == vid)
			return 1;
	return 0;
}

static const unifi_subif *find_subif(const unifi_plan *pl, const char *name)
{
	for (int i = 0; i < pl->nsubif; i++)
		if (strcmp(pl->subifs[i].name, name) == 0)
			return &pl->subifs[i];
	return NULL;
}

static int radio_listed(char list[4][8], int n, const char *r)
{
	for (int i = 0; i < n; i++)
		if (strcmp(list[i], r) == 0)
			return 1;
	return 0;
}

/* Does a radio's generated hostapd config differ between two plans? The conf
 * string captures everything we actuate for a radio (SSIDs, security, PSKs,
 * hidden, channel, country, the full bss= child set and their bridges), so a
 * byte-equal conf means the radio needs no change and we leave it -- and its
 * clients and dynamic child vifs -- completely untouched. */
static int radio_changed(const unifi_plan *a, const unifi_plan *b, const char *radio)
{
	char *ca = unifi_hostapd_conf(a, radio);
	char *cb = unifi_hostapd_conf(b, radio);
	int diff;
	if (!ca && !cb)
		diff = 0;
	else if (!ca || !cb)
		diff = 1;
	else
		diff = strcmp(ca, cb) != 0;
	free(ca);
	free(cb);
	return diff;
}

void unifi_reconcile(unifi_platform *p, const unifi_plan *old, const unifi_plan *neu)
{
	/* 1. add subifs the new plan introduces (before any radio needs them). */
	for (int i = 0; i < neu->nsubif; i++)
		if (!find_subif(old, neu->subifs[i].name))
			add_subif(p, &neu->subifs[i]);

	/* 2. add bridges the new plan introduces. */
	for (int i = 0; i < neu->nvid; i++)
		if (!has_vid(old->vids, old->nvid, neu->vids[i]))
			add_bridge(p, neu, neu->vids[i]);

	/* 3. radios: start new ones, restart changed ones, leave equal ones alone,
	 *    stop ones that are gone. An unchanged radio is never touched -- this is
	 *    what stops a re-provision from tearing down a stable BSS / child vif. */
	char ro[4][8], rn[4][8];
	int no = unifi_plan_managed_radios(old, ro);
	int nn = unifi_plan_managed_radios(neu, rn);
	for (int i = 0; i < nn; i++) {
		if (!radio_listed(ro, no, rn[i]))
			start_radio(p, neu, rn[i]);
		else if (radio_changed(old, neu, rn[i])) {
			stop_radio(p, old, rn[i]);
			start_radio(p, neu, rn[i]);
		}
	}
	for (int i = 0; i < no; i++)
		if (!radio_listed(rn, nn, ro[i]))
			stop_radio(p, old, ro[i]);

	/* 4. remove bridges the new plan dropped (after their radios are stopped). */
	for (int i = 0; i < old->nvid; i++)
		if (!has_vid(neu->vids, neu->nvid, old->vids[i]))
			del_bridge(p, old->vids[i]);

	/* 5. remove subifs the new plan dropped. */
	for (int i = 0; i < old->nsubif; i++)
		if (!find_subif(neu, old->subifs[i].name))
			del_subif(p, &old->subifs[i]);
}

/* --- liveness watchdog ----------------------------------------------------- */

void unifi_heal_radios(unifi_platform *p, const unifi_plan *pl)
{
	if (!p || !p->run_capture)
		return;
	char radios[4][8];
	int nr = unifi_plan_managed_radios(pl, radios);
	if (nr == 0)
		return;
	/* One wide process listing; check every managed radio against it. 'ps w'
	 * (not plain 'ps', which busybox truncates) so the full '-B <conf>' argument
	 * is visible -- the same listing start_radio/stop_radio match on. */
	char *ps = p->run_capture(p, "ps w");
	for (int r = 0; r < nr; r++) {
		char vendor[64], ours[64];
		conf_paths(radios[r], vendor, ours);
		if (unifi_hostapd_running(ps, ours))
			continue;
		unifi_warn("agent: hostapd for %s is down -- relaunching (liveness)", radios[r]);
		start_radio(p, pl, radios[r]);
	}
	free(ps);
}
