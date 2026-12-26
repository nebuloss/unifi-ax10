#include "unifi/command.h"

#include <string.h>
#include <ctype.h>
#include <stdio.h>

int unifi_mac_valid(const char *mac)
{
	if (!mac || strlen(mac) != 17)
		return 0;
	for (int i = 0; i < 17; i++) {
		if ((i % 3) == 2) {
			if (mac[i] != ':')
				return 0;
		} else if (!isxdigit((unsigned char)mac[i])) {
			return 0;
		}
	}
	return 1;
}

static void lower_mac(char out[18], const char *mac)
{
	int i = 0;
	for (; mac[i] && i < 17; i++)
		out[i] = (char)tolower((unsigned char)mac[i]);
	out[i] = 0;
}

/* One hostapd_cli verb against one VAP's control socket. The deny-ACL is
 * consulted even with hostapd's default macaddr_acl=0 (deny always wins), so
 * blocking needs no special conf. */
static void hapd(unifi_platform *p, const char *vap, const char *verb, const char *lmac)
{
	unifi_platform_run(p,
		"hostapd_cli -p /var/run/hostapd -i %s %s %s 2>/dev/null; true",
		vap, verb, lmac);
}

void unifi_cmd_block(unifi_platform *p, const char *const *vaps, int nvaps,
                     const char *mac)
{
	if (!unifi_mac_valid(mac))
		return;
	char lm[18];
	lower_mac(lm, mac);
	for (int i = 0; i < nvaps; i++) {
		hapd(p, vaps[i], "deny_acl ADD_MAC", lm);
		hapd(p, vaps[i], "deauthenticate", lm);
	}
}

void unifi_cmd_unblock(unifi_platform *p, const char *const *vaps, int nvaps,
                       const char *mac)
{
	if (!unifi_mac_valid(mac))
		return;
	char lm[18];
	lower_mac(lm, mac);
	for (int i = 0; i < nvaps; i++)
		hapd(p, vaps[i], "deny_acl DEL_MAC", lm);
}

void unifi_cmd_kick(unifi_platform *p, const char *const *vaps, int nvaps,
                    const char *mac)
{
	if (!unifi_mac_valid(mac))
		return;
	char lm[18];
	lower_mac(lm, mac);
	for (int i = 0; i < nvaps; i++)
		hapd(p, vaps[i], "deauthenticate", lm);
}
