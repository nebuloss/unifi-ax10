/* Tier 2: client-control primitives. Asserts MAC validation (including shell
 * injection rejection) and that block/unblock/kick actuate every VAP's hostapd
 * control socket with a lowercased MAC. Uses the sim backend to record the
 * emitted commands. */
#include "unifi/command.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>

static int count_cmd(unifi_platform *p, const char *needle)
{
	int hits = 0, n = unifi_sim_command_count(p);
	for (int i = 0; i < n; i++) {
		const char *c = unifi_sim_command(p, i);
		if (c && strstr(c, needle))
			hits++;
	}
	return hits;
}

int main(void)
{
	CHECK(unifi_mac_valid("aa:bb:cc:dd:ee:ff"));
	CHECK(unifi_mac_valid("AA:BB:CC:DD:EE:FF"));
	CHECK(!unifi_mac_valid("aa:bb:cc:dd:ee"));           /* too short */
	CHECK(!unifi_mac_valid("aa:bb:cc:dd:ee:gg"));        /* non-hex */
	CHECK(!unifi_mac_valid("aabbccddeeff"));             /* no colons */
	CHECK(!unifi_mac_valid("aa:bb:cc:dd:ee:ff; reboot")); /* injection */

	unifi_platform *p = unifi_platform_sim_new(NULL);
	const char *vaps[] = { "wl0.1", "wl1.1", "wl1.3" };

	/* block: deny_acl ADD_MAC + deauth on every VAP, MAC lowercased */
	unifi_cmd_block(p, vaps, 3, "AA:BB:CC:DD:EE:FF");
	CHECK(count_cmd(p, "deny_acl ADD_MAC aa:bb:cc:dd:ee:ff") == 3);
	CHECK(count_cmd(p, "deauthenticate aa:bb:cc:dd:ee:ff") == 3);
	CHECK(count_cmd(p, "-i wl0.1 deny_acl ADD_MAC") == 1);
	CHECK(count_cmd(p, "-i wl1.3 deny_acl ADD_MAC") == 1);

	/* an invalid MAC must emit nothing (no shell reaches the device) */
	int before = unifi_sim_command_count(p);
	unifi_cmd_block(p, vaps, 3, "bad; reboot");
	CHECK(unifi_sim_command_count(p) == before);

	unifi_cmd_unblock(p, vaps, 3, "aa:bb:cc:dd:ee:ff");
	CHECK(count_cmd(p, "deny_acl DEL_MAC aa:bb:cc:dd:ee:ff") == 3);

	unifi_cmd_kick(p, vaps, 3, "11:22:33:44:55:66");
	CHECK(count_cmd(p, "deauthenticate 11:22:33:44:55:66") == 3);

	p->destroy(p);
	TEST_DONE("test_command");
}
