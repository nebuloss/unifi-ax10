/* Console SSH (warpgate): honor the sshd.* section of the pushed system_cfg -
 * install the controller key into authorized_keys and bring up a dropbear on :22
 * exactly once, leaving the management SSH port untouched; do nothing when SSH is
 * disabled. Uses the sim backend, which records the mutating commands. */
#include "unifi/sshd.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>

#define SSHD_CFG \
	"sshd.status=enabled\n" \
	"sshd.auth.passwd=enabled\n" \
	"sshd.auth.key.1.status=enabled\n" \
	"sshd.auth.key.1.value=AAAAC3NzaC1lZDI1NTE5AAAAITESTONLYKEYBLOB0000000000000000000\n" \
	"sshd.auth.key.1.type=ssh-ed25519\n" \
	"sshd.auth.key.1.comment=warpgate\n" \
	"sshd.1.status=enabled\nsshd.1.ifname=br0\n"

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
	unifi_platform *p = unifi_platform_sim_new(NULL);
	CHECK(p != NULL);
	int state = 0;

	/* Enabled: installs the key and starts a key-only dropbear on :22 once. */
	CHECK(unifi_sshd_sync(p, SSHD_CFG, &state) == 1);
	CHECK(count_cmd(p, "write_file /etc/dropbear/authorized_keys") == 1);
	CHECK(count_cmd(p, "dropbear -p 22") == 1);
	CHECK(count_cmd(p, "-s -r /etc/dropbear/dropbear_rsa_host_key") == 1);
	CHECK(state == 1);

	/* Idempotent on the listener: a second sync does not relaunch dropbear. */
	CHECK(unifi_sshd_sync(p, SSHD_CFG, &state) == 0);
	CHECK(count_cmd(p, "dropbear -p 22") == 1);   /* still just the one */

	/* Disabled / not pushed: never touches SSH (no commands at all). */
	int st2 = 0;
	int before = unifi_sim_command_count(p);
	CHECK(unifi_sshd_sync(p, "sshd.status=disabled\n", &st2) == 0);
	CHECK(unifi_sim_command_count(p) == before);
	CHECK(st2 == 0);

	p->destroy(p);
	TEST_DONE("test_sshd");
}
