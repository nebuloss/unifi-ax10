/* Tier: honor the controller's "Restart" (the console reboot command). A reply
 * with _type:cmd cmd:reboot makes the agent run `reboot`; a reboot command that
 * arrives in the early post-boot window is ignored as a stale command (the
 * reboot-loop guard). Uses the sim backend, which records the run; no hardware. */
#include "unifi/agent.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>

static const char *REPLY_ADOPT =
	"{\"_type\":\"setparam\",\"server_time_in_utc\":\"0\","
	"\"mgmt_cfg\":\"authkey=00112233445566778899aabbccddeeff\n"
	"use_aes_gcm=true\ncfgversion=simcfg1\"}";
/* The controller sends a reboot as its own reply type (confirmed on a live
 * console Restart), not as a cmd under _type:"cmd". */
static const char *REPLY_REBOOT =
	"{\"_type\":\"reboot\",\"_id\":\"cmd1\",\"server_time_in_utc\":\"0\"}";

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

/* Run the agent against: adopt, then a reboot command (repeated thereafter).
 * Returns how many times the agent ran `reboot`. */
static int reboots_at_uptime(uint32_t uptime)
{
	const char *replies[] = { REPLY_ADOPT, REPLY_REBOOT };
	unifi_sim_opts sopts = {
		.mac = "9c:53:22:00:00:01",
		.ipv4 = "10.0.0.154",
		.replies = replies,
		.nreplies = 2,
		.uptime = uptime,
	};
	unifi_platform *p = unifi_platform_sim_new(&sopts);
	if (!p)
		return -1;

	unifi_agent_opts o = {0};
	o.mac_iface = "br-lan";
	o.url = "http://sim/inform";
	o.every_sec = 0;
	o.iterations = 3;
	o.apply = 1;

	unifi_agent *a = unifi_agent_new(&o, p);
	int n = -1;
	if (a) {
		unifi_agent_run(a);
		n = count_cmd(p, "reboot");
		unifi_agent_free(a);
	}
	p->destroy(p);
	return n;
}

int main(void)
{
	/* Well past boot: the reboot command is honored exactly once (and the agent
	 * stops informing afterwards, so a repeat of the command cannot re-fire). */
	CHECK(reboots_at_uptime(100000) == 1);

	/* In the early post-boot window: the reboot command is ignored as stale, so
	 * even though it repeats on every inform the agent never reboots. */
	CHECK(reboots_at_uptime(30) == 0);

	TEST_DONE("test_reboot");
}
