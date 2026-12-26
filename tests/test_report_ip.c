/* Regression: the reported device IP must track the live interface on every
 * inform, not freeze the value seen at agent startup. At boot the stock
 * firmware briefly leaves its default 192.168.0.254 on the LAN bridge before
 * the DHCP lease lands; resolving once would report that stale IP forever
 * (seen in the UniFi console as 192.168.0.254). */
#include "unifi/client.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>
#include <arpa/inet.h>

int main(void)
{
	/* The "interface" the simulator reports holds the real lease. */
	unifi_sim_opts sopts = { .mac = "9c:53:22:00:00:01", .ipv4 = "10.0.0.154" };
	unifi_platform *p = unifi_platform_sim_new(&sopts);
	CHECK(p != NULL);

	/* Seed the client with the stale stock default it might have caught at
	 * boot, but tell it which iface to re-read: the inform must carry the
	 * live 10.0.0.154, never the frozen 192.168.0.254. */
	unifi_client_opts co = {0};
	co.mac[0] = 0x9c; co.mac[1] = 0x53; co.mac[2] = 0x22;
	co.ip = inet_addr("192.168.0.254");
	co.mac_iface = "br-lan";
	co.url = "http://sim/inform";
	unifi_client *c = unifi_client_new(&co);
	CHECK(c != NULL);

	int st = unifi_client_inform(c, p, 100);
	CHECK(st == 200);

	const char *inf = unifi_sim_last_inform(p);
	CHECK(inf != NULL);
	if (inf) {
		CHECK(strstr(inf, "\"ip\":\"10.0.0.154\"") != NULL);
		CHECK(strstr(inf, "192.168.0.254") == NULL);
	}

	/* With no iface to re-read, the seeded value must be reported as-is
	 * (back-compat: callers that do not set mac_iface keep old behaviour). */
	unifi_client_opts co2 = {0};
	co2.mac[0] = 0x9c; co2.mac[1] = 0x53; co2.mac[2] = 0x22;
	co2.ip = inet_addr("192.168.0.254");
	co2.mac_iface = NULL;
	co2.url = "http://sim/inform";
	unifi_client *c2 = unifi_client_new(&co2);
	CHECK(c2 != NULL);
	CHECK(unifi_client_inform(c2, p, 100) == 200);
	const char *inf2 = unifi_sim_last_inform(p);
	CHECK(inf2 != NULL);
	if (inf2)
		CHECK(strstr(inf2, "\"ip\":\"192.168.0.254\"") != NULL);

	unifi_client_free(c);
	unifi_client_free(c2);
	p->destroy(p);
	TEST_DONE("test_report_ip");
}
