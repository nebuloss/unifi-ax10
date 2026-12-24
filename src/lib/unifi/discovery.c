#include "unifi/discovery.h"
#include "unifi/buf.h"

#include <string.h>

static void be32(uint8_t o[4], uint32_t v)
{
	o[0] = (uint8_t)(v >> 24);
	o[1] = (uint8_t)(v >> 16);
	o[2] = (uint8_t)(v >> 8);
	o[3] = (uint8_t)v;
}

static void tlv(unifi_buf *b, uint8_t type, const void *v, int n)
{
	uint8_t h[3] = { type, (uint8_t)(n >> 8), (uint8_t)n };
	unifi_buf_append(b, h, 3);
	unifi_buf_append(b, v, (size_t)n);
}

long unifi_discovery_build(const unifi_disc_info *info, uint8_t **out)
{
	const char *model = info->model ? info->model : "";
	unifi_buf body;
	unifi_buf_init(&body);

	uint8_t be[4], macip[10];
	tlv(&body, 0x01, info->mac, 6);
	memcpy(macip, info->mac, 6);
	memcpy(macip + 6, &info->ip, 4);
	tlv(&body, 0x02, macip, 10);
	be32(be, info->uptime);
	tlv(&body, 0x0A, be, 4);
	if (info->hostname && *info->hostname)
		tlv(&body, 0x0B, info->hostname, (int)strlen(info->hostname));
	tlv(&body, 0x0C, model, (int)strlen(model));
	be32(be, info->seq);
	tlv(&body, 0x12, be, 4);
	tlv(&body, 0x13, info->mac, 6);
	tlv(&body, 0x15, model, (int)strlen(model));
	if (info->version && *info->version)
		tlv(&body, 0x16, info->version, (int)strlen(info->version));
	be32(be, 1);
	tlv(&body, 0x17, be, 4);
	uint8_t ap[2] = { (uint8_t)(info->adopt_port >> 8), (uint8_t)info->adopt_port };
	tlv(&body, 0x1C, ap, 2);

	unifi_buf pkt;
	unifi_buf_init(&pkt);
	uint8_t pre[4] = { 0x02, 0x06, (uint8_t)(body.len >> 8), (uint8_t)body.len };
	unifi_buf_append(&pkt, pre, 4);
	unifi_buf_append(&pkt, body.data, body.len);
	unifi_buf_free(&body);

	long n = (long)pkt.len;
	*out = pkt.data;   /* binary: hand over as-is */
	return n;
}
