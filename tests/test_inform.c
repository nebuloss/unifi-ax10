#include "unifi/inform.h"
#include "unifi/crypto.h"
#include "test_util.h"

#include <string.h>
#include <stdlib.h>

int main(void)
{
	uint8_t key[UNIFI_KEY_LEN];
	unifi_default_key(key);
	uint8_t mac[6] = {0x9c, 0x53, 0x22, 0x01, 0x02, 0x03};
	const char *msg = "{\"_type\":\"inform\",\"n\":123,\"s\":\"hello\"}";

	for (int gcm = 0; gcm <= 1; gcm++) {
		uint8_t *frame = NULL;
		long fl = unifi_inform_encode(mac, (const uint8_t *)msg, strlen(msg), key, gcm, &frame);
		CHECK(fl > UNIFI_INFORM_HDR_LEN);
		/* header carries the device MAC and the magic */
		CHECK(frame[0] == 0x54 && frame[1] == 0x4E && frame[2] == 0x42 && frame[3] == 0x55);
		CHECK(memcmp(frame + 8, mac, 6) == 0);

		uint8_t *pt = NULL;
		long pl = unifi_inform_decode(frame, (size_t)fl, key, &pt);
		CHECK(pl == (long)strlen(msg));
		CHECK(pt && memcmp(pt, msg, (size_t)pl) == 0);
		free(pt);

		/* wrong key must fail (GCM tag / CBC padding) */
		uint8_t wrong[UNIFI_KEY_LEN];
		memcpy(wrong, key, UNIFI_KEY_LEN);
		wrong[0] ^= 0xff;
		uint8_t *bad = NULL;
		long br = unifi_inform_decode(frame, (size_t)fl, wrong, &bad);
		if (gcm)
			CHECK(br < 0);   /* GCM authenticates - always rejected */
		if (br >= 0)
			free(bad);
		free(frame);
	}

	/* bad magic is rejected */
	uint8_t junk[64] = {0};
	uint8_t *o = NULL;
	CHECK(unifi_inform_decode(junk, sizeof junk, key, &o) < 0);

	TEST_DONE("test_inform");
}
