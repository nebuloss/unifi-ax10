#include "unifi/syscfg.h"
#include "test_util.h"

#include <string.h>

int main(void)
{
	const char *text =
		"a.0.x=1\n"
		"a.1.x=2\n"
		"a.10.x=3\n"
		"# a comment line\n"
		"b=hi\n"
		"  c = spaced value \n"
		"a.1.y=dup-index\n";

	unifi_cfg c;
	unifi_cfg_parse(text, &c);

	CHECK(unifi_cfg_get(&c, "b") && strcmp(unifi_cfg_get(&c, "b"), "hi") == 0);
	CHECK(unifi_cfg_get(&c, "c") && strcmp(unifi_cfg_get(&c, "c"), "spaced value") == 0);
	CHECK(unifi_cfg_get(&c, "missing") == NULL);
	CHECK(unifi_cfg_getf(&c, "a.%d.x", 10) && strcmp(unifi_cfg_getf(&c, "a.%d.x", 10), "3") == 0);

	int idx[8];
	int n = unifi_cfg_indices(&c, "a", idx, 8);
	CHECK(n == 3);               /* 0, 1, 10 - unique */
	CHECK(idx[0] == 0 && idx[1] == 1 && idx[2] == 10);  /* sorted numerically */

	CHECK(unifi_cfg_indices(&c, "nope", idx, 8) == 0);

	unifi_cfg_free(&c);
	TEST_DONE("test_syscfg");
}
