/* Minimal test harness: CHECK records a failure (works under -DNDEBUG, unlike
 * assert), TEST_DONE reports and returns the process exit code. */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>

static int test_fails = 0;

#define CHECK(x) do { \
	if (!(x)) { \
		fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); \
		test_fails++; \
	} \
} while (0)

#define TEST_DONE(name) do { \
	if (test_fails) { \
		fprintf(stderr, "%s: %d failure(s)\n", (name), test_fails); \
		return 1; \
	} \
	printf("%s: OK\n", (name)); \
	return 0; \
} while (0)

#endif /* TEST_UTIL_H */
