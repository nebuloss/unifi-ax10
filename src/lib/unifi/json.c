#include "unifi/json.h"
#include "unifi/buf.h"

#include <stdio.h>
#include <string.h>

char *unifi_json_string(const char *json, const char *key)
{
	char pat[128];
	snprintf(pat, sizeof pat, "\"%s\"", key);

	/* Find the *key* "<key>": and skip matches where the same quoted token
	 * appears as a value (e.g. "_type":"cmd" when searching for "cmd"), which
	 * are not followed by a colon. Controller key order is not guaranteed, so a
	 * naive first-match would miss the real key. */
	const char *p = json;
	for (;;) {
		p = strstr(p, pat);
		if (!p)
			return NULL;
		const char *q = p + strlen(pat);
		while (*q == ' ' || *q == '\t')
			q++;
		if (*q == ':') {
			p = q + 1;
			break;
		}
		p += strlen(pat);   /* a value that looks like the key; keep looking */
	}

	while (*p == ' ' || *p == '\t')
		p++;
	if (*p != '"')
		return NULL;
	p++;

	unifi_buf out;
	unifi_buf_init(&out);
	while (*p && *p != '"') {
		char c = *p++;
		if (c == '\\' && *p) {
			char e = *p++;
			switch (e) {
			case 'n': c = '\n'; break;
			case 't': c = '\t'; break;
			case 'r': c = '\r'; break;
			case '"': c = '"';  break;
			case '\\': c = '\\'; break;
			case '/': c = '/';  break;
			case 'u': {
				unsigned v = 0;
				for (int i = 0; i < 4 && *p; i++) {
					char h = *p++;
					v <<= 4;
					v |= (h >= '0' && h <= '9') ? (unsigned)(h - '0')
					                            : (unsigned)((h | 32) - 'a' + 10);
				}
				c = (char)v;
				break;
			}
			default: c = e; break;
			}
		}
		unifi_buf_putc(&out, c);
	}
	return unifi_buf_steal(&out);
}
