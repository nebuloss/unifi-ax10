#include "unifi/json.h"
#include "unifi/buf.h"

#include <stdio.h>
#include <string.h>

char *unifi_json_string(const char *json, const char *key)
{
	char pat[128];
	snprintf(pat, sizeof pat, "\"%s\"", key);
	const char *p = strstr(json, pat);
	if (!p)
		return NULL;
	p += strlen(pat);

	while (*p == ' ' || *p == '\t')
		p++;
	if (*p != ':')
		return NULL;
	p++;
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
