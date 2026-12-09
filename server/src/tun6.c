#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "tun6.h"

static uint8_t prefix[16];
static int enabled;

int tun6_set_prefix(const char *text)
{
	char buf[64];
	const char *slash = strchr(text, '/');
	uint8_t a[16];
	size_t len;
	int i;

	if (slash == NULL || strcmp(slash, "/64") != 0) {
		return -1;
	}
	len = (size_t)(slash - text);
	if (len == 0 || len >= sizeof(buf)) {
		return -1;
	}
	memcpy(buf, text, len);
	buf[len] = '\0';
	if (inet_pton(AF_INET6, buf, a) != 1) {
		return -1;
	}

	/* ULA(fc00::/7)만 받는다. 전역 주소를 쓰려면 그 대역을 서버로 보내는 경로가 밖에 있어야
	 * 하고, 기기 주소가 IPv4 터널 주소를 그대로 드러낸다. 뒤 64비트는 기기 주소의 자리다. */
	if ((a[0] & 0xfe) != 0xfc) {
		return -1;
	}
	for (i = 8; i < 16; i++) {
		if (a[i] != 0) {
			return -1;
		}
	}

	memcpy(prefix, a, sizeof(prefix));
	enabled = 1;

	return 0;
}

int tun6_enabled(void)
{
	return enabled;
}

void tun6_addr_of(struct in_addr v4, uint8_t out[16])
{
	memset(out, 0, 16);
	if (!enabled) {
		return;
	}
	memcpy(out, prefix, 8);
	memcpy(out + 12, &v4.s_addr, 4);
}

int tun6_v4_of(const uint8_t a[16], struct in_addr *v4)
{
	static const uint8_t zero[4] = { 0 };

	if (!enabled || memcmp(a, prefix, 8) != 0 || memcmp(a + 8, zero, 4) != 0) {
		return 0;
	}
	memcpy(&v4->s_addr, a + 12, 4);

	return 1;
}

const char *tun6_prefix_str(char *out)
{
	char a[INET6_ADDRSTRLEN];

	if (!enabled || inet_ntop(AF_INET6, prefix, a, sizeof(a)) == NULL) {
		strcpy(out, "-");
		return out;
	}
	snprintf(out, 64, "%s/64", a);

	return out;
}
