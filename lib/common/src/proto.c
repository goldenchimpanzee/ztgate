#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#define htobe64 htonll
#define be64toh ntohll
#else
#include <endian.h>
#include <arpa/inet.h>
#endif

#include "proto.h"

int msg_encode(unsigned char *buf, size_t cap, const struct msg_header *h)
{
	struct msg_header w = *h;

	if (cap < sizeof(w)){
		return -1;
	}

	w.reserved[0] = w.reserved[1] = 0;
	w.session_idx = htonl(h->session_idx);
	memcpy(buf, &w, sizeof(w));

	return (int)sizeof(w);
}

int msg_decode(const unsigned char *buf, size_t len, struct msg_header *h)
{
	if (len < sizeof(*h)){
		return -1;
	}

	memcpy(h, buf, sizeof(*h));
	h->session_idx = ntohl(h->session_idx);

	return (int)sizeof(*h);
}

int data_encode(unsigned char *buf, size_t cap, const struct data_header *d)
{
	uint64_t v = htobe64(d->counter);

	if (cap < sizeof(v)){
		return -1;
	}

	memcpy(buf, &v, sizeof(v));

	return (int)sizeof(v);
}

int data_decode(const unsigned char *buf, size_t len, struct data_header *d)
{
	uint64_t v;

	if (len < sizeof(v)){
		return -1;
	}

	memcpy(&v, buf, sizeof(v));
	d->counter = be64toh(v);

	return (int)sizeof(v);
}

int posture_encode(unsigned char *buf, size_t cap, const struct posture_report *p)
{
	struct posture_report w = *p;

	if (cap < sizeof(w)){
		return -1;
	}

	w.reserved = 0;
	w.os_build = htonl(p->os_build);
	memcpy(buf, &w, sizeof(w));

	return (int)sizeof(w);
}

int posture_decode(const unsigned char *buf, size_t len, struct posture_report *p)
{
	if (len < sizeof(*p)){
		return -1;
	}

	memcpy(p, buf, sizeof(*p));
	p->os_build = ntohl(p->os_build);

	return (int)sizeof(*p);
}

static int prefix_ok(uint32_t addr_be, uint8_t prefix_len)
{
	uint32_t host_bits;

	if (prefix_len > 32) {
		return 0;
	}

	/* 대역의 주소에는 prefix 밖의 비트가 없어야 한다. 10.1.2.3/16 같은 값을 그대로
	 * 받으면 같은 대역이 다른 값으로 두 번 적힐 수 있다. */
	host_bits = prefix_len == 0 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu << (32 - prefix_len));
	if (prefix_len == 32) {
		host_bits = 0;
	}

	return (ntohl(addr_be) & host_bits) == 0;
}

/* DNS 이름으로 받을 글자인가. 소문자, 숫자, -, 점. 빈 이름, 점으로 시작하거나 끝나는 이름,
 * 점이 둘 이어진 이름은 받지 않는다. 클라이언트는 이 이름을 레지스트리(NRPT)와 resolvectl
 * 인자로 그대로 쓰므로 그 밖의 글자가 들어오면 안 된다. */
int net_domain_ok(const char *name)
{
	size_t len = strlen(name);
	size_t i;

	if (len == 0 || len > NET_DOMAIN_MAX || name[0] == '.' || name[len - 1] == '.') {
		return 0;
	}
	for (i = 0; i < len; i++) {
		char ch = name[i];

		if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.')) {
			return 0;
		}
		if (ch == '.' && name[i + 1] == '.') {
			return 0;
		}
	}

	return 1;
}

/* IPv6 대역: prefix 밖의 비트가 없어야 한다 (prefix_ok 와 같은 이유). */
static int prefix6_ok(const uint8_t *addr, uint8_t prefix_len)
{
	int i;

	if (prefix_len > 128) {
		return 0;
	}
	for (i = prefix_len; i < 128; i++) {
		if (addr[i / 8] & (0x80 >> (i % 8))) {
			return 0;
		}
	}

	return 1;
}

static int zero16(const uint8_t *a)
{
	static const uint8_t z[16] = { 0 };

	return memcmp(a, z, 16) == 0;
}

/* IPv6 부분의 값이 맞는가. prefix6_len 0 은 "IPv6 없음" 이고 그때는 나머지도 모두 0 이어야
 * 한다 — 주소 없이 경로만 있는 설정은 클라이언트가 걸 수 없다. */
static int v6_ok(const net_config_t *c)
{
	int i;

	if (c->prefix6_len == 0) {
		return zero16(c->tun_ip6) && c->n_routes6 == 0 && c->n_dns6 == 0;
	}
	if (c->prefix6_len > 128 || zero16(c->tun_ip6) ||
			c->n_routes6 > NET_MAX_ROUTES6 || c->n_dns6 > NET_MAX_DNS) {
		return 0;
	}
	for (i = 0; i < c->n_routes6; i++) {
		if (!prefix6_ok(c->routes6[i].addr, c->routes6[i].prefix_len)) {
			return 0;
		}
	}

	return 1;
}

/* i 번째 도메인을 받을 수 있는가. "." (NET_DOMAIN_ALL) 은 v12 부터, 혼자일 때만. */
static int domain_ok(const net_config_t *c, int i, int version)
{
	if (strcmp(c->domains[i], NET_DOMAIN_ALL) == 0) {
		return version >= PROTOCOL_VERSION_DNS_ALL && c->n_domains == 1;
	}
	return net_domain_ok(c->domains[i]);
}

static int has_v6(const net_config_t *c)
{
	return c->prefix6_len != 0 || !zero16(c->tun_ip6) || c->n_routes6 != 0 || c->n_dns6 != 0;
}

int net_config_encode(unsigned char *buf, size_t cap, const net_config_t *c, int version)
{
	uint16_t mtu = htons(c->mtu);
	const int v6 = version >= PROTOCOL_VERSION_IPV6;
	size_t len = NET_CONFIG_HEAD_LEN + (size_t)c->n_routes * NET_ROUTE_LEN +
		NET_DNS_HEAD_LEN + (size_t)c->n_dns * 4;
	unsigned char *p = buf;
	size_t nl;
	int i;

	if (c->n_routes > NET_MAX_ROUTES || c->prefix_len > 32 ||
			c->n_dns > NET_MAX_DNS || c->n_domains > NET_MAX_DOMAINS) {
		return -1;
	}
	/* IPv6 를 받을 수 없는 버전에 IPv6 값을 주면 조용히 떼지 않고 실패한다. 서버가 그 기기에
	 * 무엇을 내줬다고 믿는지와 기기가 받은 것이 어긋나지 않게 한다. */
	if (v6 ? !v6_ok(c) : has_v6(c)) {
		return -1;
	}
	for (i = 0; i < c->n_domains; i++) {
		if (!domain_ok(c, i, version)) {
			return -1;
		}
		len += 1 + strlen(c->domains[i]);
	}
	if (v6) {
		len += NET_V6_HEAD_LEN + (size_t)c->n_routes6 * NET_ROUTE6_LEN + (size_t)c->n_dns6 * 16;
	}
	if (cap < len) {
		return -1;
	}

	memcpy(p, &c->tun_ip, 4);
	p[4] = c->prefix_len;
	p[5] = c->n_routes;
	memcpy(p + 6, &mtu, 2);
	p += NET_CONFIG_HEAD_LEN;

	for (i = 0; i < c->n_routes; i++) {
		if (!prefix_ok(c->routes[i].addr, c->routes[i].prefix_len)) {
			return -1;
		}
		memcpy(p, &c->routes[i].addr, 4);
		p[4] = c->routes[i].prefix_len;
		p += NET_ROUTE_LEN;
	}

	p[0] = c->n_dns;
	p[1] = c->n_domains;
	p += NET_DNS_HEAD_LEN;
	for (i = 0; i < c->n_dns; i++) {
		memcpy(p, &c->dns[i], 4);
		p += 4;
	}
	for (i = 0; i < c->n_domains; i++) {
		nl = strlen(c->domains[i]);
		p[0] = (unsigned char)nl;
		memcpy(p + 1, c->domains[i], nl);
		p += 1 + nl;
	}

	if (v6) {
		memcpy(p, c->tun_ip6, 16);
		p[16] = c->prefix6_len;
		p[17] = c->n_routes6;
		p[18] = c->n_dns6;
		p += NET_V6_HEAD_LEN;
		for (i = 0; i < c->n_routes6; i++) {
			memcpy(p, c->routes6[i].addr, 16);
			p[16] = c->routes6[i].prefix_len;
			p += NET_ROUTE6_LEN;
		}
		for (i = 0; i < c->n_dns6; i++) {
			memcpy(p, c->dns6[i], 16);
			p += 16;
		}
	}

	return (int)len;
}

int net_config_decode(const unsigned char *buf, size_t len, net_config_t *c, int version)
{
	const unsigned char *p = buf;
	const unsigned char *end;
	uint16_t mtu;
	int i;

	memset(c, 0, sizeof(*c));

	if (len < NET_CONFIG_HEAD_LEN) {
		return -1;
	}

	memcpy(&c->tun_ip, p, 4);
	c->prefix_len = p[4];
	c->n_routes = p[5];
	memcpy(&mtu, p + 6, 2);
	c->mtu = ntohs(mtu);
	p += NET_CONFIG_HEAD_LEN;

	/* 길이는 개수와 정확히 맞아야 한다. 남는 바이트를 못 본 척하면 다음 버전이 뒤에
	 * 덧붙인 것을 이 버전이 조용히 무시하게 된다. */
	if (c->prefix_len > 32 || c->n_routes > NET_MAX_ROUTES ||
			len < NET_CONFIG_HEAD_LEN + (size_t)c->n_routes * NET_ROUTE_LEN + NET_DNS_HEAD_LEN) {
		return -1;
	}
	end = buf + len;

	for (i = 0; i < c->n_routes; i++) {
		memcpy(&c->routes[i].addr, p, 4);
		c->routes[i].prefix_len = p[4];
		if (!prefix_ok(c->routes[i].addr, c->routes[i].prefix_len)) {
			return -1;
		}
		p += NET_ROUTE_LEN;
	}

	c->n_dns = p[0];
	c->n_domains = p[1];
	p += NET_DNS_HEAD_LEN;
	if (c->n_dns > NET_MAX_DNS || c->n_domains > NET_MAX_DOMAINS || (size_t)(end - p) < (size_t)c->n_dns * 4) {
		return -1;
	}
	for (i = 0; i < c->n_dns; i++) {
		memcpy(&c->dns[i], p, 4);
		p += 4;
	}
	for (i = 0; i < c->n_domains; i++) {
		if (p >= end || p[0] == 0 || p[0] > NET_DOMAIN_MAX || (size_t)(end - p - 1) < p[0]) {
			return -1;
		}
		memcpy(c->domains[i], p + 1, p[0]);
		c->domains[i][p[0]] = '\0';
		if (!domain_ok(c, i, version)) {
			return -1;
		}
		p += 1 + p[0];
	}

	if (version >= PROTOCOL_VERSION_IPV6) {
		if ((size_t)(end - p) < NET_V6_HEAD_LEN) {
			return -1;
		}
		memcpy(c->tun_ip6, p, 16);
		c->prefix6_len = p[16];
		c->n_routes6 = p[17];
		c->n_dns6 = p[18];
		p += NET_V6_HEAD_LEN;
		if (c->n_routes6 > NET_MAX_ROUTES6 || c->n_dns6 > NET_MAX_DNS ||
				(size_t)(end - p) < (size_t)c->n_routes6 * NET_ROUTE6_LEN + (size_t)c->n_dns6 * 16) {
			return -1;
		}
		for (i = 0; i < c->n_routes6; i++) {
			memcpy(c->routes6[i].addr, p, 16);
			c->routes6[i].prefix_len = p[16];
			p += NET_ROUTE6_LEN;
		}
		for (i = 0; i < c->n_dns6; i++) {
			memcpy(c->dns6[i], p, 16);
			p += 16;
		}
		if (!v6_ok(c)) {
			return -1;
		}
	}

	return p == end ? 0 : -1;
}

int net_config_equal(const net_config_t *a, const net_config_t *b)
{
	int i;

	if (a->tun_ip != b->tun_ip || a->prefix_len != b->prefix_len ||
			a->mtu != b->mtu || a->n_routes != b->n_routes) {
		return 0;
	}

	for (i = 0; i < a->n_routes; i++) {
		if (a->routes[i].addr != b->routes[i].addr ||
				a->routes[i].prefix_len != b->routes[i].prefix_len) {
			return 0;
		}
	}

	if (memcmp(a->tun_ip6, b->tun_ip6, 16) != 0 || a->prefix6_len != b->prefix6_len ||
			a->n_routes6 != b->n_routes6 || a->n_dns6 != b->n_dns6) {
		return 0;
	}
	for (i = 0; i < a->n_routes6; i++) {
		if (memcmp(a->routes6[i].addr, b->routes6[i].addr, 16) != 0 ||
				a->routes6[i].prefix_len != b->routes6[i].prefix_len) {
			return 0;
		}
	}
	for (i = 0; i < a->n_dns6; i++) {
		if (memcmp(a->dns6[i], b->dns6[i], 16) != 0) {
			return 0;
		}
	}

	return net_dns_equal(a, b);
}

int net_dns_equal(const net_config_t *a, const net_config_t *b)
{
	int i;

	if (a->n_dns != b->n_dns || a->n_domains != b->n_domains || a->n_dns6 != b->n_dns6) {
		return 0;
	}
	for (i = 0; i < a->n_dns; i++) {
		if (a->dns[i] != b->dns[i]) {
			return 0;
		}
	}
	for (i = 0; i < a->n_dns6; i++) {
		if (memcmp(a->dns6[i], b->dns6[i], 16) != 0) {
			return 0;
		}
	}
	for (i = 0; i < a->n_domains; i++) {
		if (strcmp(a->domains[i], b->domains[i]) != 0) {
			return 0;
		}
	}

	return 1;
}

/* ---- selftest ---------------------------------------------------------------- */

static int cst(const char *name, int ok)
{
	printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
	return !ok;
}

/* fd00:1::/64 의 ::3, 경로 fd00:20::/48, DNS fd00:1::53 */
static void v6_sample(net_config_t *c)
{
	memset(c->tun_ip6, 0, 16);
	c->tun_ip6[0] = 0xfd; c->tun_ip6[3] = 1; c->tun_ip6[15] = 3;
	c->prefix6_len = 64;
	c->n_routes6 = 1;
	memset(c->routes6[0].addr, 0, 16);
	c->routes6[0].addr[0] = 0xfd; c->routes6[0].addr[3] = 0x20;
	c->routes6[0].prefix_len = 48;
	c->n_dns6 = 1;
	memset(c->dns6[0], 0, 16);
	c->dns6[0][0] = 0xfd; c->dns6[0][3] = 1; c->dns6[0][15] = 0x53;
}

int rot_encode(unsigned char *buf, size_t cap, const rot_info_t *r)
{
	if (cap < 1 || (r->active && cap < ROT_INFO_MAX_LEN)) {
		return -1;
	}
	buf[0] = r->active ? 1 : 0;
	if (!r->active) {
		return 1;
	}
	memcpy(buf + 1, r->next_pub, ECDH_PUB_LEN);
	memcpy(buf + 1 + ECDH_PUB_LEN, r->recorded, 32);
	return ROT_INFO_MAX_LEN;
}

int rot_decode(const unsigned char *buf, size_t len, rot_info_t *r)
{
	memset(r, 0, sizeof(*r));
	if (len < 1 || buf[0] > 1) {
		return -1;
	}
	if (buf[0] == 0) {
		return 1;
	}
	if (len < ROT_INFO_MAX_LEN) {
		return -1;
	}
	r->active = 1;
	memcpy(r->next_pub, buf + 1, ECDH_PUB_LEN);
	memcpy(r->recorded, buf + 1 + ECDH_PUB_LEN, 32);
	return ROT_INFO_MAX_LEN;
}

int net_config_selftest(void)
{
	unsigned char b[NET_CONFIG_MAX_LEN];
	net_config_t c, d;
	int failed = 0, n10, n11, n, i;

	memset(&c, 0, sizeof(c));
	c.tun_ip = htonl(0x0a000003);
	c.prefix_len = 24;
	c.mtu = 1400;
	c.n_routes = 1;
	c.routes[0].addr = htonl(0x0a140000);
	c.routes[0].prefix_len = 16;

	n10 = net_config_encode(b, sizeof(b), &c, 10);
	failed |= cst("cfg: v10 encode", n10 == NET_CONFIG_HEAD_LEN + NET_ROUTE_LEN + NET_DNS_HEAD_LEN);
	failed |= cst("cfg: v10 decode", net_config_decode(b, (size_t)n10, &d, 10) == 0 && net_config_equal(&c, &d));
	failed |= cst("cfg: v10 shape read as v11", net_config_decode(b, (size_t)n10, &d, 11) == -1);

	n11 = net_config_encode(b, sizeof(b), &c, 11);
	failed |= cst("cfg: v11 without ipv6", n11 == n10 + NET_V6_HEAD_LEN);
	failed |= cst("cfg: v11 decode, no ipv6", net_config_decode(b, (size_t)n11, &d, 11) == 0 &&
			net_config_equal(&c, &d) && d.prefix6_len == 0);
	failed |= cst("cfg: v11 shape read as v10", net_config_decode(b, (size_t)n11, &d, 10) == -1);

	v6_sample(&c);
	failed |= cst("cfg: ipv6 to a v10 session", net_config_encode(b, sizeof(b), &c, 10) == -1);
	n = net_config_encode(b, sizeof(b), &c, 11);
	failed |= cst("cfg: v11 with ipv6", n == n11 + NET_ROUTE6_LEN + 16);
	failed |= cst("cfg: v11 round trip", net_config_decode(b, (size_t)n, &d, 11) == 0 && net_config_equal(&c, &d));
	failed |= cst("cfg: trailing byte", net_config_decode(b, (size_t)n + 1, &d, 11) == -1);
	failed |= cst("cfg: one byte short", net_config_decode(b, (size_t)n - 1, &d, 11) == -1);

	d = c;
	d.routes6[0].addr[15] = 1;	/* fd00:20::1/48 */
	failed |= cst("cfg: ipv6 route host bits", net_config_encode(b, sizeof(b), &d, 11) == -1);
	d = c;
	d.prefix6_len = 0;	/* 주소와 경로는 있는데 "없음" */
	failed |= cst("cfg: ipv6 off but values", net_config_encode(b, sizeof(b), &d, 11) == -1);
	d = c;
	d.prefix6_len = 129;
	failed |= cst("cfg: ipv6 prefix > 128", net_config_encode(b, sizeof(b), &d, 11) == -1);

	/* 경로 한도: 16개는 되고, 개수 바이트를 17로 고친 것은 읽지 않는다. 가장 큰 설정이
	 * 정한 크기 안에 든다. */
	d = c;
	d.n_routes6 = NET_MAX_ROUTES6;
	for (i = 0; i < NET_MAX_ROUTES6; i++) {
		memset(d.routes6[i].addr, 0, 16);
		d.routes6[i].addr[0] = 0xfd;
		d.routes6[i].addr[1] = (uint8_t)i;
		d.routes6[i].prefix_len = 16;
	}
	n = net_config_encode(b, sizeof(b), &d, 11);
	failed |= cst("cfg: 16 ipv6 routes", n > 0 && net_config_decode(b, (size_t)n, &c, 11) == 0 &&
			net_config_equal(&c, &d));
	b[n - NET_MAX_ROUTES6 * NET_ROUTE6_LEN - 16 - 2] = NET_MAX_ROUTES6 + 1;
	failed |= cst("cfg: 17 ipv6 routes", net_config_decode(b, (size_t)n, &c, 11) == -1);
	d.n_routes6 = NET_MAX_ROUTES6 + 1;
	failed |= cst("cfg: encode 17 ipv6 routes", net_config_encode(b, sizeof(b), &d, 11) == -1);

	{
		rot_info_t r, s;

		memset(&r, 0, sizeof(r));
		failed |= cst("rot: off is one byte", rot_encode(b, sizeof(b), &r) == 1 && b[0] == 0 &&
				rot_decode(b, 5, &s) == 1 && !s.active);
		r.active = 1;
		memset(r.next_pub, 0x11, sizeof(r.next_pub));
		memset(r.recorded, 0x22, sizeof(r.recorded));
		failed |= cst("rot: on round trip", rot_encode(b, sizeof(b), &r) == ROT_INFO_MAX_LEN &&
				rot_decode(b, ROT_INFO_MAX_LEN, &s) == ROT_INFO_MAX_LEN && memcmp(&r, &s, sizeof(r)) == 0);
		failed |= cst("rot: short", rot_decode(b, ROT_INFO_MAX_LEN - 1, &s) == -1);
		b[0] = 2;
		failed |= cst("rot: unknown flag", rot_decode(b, ROT_INFO_MAX_LEN, &s) == -1);
		failed |= cst("rot: no room", rot_encode(b, ROT_INFO_MAX_LEN - 1, &r) == -1);
	}

	/* 모든 이름 ("."): v12 부터, 혼자일 때만. */
	memset(&c, 0, sizeof(c));
	c.tun_ip = htonl(0x0a000003);
	c.prefix_len = 24;
	c.mtu = 1400;
	c.n_dns = 1;
	c.dns[0] = htonl(0x0a000035);
	c.n_domains = 1;
	strcpy(c.domains[0], NET_DOMAIN_ALL);
	n = net_config_encode(b, sizeof(b), &c, 12);
	failed |= cst("cfg: all names, v12 round trip", n > 0 && net_config_decode(b, (size_t)n, &d, 12) == 0 &&
			net_config_equal(&c, &d));
	failed |= cst("cfg: all names to a v11 session", net_config_encode(b, sizeof(b), &c, 11) == -1);
	n = net_config_encode(b, sizeof(b), &c, 12);
	failed |= cst("cfg: all names read as v11", net_config_decode(b, (size_t)n, &d, 11) == -1);
	c.n_domains = 2;
	strcpy(c.domains[1], "corp.example");
	failed |= cst("cfg: all names with another", net_config_encode(b, sizeof(b), &c, 12) == -1);
	strcpy(c.domains[0], "corp.example");
	strcpy(c.domains[1], NET_DOMAIN_ALL);
	failed |= cst("cfg: all names second", net_config_encode(b, sizeof(b), &c, 12) == -1);

	return failed;
}
