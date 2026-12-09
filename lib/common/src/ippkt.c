#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#include "ippkt.h"

#define EXT_HOP		0
#define EXT_ROUTING	43
#define EXT_FRAGMENT	44
#define EXT_AH		51
#define EXT_DSTOPTS	60
#define EXT_NONE	59

static uint16_t be16(const uint8_t *b)
{
	return (uint16_t)(b[0] << 8 | b[1]);
}

/* 상위 머리에서 포트나 ICMP type 을 읽는다. */
static void upper(const uint8_t *buf, size_t len, ip_pkt_t *p)
{
	size_t off = (size_t)p->l4_off;

	if ((p->proto == IPPROTO_NUM_TCP || p->proto == IPPROTO_NUM_UDP) && off + 4 <= len) {
		p->has_ports = 1;
		p->sport = be16(buf + off);
		p->dport = be16(buf + off + 2);
	} else if ((p->proto == IPPROTO_NUM_ICMP || p->proto == IPPROTO_NUM_ICMPV6) && off + 2 <= len) {
		p->has_icmp = 1;
		p->icmp_type = buf[off];
		p->icmp_code = buf[off + 1];
	}
}

static int parse4(const uint8_t *buf, size_t len, ip_pkt_t *p)
{
	size_t ihl, total;
	unsigned frag_off, more;

	if (len < IPPKT_V4_HDR) {
		return -1;
	}
	ihl = (size_t)(buf[0] & 0x0F) * 4;
	total = be16(buf + 2);
	if (ihl < IPPKT_V4_HDR || ihl > len || total < ihl || total > len) {
		return -1;
	}
	p->src.family = p->dst.family = 4;
	memcpy(p->src.a, buf + 12, 4);
	memcpy(p->dst.a, buf + 16, 4);
	p->proto = buf[9];
	p->complete = 1;

	frag_off = (unsigned)((buf[6] & 0x1F) << 8 | buf[7]);
	more = buf[6] & 0x20;
	p->frag = frag_off != 0 || more;
	p->later_frag = frag_off != 0;
	if (!p->later_frag) {
		p->l4_off = (int)ihl;
		upper(buf, total, p);
	}
	return 0;
}

static int parse6(const uint8_t *buf, size_t len, ip_pkt_t *p)
{
	size_t total, off = IPPKT_V6_HDR, ext_len;
	uint8_t nh;
	int i;

	if (len < IPPKT_V6_HDR) {
		return -1;
	}
	total = IPPKT_V6_HDR + be16(buf + 4);
	if (total > len) {
		return -1;
	}
	p->src.family = p->dst.family = 6;
	memcpy(p->src.a, buf + 8, 16);
	memcpy(p->dst.a, buf + 24, 16);
	nh = buf[6];

	for (i = 0; i <= IPPKT_EXT_MAX; i++) {
		switch (nh) {
		case EXT_HOP:
		case EXT_ROUTING:
		case EXT_DSTOPTS:
			if (i == IPPKT_EXT_MAX || off + 2 > total) {
				goto incomplete;
			}
			ext_len = ((size_t)buf[off + 1] + 1) * 8;
			break;
		case EXT_AH:
			if (i == IPPKT_EXT_MAX || off + 2 > total) {
				goto incomplete;
			}
			ext_len = ((size_t)buf[off + 1] + 2) * 4;
			break;
		case EXT_FRAGMENT:
			if (i == IPPKT_EXT_MAX || off + 8 > total) {
				goto incomplete;
			}
			p->frag = 1;
			if ((be16(buf + off + 2) & 0xFFF8) != 0) {
				/* 뒷조각: 상위 머리가 없다. 그 뒤의 사슬은 앞 조각에 있으므로 여기서 끝난 것으로 본다. */
				p->later_frag = 1;
				p->proto = buf[off];
				p->complete = 1;
				return 0;
			}
			ext_len = 8;
			break;
		default:
			/* 상위 프로토콜이다 (ESP, 다음 머리 없음(59), 모르는 번호 포함). */
			p->proto = nh;
			p->complete = 1;
			if (nh != EXT_NONE && nh != IPPROTO_NUM_ESP) {
				p->l4_off = (int)off;
				upper(buf, total, p);
			}
			return 0;
		}
		if (off + ext_len > total) {
			goto incomplete;
		}
		nh = buf[off];
		off += ext_len;
	}

incomplete:
	p->proto = nh;
	p->complete = 0;
	return 0;
}

int ip_parse(const uint8_t *buf, size_t len, ip_pkt_t *p)
{
	memset(p, 0, sizeof(*p));
	p->l4_off = -1;
	if (len < 1) {
		return -1;
	}
	p->version = buf[0] >> 4;
	if (p->version == 4) {
		return parse4(buf, len, p);
	}
	if (p->version == 6) {
		return parse6(buf, len, p);
	}
	return -1;
}

int ip_prefix_match(const ip_addr_t *a, const ip_addr_t *net, unsigned prefix_len)
{
	unsigned bits = a->family == 4 ? 32 : 128, whole, rest;

	if (a->family != net->family || (a->family != 4 && a->family != 6) || prefix_len > bits) {
		return 0;
	}
	whole = prefix_len / 8;
	rest = prefix_len % 8;
	if (memcmp(a->a, net->a, whole) != 0) {
		return 0;
	}
	if (rest != 0) {
		uint8_t mask = (uint8_t)(0xFF << (8 - rest));

		return (a->a[whole] & mask) == (net->a[whole] & mask);
	}
	return 1;
}

int ip_addr_equal(const ip_addr_t *a, const ip_addr_t *b)
{
	return a->family == b->family && memcmp(a->a, b->a, a->family == 4 ? 4 : 16) == 0;
}

int ip_addr_parse(const char *s, ip_addr_t *out)
{
	memset(out, 0, sizeof(*out));
	if (inet_pton(AF_INET, s, out->a) == 1) {
		out->family = 4;
		return 0;
	}
	if (inet_pton(AF_INET6, s, out->a) == 1) {
		out->family = 6;
		return 0;
	}
	return -1;
}

const char *ip_addr_str(const ip_addr_t *a, char *out)
{
	if ((a->family != 4 && a->family != 6) ||
			inet_ntop(a->family == 4 ? AF_INET : AF_INET6, a->a, out, IPPKT_ADDR_STRLEN) == NULL) {
		strcpy(out, "?");
	}
	return out;
}

/* ---- selftest ---------------------------------------------------------------- */

static int st(const char *name, int ok)
{
	printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
	return !ok;
}

/* IPv6 머리 40바이트: payload 길이와 next header 만 채운다. 출발지 fd00::1, 목적지 fd00::2. */
static size_t v6_head(uint8_t *b, size_t payload, uint8_t nh)
{
	memset(b, 0, IPPKT_V6_HDR);
	b[0] = 0x60;
	b[4] = (uint8_t)(payload >> 8);
	b[5] = (uint8_t)payload;
	b[6] = nh;
	b[7] = 64;
	b[8] = 0xfd;
	b[23] = 1;
	b[24] = 0xfd;
	b[39] = 2;
	return IPPKT_V6_HDR;
}

int ip_selftest(void)
{
	uint8_t b[256];
	ip_pkt_t p;
	ip_addr_t a, n;
	char s[IPPKT_ADDR_STRLEN];
	size_t o;
	int failed = 0, i;

	/* IPv4 TCP 10.0.0.3:40000 -> 10.10.0.5:443 */
	memset(b, 0, sizeof(b));
	b[0] = 0x45; b[3] = 40; b[9] = 6;
	b[12] = 10; b[15] = 3; b[16] = 10; b[17] = 10; b[19] = 5;
	b[20] = 0x9c; b[21] = 0x40; b[22] = 0x01; b[23] = 0xbb;
	failed |= st("ip: v4 tcp", ip_parse(b, 40, &p) == 0 && p.version == 4 && p.proto == 6 &&
			p.has_ports && p.sport == 40000 && p.dport == 443 && p.complete && !p.frag);
	failed |= st("ip: v4 addresses", strcmp(ip_addr_str(&p.dst, s), "10.10.0.5") == 0);
	b[6] = 0x00; b[7] = 0x10;	/* 조각 위치 16 */
	failed |= st("ip: v4 later fragment", ip_parse(b, 40, &p) == 0 && p.later_frag && !p.has_ports && p.l4_off < 0);
	b[7] = 0;
	b[3] = 60;	/* 전체 길이가 받은 것보다 길다 */
	failed |= st("ip: v4 total length > packet", ip_parse(b, 40, &p) == -1);
	b[3] = 40;
	b[0] = 0x44;	/* 머리 16바이트 */
	failed |= st("ip: v4 short header", ip_parse(b, 40, &p) == -1);

	/* IPv6 UDP 바로: fd00::1:5353 -> fd00::2:53 */
	o = v6_head(b, 8, 17);
	b[o] = 0x14; b[o + 1] = 0xe9; b[o + 2] = 0; b[o + 3] = 53;
	failed |= st("ip: v6 udp", ip_parse(b, o + 8, &p) == 0 && p.version == 6 && p.proto == 17 &&
			p.has_ports && p.sport == 5353 && p.dport == 53 && p.complete && p.l4_off == 40);
	failed |= st("ip: v6 addresses", strcmp(ip_addr_str(&p.src, s), "fd00::1") == 0);

	/* hop-by-hop(8) -> dstopts(16) -> tcp */
	o = v6_head(b, 8 + 16 + 20, EXT_HOP);
	memset(b + o, 0, 8 + 16 + 20);
	b[o] = EXT_DSTOPTS; b[o + 1] = 0;
	b[o + 8] = 6; b[o + 9] = 1;
	b[o + 24] = 0x30; b[o + 25] = 0x39; b[o + 26] = 0; b[o + 27] = 22;
	failed |= st("ip: v6 extension chain", ip_parse(b, o + 44, &p) == 0 && p.proto == 6 && p.complete &&
			p.l4_off == 64 && p.dport == 22);

	/* 첫 조각: fragment(offset 0, M) -> icmpv6 echo request */
	o = v6_head(b, 8 + 8, EXT_FRAGMENT);
	memset(b + o, 0, 16);
	b[o] = 58; b[o + 3] = 1;
	b[o + 8] = 128;
	failed |= st("ip: v6 first fragment", ip_parse(b, o + 16, &p) == 0 && p.frag && !p.later_frag &&
			p.proto == 58 && p.has_icmp && p.icmp_type == 128);

	/* 뒷조각: offset 8 */
	b[o + 2] = 0; b[o + 3] = 8;
	failed |= st("ip: v6 later fragment", ip_parse(b, o + 16, &p) == 0 && p.later_frag && p.l4_off < 0 &&
			!p.has_icmp && p.proto == 58);

	/* 사슬이 패킷 밖으로: dstopts 의 길이가 남은 것보다 길다 */
	o = v6_head(b, 8, EXT_DSTOPTS);
	b[o] = 6; b[o + 1] = 5;
	failed |= st("ip: v6 chain past the end", ip_parse(b, o + 8, &p) == 0 && !p.complete && !p.has_ports);

	/* 사슬이 너무 길다: dstopts 9개 */
	o = v6_head(b, 8 * (IPPKT_EXT_MAX + 1) + 8, EXT_DSTOPTS);
	for (i = 0; i <= IPPKT_EXT_MAX; i++) {
		b[o + 8 * i] = i == IPPKT_EXT_MAX ? 17 : EXT_DSTOPTS;
		b[o + 8 * i + 1] = 0;
	}
	failed |= st("ip: v6 chain too long", ip_parse(b, o + 8 * (IPPKT_EXT_MAX + 1) + 8, &p) == 0 && !p.complete);

	/* ESP 에서 멈춘다 */
	o = v6_head(b, 16, IPPROTO_NUM_ESP);
	failed |= st("ip: v6 esp stops", ip_parse(b, o + 16, &p) == 0 && p.complete && p.proto == 50 && p.l4_off < 0);

	/* payload 길이가 받은 것보다 길다 */
	o = v6_head(b, 100, 17);
	failed |= st("ip: v6 payload > packet", ip_parse(b, o + 8, &p) == -1);
	failed |= st("ip: version 5", (b[0] = 0x50, ip_parse(b, 60, &p) == -1));

	/* 접두어 */
	ip_addr_parse("fd00:1234::7", &a);
	ip_addr_parse("fd00:1200::", &n);
	failed |= st("ip: v6 prefix /24 matches", ip_prefix_match(&a, &n, 24));
	failed |= st("ip: v6 prefix /32 does not", !ip_prefix_match(&a, &n, 32));
	ip_addr_parse("10.10.0.5", &a);
	ip_addr_parse("10.10.0.0", &n);
	failed |= st("ip: v4 prefix /16", ip_prefix_match(&a, &n, 16) && !ip_prefix_match(&a, &n, 33));
	ip_addr_parse("::ffff:10.10.0.5", &n);
	failed |= st("ip: families do not mix", !ip_prefix_match(&a, &n, 0) && !ip_addr_equal(&a, &n));
	failed |= st("ip: bad address", ip_addr_parse("10.0.0", &a) == -1 && ip_addr_parse("fd00:::1", &a) == -1);

	return failed;
}
