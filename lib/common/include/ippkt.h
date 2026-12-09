#ifndef IPPKT_H
#define IPPKT_H

/* 터널 안 패킷의 주소와 머리를 IPv4 와 IPv6 가 같은 모양으로 읽는다 (docs/design/ipv6-tunnel-plan.md 의
 * 1단계). 지금의 서버와 클라이언트는 아직 IPv4 의 고정 위치(proto.h 의 IP_SRC_OFF 등)를 쓴다. 이 파일은
 * 그것을 갈아 끼울 바탕이다.
 *
 * IPv6 는 고정 머리(40바이트) 뒤에 확장 헤더가 사슬로 올 수 있다. ip_parse 는 hop-by-hop(0), routing(43),
 * fragment(44), destination options(60), AH(51)를 따라가 상위 프로토콜과 그 머리의 위치를 찾는다.
 * ESP(50)는 그 뒤가 암호문이라 거기서 멈추고 proto 를 50 으로 둔다. 사슬을 IPPKT_EXT_MAX 개 안에 다
 * 따라가지 못하거나 패킷 안에서 끝나지 않으면 complete 가 0 이다 — ACL 은 그런 패킷을 포트 규칙에
 * 맞추지 말고 버려야 한다 (뒤에 숨긴 포트로 규칙을 피하는 것을 막는다).
 *
 * 조각: 첫 조각이 아닌 것(later_frag)은 상위 머리가 없다. 첫 조각은 상위 머리가 있을 때만 포트를 준다
 * (RFC 7112 이전에는 첫 조각에 상위 머리가 없을 수 있다). */

#include <stddef.h>
#include <stdint.h>

#define IPPKT_V4_HDR	20
#define IPPKT_V6_HDR	40
#define IPPKT_EXT_MAX	8	/* 따라가는 확장 헤더 수 */
#define IPPKT_ADDR_STRLEN 46	/* INET6_ADDRSTRLEN 과 같다 */

#define IPPROTO_NUM_ICMP	1
#define IPPROTO_NUM_TCP		6
#define IPPROTO_NUM_UDP		17
#define IPPROTO_NUM_ESP		50
#define IPPROTO_NUM_ICMPV6	58

typedef struct ip_addr {
	uint8_t family;		/* 4 또는 6. 0 은 비어 있다 */
	uint8_t a[16];		/* 네트워크 바이트 순서. IPv4 는 앞 4바이트 */
} ip_addr_t;

typedef struct ip_pkt {
	uint8_t version;	/* 4 / 6 */
	ip_addr_t src, dst;
	uint8_t proto;		/* 상위 프로토콜 (IPv6 는 확장 헤더를 지난 뒤의 것) */
	int complete;		/* 확장 헤더 사슬을 끝까지 따라갔다. IPv4 는 늘 1 */
	int frag;		/* 조각이다 (첫 조각 포함) */
	int later_frag;		/* 첫 조각이 아니다 — 상위 머리가 없다 */
	int l4_off;		/* 상위 머리의 위치. 없으면 -1 */
	int has_ports;		/* TCP / UDP 이고 포트까지 패킷 안에 있다 */
	uint16_t sport, dport;	/* 호스트 바이트 순서 */
	int has_icmp;		/* ICMP / ICMPv6 이고 type, code 가 패킷 안에 있다 */
	uint8_t icmp_type, icmp_code;
} ip_pkt_t;

/* buf 의 len 바이트를 읽는다. 0 이면 p 를 채웠다, -1 이면 IP 패킷으로 읽을 수 없다 (버전, 짧음, 머리 길이,
 * 전체 길이 칸이 len 보다 큼). 확장 헤더를 다 따라가지 못한 것은 -1 이 아니라 complete = 0 이다. */
int ip_parse(const uint8_t *buf, size_t len, ip_pkt_t *p);

/* a 가 net/prefix_len 안인가. 주소족이 다르면 0. prefix_len 이 주소 길이(32 / 128)보다 크면 0. */
int ip_prefix_match(const ip_addr_t *a, const ip_addr_t *net, unsigned prefix_len);

/* 두 주소가 같은가 (주소족과 바이트). */
int ip_addr_equal(const ip_addr_t *a, const ip_addr_t *b);

/* "10.0.0.1" 이나 "fd00::1" 을 읽는다. 0 / -1. */
int ip_addr_parse(const char *s, ip_addr_t *out);

/* 글로. out 은 IPPKT_ADDR_STRLEN 이상. 늘 out 을 돌려준다 (읽을 수 없으면 "?"). */
const char *ip_addr_str(const ip_addr_t *a, char *out);

/* 고정 패킷으로 ip_parse 와 접두어 비교를 본다. 실패한 수. */
int ip_selftest(void);

#endif
