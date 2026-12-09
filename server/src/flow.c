#include <pthread.h>
#include <string.h>
#include <time.h>

#include "common.h"
#include "proto.h"
#include "ippkt.h"
#include "flow.h"

/* 흐름 하나. 클라이언트 쪽(c)과 상대 쪽(r)으로 적는다. ICMP echo 는 id 를 두 포트 자리에 둔다.
 * 주소는 IPv4 면 앞 4바이트만 쓰고 나머지는 0 이다. */
typedef struct flow {
	uint8_t c_ip[16], r_ip[16];
	uint16_t c_port, r_port;
	uint8_t proto;
	uint8_t family;		/* 4 / 6 */
	uint8_t used;
	uint8_t state;		/* TCP 의 상태 (TS_*). 다른 프로토콜은 0 */
	time_t seen;		/* CLOCK_MONOTONIC 초 */
} flow_t;

/* TCP 의 상태 (flow.h). */
#define TS_SYN_SENT	1
#define TS_ESTABLISHED	2
#define TS_CLOSING	3

#define TCP_FIN		0x01
#define TCP_SYN		0x02
#define TCP_RST		0x04
#define TCP_ACK		0x10
#define TCP_NOFLAGS	(-1)	/* 플래그를 읽을 수 없다 (ICMP 오류에 담긴 앞부분) */

/* 버킷 하나에 자리 넷. 해시가 같은 흐름이 다섯째로 오면 넷 중 가장 오래된 것을 지운다. */
#define WAYS		4
#define BUCKETS		(FLOW_MAX / WAYS)
#define STRIPES		64

_Static_assert((BUCKETS & (BUCKETS - 1)) == 0, "BUCKETS must be a power of two");

static flow_t table[BUCKETS][WAYS];
static pthread_mutex_t stripe[STRIPES];
static int enabled;
static int count;

#define SYN_SENT_TTL	60
#define ESTABLISHED_TTL	7800
#define CLOSING_TTL	120
#define UDP_TTL		60
#define ICMP_TTL	30

static time_t ttl(const flow_t *f)
{
	if (f->proto == IPPROTO_NUM_TCP) {
		return f->state == TS_ESTABLISHED ? ESTABLISHED_TTL : f->state == TS_CLOSING ? CLOSING_TTL : SYN_SENT_TTL;
	}
	return f->proto == IPPROTO_NUM_UDP ? UDP_TTL : ICMP_TTL;
}

void flow_enable(void)
{
	int i;

	for (i = 0; i < STRIPES; i++) {
		pthread_mutex_init(&stripe[i], NULL);
	}
	enabled = 1;
}

int flow_enabled(void)
{
	return enabled;
}

int flow_count(void)
{
	return __atomic_load_n(&count, __ATOMIC_RELAXED);
}

/* 패킷의 흐름 열쇠. src_is_client 면 출발지가 클라이언트 쪽이다. 열쇠를 뽑을 수 없으면 0: 읽을 수
 * 없다, IPv6 확장 헤더를 끝까지 따라가지 못했다, 조각이다(첫 조각도 — 뒷조각과 짝을 지을 수 없다),
 * 포트가 패킷 안에 없다, echo 가 아닌 ICMP 다. TCP 면 flags 에 플래그를, 읽을 수 없으면 TCP_NOFLAGS 를. */
static int key(const uint8_t *ip, int len, int src_is_client, flow_t *k, int *flags)
{
	uint16_t sp = 0, dp = 0;
	ip_pkt_t p;

	*flags = TCP_NOFLAGS;
	if (len <= 0 || ip_parse(ip, (size_t)len, &p) < 0 || !p.complete || p.frag) {
		return 0;
	}

	if (p.proto == IPPROTO_NUM_TCP || p.proto == IPPROTO_NUM_UDP) {
		if (!p.has_ports) {
			return 0;
		}
		sp = p.sport;
		dp = p.dport;
		if (p.proto == IPPROTO_NUM_TCP && p.l4_off + 14 <= len) {
			*flags = ip[p.l4_off + 13];
		}
	}
	else if (p.proto == IPPROTO_NUM_ICMP || p.proto == IPPROTO_NUM_ICMPV6) {
		/* echo 와 그 답만 흐름으로 친다. 둘은 id(4..5 바이트)가 같다. */
		const uint8_t req = p.proto == IPPROTO_NUM_ICMP ? 8 : 128;
		const uint8_t rep = p.proto == IPPROTO_NUM_ICMP ? 0 : 129;

		if (!p.has_icmp || (p.icmp_type != req && p.icmp_type != rep) || p.l4_off + 8 > len) {
			return 0;
		}
		sp = dp = (uint16_t)(ip[p.l4_off + 4] << 8 | ip[p.l4_off + 5]);
	}

	memset(k, 0, sizeof(*k));
	k->proto = p.proto;
	k->family = p.version;
	if (src_is_client) {
		memcpy(k->c_ip, p.src.a, 16); memcpy(k->r_ip, p.dst.a, 16); k->c_port = sp; k->r_port = dp;
	}
	else {
		memcpy(k->c_ip, p.dst.a, 16); memcpy(k->r_ip, p.src.a, 16); k->c_port = dp; k->r_port = sp;
	}
	return 1;
}

/* FNV-1a 로 열쇠의 바이트를 섞는다. 버킷은 해시의 아래 비트다. */
static uint32_t bucket_of(const flow_t *k)
{
	uint32_t h = 2166136261u;
	int i;

	for (i = 0; i < 16; i++) {
		h = (h ^ k->c_ip[i]) * 16777619u;
		h = (h ^ k->r_ip[i]) * 16777619u;
	}
	h = (h ^ (uint32_t)k->c_port) * 16777619u;
	h = (h ^ (uint32_t)k->r_port) * 16777619u;
	h = (h ^ (uint32_t)k->proto << 8 ^ k->family) * 16777619u;
	h ^= h >> 15;
	return h & (BUCKETS - 1);
}

static int same(const flow_t *a, const flow_t *b)
{
	return a->family == b->family && memcmp(a->c_ip, b->c_ip, 16) == 0 && memcmp(a->r_ip, b->r_ip, 16) == 0 &&
		a->c_port == b->c_port && a->r_port == b->r_port && a->proto == b->proto;
}

static void forget(flow_t *slot)
{
	slot->used = 0;
	__atomic_fetch_sub(&count, 1, __ATOMIC_RELAXED);
}

/* 클라이언트가 보낸 TCP 가 흐름의 상태를 어떻게 바꾸는가 (flow.h). */
static void tcp_outbound(flow_t *slot, int flags)
{
	if (flags & TCP_FIN) {
		slot->state = TS_CLOSING;
	}
	else if ((flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
		/* 닫힌 연결의 포트 쌍을 다시 쓴다 */
		if (slot->state == TS_CLOSING) {
			slot->state = TS_SYN_SENT;
		}
	}
	else if ((flags & TCP_ACK) && slot->state == TS_SYN_SENT) {
		slot->state = TS_ESTABLISHED;
	}
}

void flow_outbound(const uint8_t *ip, int len)
{
	flow_t k;
	flow_t *slot, *oldest;
	uint32_t b;
	time_t now;
	int flags;
	int i;

	if (!enabled || !key(ip, len, 1, &k, &flags)) {
		return;
	}
	/* 플래그 바이트까지 오지 않은 TCP 는 적지 않는다. -1 을 플래그로 읽으면 RST 로 보여 흐름을 지운다. */
	if (k.proto == IPPROTO_NUM_TCP && flags == TCP_NOFLAGS) {
		return;
	}
	if (k.proto == IPPROTO_NUM_TCP) {
		k.state = (flags & TCP_FIN) ? TS_CLOSING : (flags & (TCP_SYN | TCP_ACK)) == TCP_SYN ? TS_SYN_SENT : TS_ESTABLISHED;
	}
	b = bucket_of(&k);
	now = mono_now();

	pthread_mutex_lock(&stripe[b % STRIPES]);
	oldest = &table[b][0];
	for (i = 0; i < WAYS; i++) {
		slot = &table[b][i];
		if (slot->used && same(slot, &k)) {
			if (k.proto == IPPROTO_NUM_TCP && (flags & TCP_RST)) {
				forget(slot);
			}
			else {
				if (k.proto == IPPROTO_NUM_TCP) {
					tcp_outbound(slot, flags);
				}
				slot->seen = now;
			}
			pthread_mutex_unlock(&stripe[b % STRIPES]);
			return;
		}
		/* 빈 자리 > 수명이 다한 자리 > 가장 오래 안 쓴 자리 */
		if (!slot->used || (oldest->used && slot->seen < oldest->seen)) {
			oldest = slot;
		}
	}
	/* 모르는 연결을 끊는 RST 는 적을 것이 없다. */
	if (k.proto == IPPROTO_NUM_TCP && (flags & TCP_RST)) {
		pthread_mutex_unlock(&stripe[b % STRIPES]);
		return;
	}
	if (!oldest->used) {
		__atomic_fetch_add(&count, 1, __ATOMIC_RELAXED);
	}
	*oldest = k;
	oldest->used = 1;
	oldest->seen = now;
	pthread_mutex_unlock(&stripe[b % STRIPES]);
}

/* 상대가 보낸 TCP 를 이 상태의 흐름에 들이는가. 들이면 상태를 바꾼다. 0 이면 버리고, -1 이면 들이고
 * 흐름을 지운다 (RST). */
static int tcp_inbound(flow_t *slot, int flags)
{
	if (flags == TCP_NOFLAGS) {
		return 1;		/* ICMP 오류에 담긴 앞부분: 흐름이 있는지만 본다 */
	}
	if (flags & TCP_RST) {
		return -1;
	}
	if ((flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
		return 0;		/* 상대가 이 포트 쌍으로 새 연결을 건다 */
	}
	if (slot->state == TS_SYN_SENT) {
		if ((flags & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK)) {
			return 0;
		}
		slot->state = TS_ESTABLISHED;
	}
	if (flags & TCP_FIN) {
		slot->state = TS_CLOSING;
	}
	return 1;
}

static int lookup(const flow_t *k, int flags)
{
	uint32_t b = bucket_of(k);
	time_t now = mono_now();
	int i, ok = 0;

	pthread_mutex_lock(&stripe[b % STRIPES]);
	for (i = 0; i < WAYS; i++) {
		flow_t *slot = &table[b][i];

		if (slot->used && same(slot, k)) {
			if (now - slot->seen > ttl(slot)) {
				forget(slot);
				break;
			}
			ok = k->proto == IPPROTO_NUM_TCP ? tcp_inbound(slot, flags) : 1;
			if (ok < 0) {
				forget(slot);
				ok = 1;
			}
			else if (ok) {
				slot->seen = now;
			}
			break;
		}
	}
	pthread_mutex_unlock(&stripe[b % STRIPES]);
	return ok;
}

/* ICMP / ICMPv6 의 오류인가. 그 안에는 원래 패킷의 앞부분이 담긴다. */
static int icmp_error(const ip_pkt_t *p)
{
	if (!p->has_icmp) {
		return 0;
	}
	if (p->proto == IPPROTO_NUM_ICMP) {
		return p->icmp_type == 3 || p->icmp_type == 11 || p->icmp_type == 12;
	}
	return p->proto == IPPROTO_NUM_ICMPV6 && p->icmp_type >= 1 && p->icmp_type <= 4;
}

int flow_inbound_ok(const uint8_t *ip, int len)
{
	uint8_t copy[256];
	const uint8_t *inner;
	ip_pkt_t p;
	flow_t k;
	int flags;
	int n;

	if (!enabled) {
		return 1;
	}
	if (len <= 0 || ip_parse(ip, (size_t)len, &p) < 0) {
		return 0;
	}

	/* 플래그를 읽을 수 없는 TCP 는 상태를 따질 수 없으니 들이지 않는다. TCP_NOFLAGS 로 찾는 것은 ICMP
	 * 오류에 담긴 앞부분뿐이다. */
	if (!icmp_error(&p)) {
		return key(ip, len, 0, &k, &flags) && !(k.proto == IPPROTO_NUM_TCP && flags == TCP_NOFLAGS) &&
			lookup(&k, flags);
	}

	/* ICMP 오류: 안에 담긴 원래 패킷은 클라이언트가 보낸 것이다 (출발지가 클라이언트). 담긴 패킷을
	 * 보낸 클라이언트가 이 오류를 받는 쪽이어야 한다. 아니면 다른 클라이언트의 흐름을 담아 아무
	 * 클라이언트에게나 ICMP 를 들여보낼 수 있다. */
	if (p.l4_off < 0 || p.l4_off + 8 >= len) {
		return 0;
	}
	inner = ip + p.l4_off + 8;
	n = len - p.l4_off - 8;
	if (n > (int)sizeof(copy)) {
		n = (int)sizeof(copy);
	}
	memcpy(copy, inner, (size_t)n);

	/* 담긴 패킷은 앞부분만 있다. 길이 칸을 가진 만큼으로 고쳐 읽는다 — 포트까지(상위 머리 8바이트)
	 * 있으면 된다. 조각 표시는 담긴 그대로 둔다. key 는 조각이 아닌 것만 받는다. */
	if (n >= IPPKT_V4_HDR && copy[0] >> 4 == 4 && p.version == 4) {
		copy[2] = (uint8_t)(n >> 8);
		copy[3] = (uint8_t)n;
		if (memcmp(copy + 12, ip + 16, 4) != 0) {
			return 0;
		}
	}
	else if (n >= IPPKT_V6_HDR && copy[0] >> 4 == 6 && p.version == 6) {
		copy[4] = (uint8_t)((n - IPPKT_V6_HDR) >> 8);
		copy[5] = (uint8_t)(n - IPPKT_V6_HDR);
		if (memcmp(copy + 8, ip + 24, 16) != 0) {
			return 0;
		}
	}
	else {
		return 0;
	}

	/* 담긴 것은 앞 8바이트뿐이라 TCP 플래그가 없다. 있더라도 이 오류는 상태를 바꾸지 않는다. */
	return key(copy, n, 1, &k, &flags) && lookup(&k, TCP_NOFLAGS);
}
