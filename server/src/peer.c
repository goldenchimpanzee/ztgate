#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "common.h"
#include "peer.h"
#include "audit.h"
#include "tcp.h"

/* peer_init 이 한 번 잡고 서버가 끝날 때까지 둔다. */
static peer_t *peers;
static int32_t npeers;

/* 세션을 터널 주소와 기기 ID 로 찾는 색인. tun 에서 읽은 패킷마다 목적지 주소로 세션을
 * 찾으므로, 표를 처음부터 훑으면 세션 수만큼 느려진다. 버킷마다 그 버킷에 든 자리를
 * next 로 잇는다 (-1 이 끝). 버킷을 자리의 두 배로 두어 사슬이 거의 한 칸에서 끝난다.
 *
 * 색인에 들어가는 값은 인증을 마친 세션의 것뿐이다 (터널 주소는 기기 목록이 정하고, 기기
 * ID 는 서명이 맞은 기기의 것이다). 밖에서 같은 버킷으로 몰리는 값을 골라 넣을 수 없다. */
static uint32_t nbuckets;	/* 자리 수의 두 배 이상인 2의 거듭제곱 */
static int32_t *ip_head, *ip_next;
static int32_t *id_head, *id_next;

static uint32_t mix(uint32_t v)
{
	/* 터널 주소는 이어진 번호라 그대로 쓰면 아래 bit 만 다르다. 곱해서 섞는다 (Knuth). */
	return (v * 2654435761u) >> 7;
}

static uint32_t ip_bucket(struct in_addr a)
{
	return mix(ntohl(a.s_addr)) & (nbuckets - 1);
}

static uint32_t id_bucket(const uint8_t id[DEVICE_ID_LEN])
{
	uint32_t v;

	memcpy(&v, id, sizeof(v));
	return mix(v) & (nbuckets - 1);
}

static void chain_del(int32_t *head, int32_t *next, uint32_t b, int32_t slot)
{
	int32_t *at = &head[b];

	while (*at >= 0) {
		if (*at == slot) {
			*at = next[slot];
			return;
		}
		at = &next[*at];
	}
}

static void index_add(int32_t slot)
{
	uint32_t b = ip_bucket(peers[slot].inner);

	ip_next[slot] = ip_head[b];
	ip_head[b] = slot;

	b = id_bucket(peers[slot].device_id);
	id_next[slot] = id_head[b];
	id_head[b] = slot;
}

static void index_del(int32_t slot)
{
	chain_del(ip_head, ip_next, ip_bucket(peers[slot].inner), slot);
	chain_del(id_head, id_next, id_bucket(peers[slot].device_id), slot);
}

/* 자리를 비운다. 색인에서 먼저 빼고, 세션 키를 놓는다. */
static void release(int32_t slot)
{
	index_del(slot);
	secure_session_close(&peers[slot].secure);
	secure_session_close(&peers[slot].prev);
	peers[slot].prev_idx = 0;
	peers[slot].used = 0;
}

static void prev_close(peer_t *peer)
{
	secure_session_close(&peer->prev);
	peer->prev_idx = 0;
	peer->tx_prev = 0;
	peer->prev_until = 0;
}

static const char *ip4(struct in_addr a, char *dst)
{
	return inet_ntop(AF_INET, &a, dst, INET_ADDRSTRLEN);
}

static uint32_t make_idx(int32_t slot)
{
	uint32_t random;
	uint32_t idx;

	do {
		if (getrandom(&random, sizeof(random), 0) != sizeof(random)) {
			return 0;
		}

		idx = (random & ~IDX_SLOT_MASK) | (uint32_t)slot;

	} while(idx == 0);
	return idx;
}

void peer_touch(peer_t *peer, const net_ep_t *outer, socklen_t len) {
	char ib[INET_ADDRSTRLEN];
	char ob[NET_EP_STRLEN];
	char nb[NET_EP_STRLEN];

	/* 주소, 포트에 더해 종류(UDP / TCP 연결)와 TCP 연결의 세대까지 같아야 같은 곳이다 (tcp.h). */
	if (memcmp(&peer->outer, outer, sizeof(*outer)) != 0) {
		printf("[peer] rebind %s: %s -> %s\n", ip4(peer->inner, ib),
				endpoint_str(&peer->outer, ob, sizeof(ob)), endpoint_str(outer, nb, sizeof(nb)));
		peer->outer = *outer;
		peer->outer_len = len;
	}

	peer->last_seen = mono_now();
}

peer_t *peer_find_idx(uint32_t idx)
{
	uint32_t slot = idx & IDX_SLOT_MASK;

	if (slot >= (uint32_t)npeers){
		return NULL;
	}

	if (!peers[slot].used ||
			(peers[slot].session_idx != idx && (peers[slot].prev_idx == 0 || peers[slot].prev_idx != idx))) {
		return NULL;
	}

	return &peers[slot];
}

int peer_rekey(peer_t *peer)
{
	uint32_t idx;

	idx = make_idx((int32_t)(peer - peers));
	if (idx == 0) {
		return -1;
	}

	if (peer->tx_prev) {
		secure_session_close(&peer->secure);
	} else {
		prev_close(peer);
		peer->prev = peer->secure;
		peer->prev_idx = peer->session_idx;
		memset(&peer->secure, 0, sizeof(peer->secure));
	}
	peer->session_idx = idx;
	peer->tx_prev = 1;
	peer->prev_until = 0;
	peer->rekey_at = 0;
	peer->rekey_sent = 0;
	/* keepalive 의 순서는 세션의 counter 로 따진다. 새 세션은 0 부터 센다. */
	peer->ka_seen = 0;
	peer->ka_counter = 0;
	peer->established_at = mono_now();

	return 0;
}

int peer_open(peer_t *peer, uint32_t idx, uint8_t *pkt, size_t len, uint64_t *counter, int *prev)
{
	int n;

	*prev = peer->prev_idx != 0 && idx == peer->prev_idx;
	if (*prev) {
		return secure_open(&peer->prev, pkt, len, counter);
	}

	n = secure_open(&peer->secure, pkt, len, counter);
	if (n >= 0 && peer->tx_prev) {
		peer->tx_prev = 0;
		peer->prev_until = mono_now() + REKEY_GRACE_SEC;
	}

	return n;
}

int peer_seal(peer_t *peer, uint8_t type, uint8_t *pkt, size_t cap, size_t payload_len)
{
	if (peer->tx_prev) {
		return secure_seal(&peer->prev, type, peer->prev_idx, pkt, cap, payload_len);
	}

	return secure_seal(&peer->secure, type, peer->session_idx, pkt, cap, payload_len);
}

void peer_check_expired(void) {
	static time_t checked_at = -1;
	int i;
	time_t now = mono_now();
	char dst[INET_ADDRSTRLEN];

	/* 이벤트 루프는 패킷이 올 때마다 돈다. 만료는 초 단위라 1초에 한 번만 표를 훑는다 —
	 * 표가 크면 패킷마다 훑는 비용이 패킷을 나르는 비용보다 커진다. */
	if (now == checked_at) {
		return;
	}
	checked_at = now;

	for (i = 0; i < npeers; i++){
		if(peers[i].used){
			if (now - peers[i].last_seen > SESSION_TIMEOUT_SEC){
				audit_session_close(&peers[i], "expired");
				printf("[peer] expire inner ip[%s] idx=%08x\n",ip4(peers[i].inner, dst), peers[i].session_idx);
				release(i);
				continue;
			}
			/* 새 세션이 확인되고 REKEY_GRACE_SEC 가 지났다. 늦게 온 옛 패킷을 더 받지 않는다. */
			if (peers[i].prev_idx != 0 && !peers[i].tx_prev && now >= peers[i].prev_until) {
				printf("[peer] %s: old key of idx=%08x removed\n", ip4(peers[i].inner, dst), peers[i].prev_idx);
				prev_close(&peers[i]);
			}
		}
	}
}

peer_t *peer_register(struct in_addr inner, const uint8_t id[DEVICE_ID_LEN],
		const net_ep_t *outer, socklen_t len)
{
	char ib[INET_ADDRSTRLEN];
	char ob[NET_EP_STRLEN];
	peer_t *peer;
	uint32_t idx;
	int32_t i;
	int32_t slot = -1;
	int32_t victim = 0;

	peer = peer_lookup(inner);
	if (peer) {
		slot = (int32_t)(peer - peers);
	} else {
		for (i = 0; i < npeers; i++){
			if (!peers[i].used) {
				slot = i;
				break;
			}
			if (peers[i].last_seen < peers[victim].last_seen) {
				victim = i;
			}
		}

		if (slot < 0) {
			printf("[peer] table full evicting %s\n", ip4(peers[victim].inner, ib));
			slot = victim;
		}
	}

	idx = make_idx(slot);
	if (idx == 0) {
		return NULL;
	}

	peer = &peers[slot];
	/* 이 자리에 아직 세션이 있었다면 밀려나는 것이다: 표가 가득 차 가장 오래된 것이
	 * 나가거나, 같은 터널 주소가 다른 외부 주소에서 다시 등록됐다. */
	if (peer->used) {
		audit_session_close(peer, peer->inner.s_addr == inner.s_addr ? "replaced" : "evicted");
		/* 이 자리에 있던 세션의 키를 먼저 놓는다. 그냥 덮으면 키 객체가 샌다. */
		release(slot);
	}
	/* 잠금은 남기고 지운다. 여기는 표를 쓰는 쪽(쓰기 잠금)이라 이 잠금을 쥔 워커가 없다. */
	memset((char *)peer + offsetof(peer_t, used), 0, sizeof(*peer) - offsetof(peer_t, used));
	peer->used = 1;
	peer->session_idx = idx;
	peer->inner = inner;
	memcpy(peer->device_id, id, DEVICE_ID_LEN);
	peer->outer = *outer;
	peer->outer_len = len;
	peer->last_seen = mono_now();
	peer->established_at = peer->last_seen;
	index_add(slot);

	printf("[peer] register %s <- %s idx=%08x\n",
			ip4(inner, ib), endpoint_str(outer, ob, sizeof(ob)), idx);

	return peer;
}

/* 만료를 기다리지 않고 세션을 바로 내린다. 포스처가 정책에 못 미치게 됐거나 기기가
 * 목록에서 지워졌을 때 쓴다. 이후 이 idx 로 오는 패킷은 unknown session 으로 버려진다. */
void peer_drop(peer_t *peer, const char *reason)
{
	char ib[INET_ADDRSTRLEN];

	printf("[peer] drop %s idx=%08x\n", ip4(peer->inner, ib), peer->session_idx);
	audit_session_close(peer, reason);
	release((int32_t)(peer - peers));
}

int peer_drop_if(int (*due)(const peer_t *peer, void *arg),
		void (*before)(peer_t *peer, void *arg), void *arg, const char *reason)
{
	int32_t i;
	int n = 0;

	for (i = 0; i < npeers; i++) {
		if (peers[i].used && (due == NULL || due(&peers[i], arg))) {
			before(&peers[i], arg);
			peer_drop(&peers[i], reason);
			n++;
		}
	}

	return n;
}

void peer_each(void (*fn)(peer_t *peer, void *arg), void *arg)
{
	int32_t i;

	for (i = 0; i < npeers; i++) {
		if (peers[i].used) {
			fn(&peers[i], arg);
		}
	}
}

int peer_init(int max)
{
	int32_t i;

	if (max < 1 || max > PEERS_LIMIT) {
		return -1;
	}
	for (nbuckets = 2; nbuckets < (uint32_t)max * 2; nbuckets <<= 1) {
	}
	peers = calloc((size_t)max, sizeof(*peers));
	ip_next = calloc((size_t)max, sizeof(*ip_next));
	id_next = calloc((size_t)max, sizeof(*id_next));
	ip_head = malloc(nbuckets * sizeof(*ip_head));
	id_head = malloc(nbuckets * sizeof(*id_head));
	if (!peers || !ip_next || !id_next || !ip_head || !id_head) {
		return -1;
	}
	npeers = max;
	for (i = 0; i < npeers; i++) {
		pthread_mutex_init(&peers[i].lock, NULL);
	}
	/* 0xff 바이트로 채우면 int32_t 가 모두 -1 (빈 사슬)이 된다. */
	memset(ip_head, 0xff, nbuckets * sizeof(*ip_head));
	memset(id_head, 0xff, nbuckets * sizeof(*id_head));
	return 0;
}

int peer_capacity(void)
{
	return npeers;
}

peer_t *peer_lookup(struct in_addr inner)
{
	int32_t i;

	for (i = ip_head[ip_bucket(inner)]; i >= 0; i = ip_next[i]) {
		if (peers[i].inner.s_addr == inner.s_addr) {
			return &peers[i];
		}
	}
	return NULL;
}

const peer_t *peer_at(int i)
{
	if (i < 0 || i >= npeers || !peers[i].used) {
		return NULL;
	}

	return &peers[i];
}


/* 이 기기가 열어 둔 세션. 없으면 NULL. 세션은 터널 주소로 찾는 것이 보통이지만, 관리자가
 * 기기의 주소를 바꾼 뒤에는 같은 기기의 세션이 예전 주소 아래에 남아 있다. */
peer_t *peer_find_device(const uint8_t id[DEVICE_ID_LEN])
{
	int32_t i;

	for (i = id_head[id_bucket(id)]; i >= 0; i = id_next[i]) {
		if (memcmp(peers[i].device_id, id, DEVICE_ID_LEN) == 0) {
			return &peers[i];
		}
	}

	return NULL;
}
