#ifndef PEER_H
#define PEER_H

#include <pthread.h>
#include <stdint.h>
#include <time.h>
#include <netinet/in.h>

#include "proto.h"
#include "ippkt.h"
#include "tcp.h"
#include "secure.h"
#include "policy.h"

/* 동시 세션 수. 서버를 띄울 때 정한다 (-S, server.env 의 MAX_SESSIONS). 세션 번호의 아래
 * IDX_SLOT_BIT 가 표의 자리 번호라 그보다 크게는 둘 수 없다. */
#define PEERS_DEFAULT 4096
#define IDX_SLOT_BIT 16
#define IDX_SLOT_MASK ((1u << IDX_SLOT_BIT) -1)
#define PEERS_LIMIT (1 << IDX_SLOT_BIT)

/* 감사 로그가 "이 세션이 이 목적지에 닿았다"를 목적지마다 한 번씩만 적으려고 기억하는
 * 자리 (audit.c). */
#define AUDIT_FLOWS 8

typedef struct audit_flow {
    ip_addr_t dst;	/* IPv4 / IPv6 */
    uint16_t dport;
    uint8_t proto;
    uint8_t allowed;
    uint8_t used;
    time_t at;		/* 마지막으로 적은 때, CLOCK_MONOTONIC 초 */
} audit_flow_t;

typedef struct peer {
    /* 워커가 여럿일 때(server.c 의 -w) 데이터 패킷이 이 세션의 바뀌는 칸(secure 의 창과 보낼
     * counter, 오간 양, flows, outer)을 고치는 동안 잡는다. 맨 앞에 둔다 — 자리를 새로 쓸 때
     * 이것만 남기고 지운다 (peer.c 의 peer_register). */
    pthread_mutex_t lock;

    int32_t used;
    uint32_t session_idx;
    secure_session_t secure;	/* 세션 키, 보낼 counter, 받은 counter 의 창 */
    struct in_addr inner;
    net_ep_t outer;
    socklen_t outer_len;
    time_t last_seen;	/* CLOCK_MONOTONIC 초 */

    time_t established_at;	/* CLOCK_MONOTONIC 초. 키를 바꾸면 그때로 다시 */

    /* 이 세션을 연 AUTH 의 프로토콜 버전. 이 세션에 보내는 헤더에 그대로 적는다. */
    uint8_t version;

    /* 키 교체 (proto.h 의 "세션 키의 수명", v10). 같은 기기가 다시 인증하면 지금의 키와
     * 번호를 prev 로 옮기고 새 것을 연다. prev_idx 가 0 이면 옛 세션이 없다.
     *   tx_prev     새 세션으로 아직 아무것도 받지 못했다. 클라이언트가 RES 를 잃었을 수 있어
     *               보내는 것은 옛 키로 한다.
     *   prev_until  tx_prev 가 풀린 뒤 옛 키를 지울 때 (CLOCK_MONOTONIC 초).
     *   rekey_at    REKEY 를 처음 보낸 때, rekey_sent 는 마지막으로 보낸 때. 0 이면 아직. */
    secure_session_t prev;
    uint32_t prev_idx;
    int32_t tx_prev;
    time_t prev_until;
    time_t rekey_at;
    time_t rekey_sent;

    /* 터널로 오간 데이터 패킷. rx 는 클라이언트 -> 서버(ACL 을 통과한 것만), tx 는 반대. */
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t acl_denied;

    /* 이 세션을 연 기기. 포인터가 아니라 ID 로 들고 있다가 쓸 때마다 목록에서 찾는다.
     * 목록에서 지워진 기기의 세션은 목록을 다시 읽을 때 끊긴다 (server.c 의 drop_stale). */
    uint8_t device_id[DEVICE_ID_LEN];

    /* 세션을 열 때 쓴 기기 키의 SHA-256. 다시 읽은 목록에서 키가 바뀌었는지 본다. 키를 그대로
     * 두지 않는 것은 세션 표에 비밀의 사본을 하나 더 만들지 않으려는 것이다. */
    uint8_t key_hash[VPN_HASH_LEN];

    /* 이 기기가 마지막으로 서명해서 보고한 포스처. 핸드셰이크와 keepalive 마다 바뀐다.
     * ACL 이 포스처 조건이 걸린 규칙을 볼 때 쓴다. */
    posture_report_t posture;

    /* 마지막으로 받아들인 keepalive 의 counter. 예전 포스처 보고의 재전송을 걸러낸다. */
    uint64_t ka_counter;
    int32_t ka_seen;

    /* 등록 코드로 연 세션. 기기의 ID 와 키를 받는 것 말고는 아무것도 하지 않는다 —
     * 터널 패킷은 받지도 보내지도 않는다. device_id 에는 코드에서 뽑은 임시 ID 가 있다. */
    int32_t enroll;
    int32_t enrolled;			/* 이 세션으로 등록이 끝났다 */
    uint8_t enrolled_id[DEVICE_ID_LEN];	/* 그때 올린 기기. 같은 요청이 다시 오면 같은 답을 한다 */

    /* 이 세션에 로그인한 사용자 (LOGIN). logged_in 이 0 이면 아무도 로그인하지 않았다.
     * user.expires 가 지나면 ACL 은 이 사용자를 없는 것으로 본다 (policy.c). */
    int32_t logged_in;
    user_identity_t user;

    /* ACL 이 막은 패킷에 돌려준 ICMP 의 수 (server.c 의 send_prohibited). 1초에 몇 개까지만. */
    time_t icmp_at;
    int32_t icmp_n;

    /* 이 세션이 보낸 LOGIN (server.c 의 handle_login). 1초에 LOGIN_PER_SEC 개까지만 서명을 확인한다. */
    time_t login_at;
    int32_t login_n;

    audit_flow_t flows[AUDIT_FLOWS];
    int32_t flow_next;
} peer_t;

void peer_check_expired(void);
void peer_touch(peer_t *peer, const net_ep_t *outer, socklen_t len);
/* 자리 max 개짜리 표를 잡는다 (1..PEERS_LIMIT). 메모리가 없거나 범위 밖이면 -1. */
int peer_init(int max);
/* 인증을 마친 기기 id 의 세션을 터널 주소 inner 에 연다. */
peer_t *peer_register(struct in_addr inner, const uint8_t id[DEVICE_ID_LEN],
                        const net_ep_t *outer, socklen_t len);
/* 세션 번호로 찾는다. 키를 바꾸는 중이면 옛 번호로도 같은 세션이 나온다. */
peer_t *peer_find_idx(uint32_t idx);

/* 같은 자리에서 키를 바꾼다: 지금의 키와 번호를 옛 것으로 옮기고 새 번호를 정한다. 새 키는
 * 부르는 쪽이 peer->secure 에 연다. 새 세션이 아직 확인되지 않은 채(tx_prev) 다시 오면, 확인되지
 * 않은 그 새 세션을 버리고 옛 것을 그대로 둔다 — 클라이언트는 그 RES 를 받지 못한 것이다.
 * 실패하면 -1 이고 아무것도 바뀌지 않는다. */
int peer_rekey(peer_t *peer);

/* 받은 세션 패킷을 연다. idx 가 옛 번호면 옛 키로, 아니면 지금 키로. 지금 키로 처음 열리면
 * 새 세션이 확인된 것이라 그때부터 지금 키로 보내고, REKEY_GRACE_SEC 뒤에 옛 키를 지운다.
 * secure_open 과 같은 값을 돌려주고, *prev 에 옛 키로 열었는지를 적는다. */
int peer_open(peer_t *peer, uint32_t idx, uint8_t *pkt, size_t len, uint64_t *counter, int *prev);

/* 이 세션으로 보낼 패킷을 감싼다. 새 세션이 확인되기 전에는 옛 키와 옛 번호로. */
int peer_seal(peer_t *peer, uint8_t type, uint8_t *pkt, size_t cap, size_t payload_len);
/* reason 은 감사 로그에 남는 단어다 (audit.h). */
void peer_drop(peer_t *peer, const char *reason);
/* due 가 1 을 돌려주는 세션을 모두 내린다 (due 가 NULL 이면 전부). 내리기 전에 세션마다
 * before 를 부른다 (끝난다고 알리기). 내린 수를 돌려준다. */
int peer_drop_if(int (*due)(const peer_t *peer, void *arg),
		void (*before)(peer_t *peer, void *arg), void *arg, const char *reason);
/* 쓰고 있는 자리마다 fn 을 부른다. */
void peer_each(void (*fn)(peer_t *peer, void *arg), void *arg);
peer_t *peer_lookup(struct in_addr inner);
peer_t *peer_find_device(const uint8_t id[DEVICE_ID_LEN]);

/* slot i 의 세션. 비어 있으면 NULL. 상태를 내보낼 때 표를 훑는 데 쓴다. */
const peer_t *peer_at(int i);

/* 표의 자리 수. peer_at 은 0 부터 이것 미만까지 받는다. */
int peer_capacity(void);

#endif
