#ifndef ACL_H
#define ACL_H

#include <stdint.h>

#include <netinet/in.h>

#include "proto.h"
#include "policy.h"
#include "ippkt.h"

/* ACL 의 줄 수. 서버를 띄울 때 정한다 (-R, server.env 의 MAX_RULES). 패킷마다 위에서부터 훑으므로
 * 크게 두면 규칙이 많은 만큼 패킷이 느려진다. */
#define RULES_DEFAULT 1024
#define RULES_LIMIT   65536
#define ACL_ANY_PROTO 0

/* 목적지를 이름으로 쓴 규칙 (host=<이름>, ADR 0016). 이름은 서버 밖의 ztgate_hosts.py 가 풀어
 * 주소 파일(-H)에 적고, 서버는 ACL 을 읽을 때 그 파일에서 주소를 붙인다. */
#define ACL_HOST_LEN   254	/* DNS 이름 253자 + NUL */
#define ACL_HOST_ADDRS 16	/* 한 이름에 붙이는 주소 */

/* 규칙의 action 은 ACL_DENY / ACL_ALLOW 둘뿐이다. ACL_DENY_POSTURE 와 ACL_DENY_USER 는
 * acl_check 의 판정으로만 나온다 — 허용 규칙에 걸렸지만 그 규칙이 요구하는 포스처에
 * 못 미쳤거나, 그 규칙이 정한 사용자 / 그룹이 아니다 (로그인하지 않았거나 만료). */
enum acl_action {
    ACL_DENY  = 0,
    ACL_ALLOW = 1,
    ACL_DENY_POSTURE = 2,
    ACL_DENY_USER = 3
};

/* 규칙 하나는 한 주소족이다 (docs/decisions/0018-ipv6-in-tunnel.md). 출발지와 목적지를 둘 다 주소로
 * 적으면 같은 주소족이어야 하고, any 는 패킷의 주소족에 맞춘다. 그래서 출발지와 목적지가 모두 any 인
 * 규칙은 IPv4 와 IPv6 모두에 맞는다 (family 0). */
struct acl_rule {
    uint8_t        family;		/* 4 / 6, 둘 다 any 면 0 */
    ip_addr_t      src_net;		/* src_bits 가 -1 이면 any */
    ip_addr_t      dst_net;
    int            src_bits;
    int            dst_bits;
    unsigned char  proto;		/* icmp(1) 는 IPv6 패킷에서는 ICMPv6(58) 로 맞춘다 */
    unsigned short dport_lo;
    unsigned short dport_hi;
    int            action;

    /* 이 규칙으로 허용받으려면 채워야 하는 포스처 (allow 규칙에만 붙는다). */
    posture_req_t  require;

    /* 이 규칙으로 허용받을 수 있는 사용자 / 그룹. 비어 있으면 기기만으로 된다. */
    user_req_t     users;

    /* 이 규칙이 어느 기기의 것인가 (tag=). 출발지 주소와 함께 규칙을 고른다. 비어 있으면 모든 기기. */
    tag_set_t      tags;

    /* fulltunnel: 이 규칙을 받는 기기에 기본 경로(0.0.0.0/0)를 내려 준다. dst 가 any 인 allow 에만. */
    int            full_tunnel;

    /* host=<이름> 이면 목적지는 dst_addr / dst_mask 가 아니라 아래 주소들이다. 주소가 없으면
     * (아직 풀리지 않았으면) 이 규칙은 아무 패킷에도 맞지 않는다. */
    char           host[ACL_HOST_LEN];
    ip_addr_t      host_addr[ACL_HOST_ADDRS];	/* A 와 AAAA */
    int            n_host_addr;
};

/* 규칙 max 줄을 담을 표를 잡고 비운다 (1..RULES_LIMIT). 이미 잡은 크기와 같으면 비우기만 한다.
 * 메모리가 없거나 범위 밖이면 -1. */
int acl_init(int max);
/* 읽은 규칙 수를 돌려준다. 파일을 못 읽거나 형식이 틀리면 -1 이고, 그때는 이전에
 * 읽어 둔 규칙이 그대로 남는다. */
int  acl_load(const char *path, const char *hosts_path);
/* posture 는 이 패킷을 보낸 세션이 마지막으로 보고한 값이고, who 는 그 세션에 로그인한
 * 사용자다 (없으면 NULL). tags 는 그 세션을 연 기기의 태그 (없으면 NULL). */
int  acl_check(const unsigned char *pkt, int len, const posture_report_t *posture,
               const user_identity_t *who, const tag_set_t *tags);
void acl_dump(void);
int  acl_count(void);

/* src 에서 출발하는 패킷을 허용하는 규칙들의 목적지 대역 (터널 대역 안과 any 는 뺀다).
 * 그 기기에 내려 줄 경로 목록이다. 채운 개수를 돌려준다. max 개를 넘어 빠진 규칙의 수는
 * dropped 에 적는다. */
int  acl_routes(struct in_addr src, const tag_set_t *tags, struct in_addr subnet, int subnet_bits,
		net_route_t *out, int max, int *dropped);

/* acl_routes 의 IPv6 판. src 는 그 기기의 IPv6 터널 주소, subnet 은 서버의 /64 (그 안은 빼고).
 * fulltunnel 은 ::/0 이다. */
int  acl_routes6(const uint8_t src[16], const tag_set_t *tags, const uint8_t subnet[16],
		net_route6_t *out, int max, int *dropped);

/* IPv6 규칙이 하나라도 있으면 1. 없으면 IPv6 는 모두 막힌다 (콘솔과 상태가 알린다). */
int  acl_has_ipv6(void);

#endif /* ACL_H */
