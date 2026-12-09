#ifndef DEVICE_H
#define DEVICE_H

/* 등록된 기기 목록.
 *
 * 지금까지 서버는 터널 IP 를 자칭한 누구에게나 세션을 줬다. 이제 관리자가 미리
 * 등록해 둔 기기만 받는다. 기기마다 ID(이름표), 키(그 기기와 서버만 아는 비밀),
 * 배정된 터널 IP 를 가진다. 값은 기기에서 `vpn_client enroll` (또는 GUI 의
 * [기기 등록...])로 만들고 관리자가 이 파일에 옮겨 적는다.
 *
 *   # id(32 hex)                      key(64 hex)   tunnel-ip   [요구하는 포스처 ...]
 *   2bd5d6e0610d2b7c07f884d0c5afb043  a24d4c3d...   10.0.0.3    firewall=on antivirus=on min-build=22000
 *
 * 포스처 조건은 생략할 수 있고, 적은 것만 검사한다. 기기마다 따로 둘 수 있다 —
 * "누구인가"에 따라 요구 수준이 달라지는 것이 신원 기반 정책이다.
 */

#include <stdint.h>
#include <time.h>
#include <netinet/in.h>

#include "proto.h"
#include "policy.h"
#include "ippkt.h"

/* 기기 목록이 담을 수 있는 수. 서버를 띄울 때 정한다 (-D, server.env 의 MAX_DEVICES). */
#define DEVICES_DEFAULT 4096
#define DEVICES_LIMIT (1 << 20)
#define CONNECTOR_MAX_NETS 4

/* 서버가 준 nonce 에 클라이언트가 답해야 하는 시간. 같은 PC 에서 서명 한 번이면
 * 되는 일이라 길 이유가 없고, 짧을수록 엿들은 값을 써먹을 틈이 줄어든다. */
#define NONCE_TTL_SEC 5

typedef struct device {
	uint8_t id[DEVICE_ID_LEN];
	uint8_t key[AUTH_KEY_LEN];	/* 핸드셰이크에 쓰는 키. 공개키 기기면 pub 과 서버 키에서 뽑은 값이다 */

	/* 공개키 기기 (devices.conf 의 p256:<공개키>, 프로토콜 v8). 0 이면 key 를 목록에 적은 공유 키 기기다. */
	uint8_t pub[VPN_PUB_LEN_WIRE];
	uint8_t has_pub;
	struct in_addr tun_ip;

	/* 이 기기에 요구하는 포스처. 못 미치면 터널에 들이지 않는다. */
	posture_req_t require;

	/* 이 기기의 역할 (tag=eng). ACL 규칙이 이것으로 기기를 고른다 (policy.h). */
	tag_set_t tags;

	/* 커넥터라면 그것이 맡은 내부망 (connector=10.101.0.0/16, connector=fd00:10::/64). 비어 있으면
	 * 일반 기기다. IPv4 와 IPv6 를 함께 적는다 (ADR 0018). server.c 의 "커넥터" 주석. */
	struct device_net {
		ip_addr_t net;
		uint8_t bits;
	} connector[CONNECTOR_MAX_NETS];
	uint8_t n_connector;

	/* 서명이 맞는 AUTH 로 마지막에 쓴 nonce 의 발급 시각 (CLOCK_MONOTONIC 마이크로초). 그보다
	 * 늦게 발급된 nonce 만 받는다 — 엿들은 AUTH 를 다시 보내도 세션이 또 열리지 않는다. nonce 자체는
	 * 서버가 기억하지 않는다 (server.c 의 nonce_check). */
	uint64_t nonce_used;

	/* 서버 키 회전 중 이 기기가 올린 새 공개키 (rotate.h). 기기 목록을 다시 읽으면 rotate_apply 가
	 * 다시 채운다. */
	uint8_t rot_pub[VPN_PUB_LEN_WIRE];
	uint8_t has_rot;
} device_t;

/* 기기 max 대를 담을 표를 잡고 비운다 (1..DEVICES_LIMIT). 이미 잡은 크기와 같으면 비우기만 한다.
 * 메모리가 없거나 범위 밖이면 -1. */
int device_init(int max);

/* device_init 에 준 수. */
int device_capacity(void);

/* 읽은 기기 수를 돌려준다. 파일을 못 읽거나 형식이 틀리면 -1 이고, 그때는 이전에
 * 읽어 둔 목록이 그대로 남는다. 진행 중이던 핸드셰이크의 nonce 는 사라진다. */
int device_load(const char *path);

device_t *device_find(const uint8_t id[DEVICE_ID_LEN]);
device_t *device_find_ip(struct in_addr tun_ip);

/* 보고된 포스처가 이 기기의 정책을 채우면 1. */
int device_posture_ok(const device_t *dev, const posture_report_t *posture);

/* 기기 줄의 터널 IP 뒤에 오는 단어 하나 — 포스처 조건, tag=<이름>, connector=<대역>. 등록
 * 대기 목록(enroll.c)도 같은 단어를 받는다. 모르는 단어거나 이름 / 대역이 틀리면 -1. */
int device_token_parse(const char *tok, device_t *d);

/* dst 를 맡은 커넥터 기기. 없으면 NULL. 대역이 겹치면 더 좁은 쪽이 맡는다. */
/* dst 를 맡은 커넥터 (ADR 0017). 가장 긴 접두어로 맡은 커넥터들이 후보이고, 그중 alive 가 1 인 것에서
 * (src, dst, 기기 ID) 의 hash 가 가장 큰 것을 고른다. 같은 쌍은 늘 같은 커넥터로 가고, 하나가 빠지면
 * 그 커넥터의 쌍만 옮긴다. 맡은 커넥터가 없으면 *matched 가 0, 있지만 살아 있는 것이 없으면 *matched 가
 * 1 이고 NULL 이다. */
const device_t *device_connector_for(const ip_addr_t *src, const ip_addr_t *dst,
		int (*alive)(const device_t *dev), int *matched);

/* dst 가 이 커넥터가 맡은 대역 안이면 1. 주소족이 다른 대역에는 맞지 않는다. */
int device_connector_has(const device_t *dev, const ip_addr_t *dst);

/* 로그에 쓸 ID 문자열. dst 는 DEVICE_ID_STRLEN 이상이어야 한다. */
#define DEVICE_ID_STRLEN (DEVICE_ID_LEN * 2 + 1)
const char *device_id_str(const uint8_t id[DEVICE_ID_LEN], char *dst);

void device_dump(void);

int device_count(void);

#endif
