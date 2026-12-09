#ifndef ROTATE_H
#define ROTATE_H

/* 서버 키 회전 (docs/decisions/0013-server-key-rotation.md, 프로토콜 v12).
 *
 * 회전하는 동안 서버는 키를 둘 가진다: 지금 키(-k 의 파일)와 다음 키(그 경로 + ".next"). 기기는
 * 지금 키로 연 세션 안에서 새 키 쌍을 만들어 그 공개키를 ROTATE 로 올리고, 서버는 그것을 기기 목록이
 * 아니라 따로 둔 파일(기기 목록 경로 + ".next")에 덧붙인다:
 *
 *   next <다음 서버 공개키 128 hex>
 *   <id 32 hex> <새 기기 공개키 128 hex>
 *   ...
 *
 * 기기 목록을 다시 읽지 않는다 — 다시 읽으면 쓰기 잠금 아래에서 파일 전체를 읽고, 진행 중인
 * 핸드셰이크의 nonce 가 모두 무효가 된다. 관리 도구(ztgate_ctl serverkey_rotate_*)가 시작과 끝을 한다.
 *
 * 첫 줄의 공개키로 상태를 정한다:
 *   다음 키와 같다     회전 중. 줄들은 기기마다의 기록이고 keepalive 답(rot_info)에 실린다.
 *   지금 키와 같다     끝냈는데 아직 기기 목록에 합치지 않았다. 줄들의 공개키로 기기의 공개키를 덮는다.
 *   어느 것도 아니다   지난 회전의 것이다. 쓰지 않는다.
 * 다음 키가 있는데 파일이 없으면 서버가 첫 줄만 써서 만든다. */

#include <stdint.h>

#include "proto.h"
#include "device.h"

/* 다음 키와 기록 파일을 (다시) 읽고 지금 기기 목록에 붙인다. 뜰 때와 SIGHUP 에, 기기 목록보다 먼저
 * 부른다 (기기 목록을 읽으면 rotate_apply 가 다시 붙인다). key_path 가 NULL 이면 회전하지 않는다.
 * 회전 중이면 1, 아니면 0, 파일이 틀렸으면 -1 (회전은 꺼진다). */
int rotate_load(const char *key_path, const char *device_path);

/* 읽어 둔 기록을 지금 기기 목록의 행에 붙인다. device_load 가 끝에 부른다. */
void rotate_apply(void);

/* 회전 중이면 1. */
int rotate_active(void);

/* 이 기기에 보낼 rot_info. 회전 중이 아니거나 공유 키 기기면 active = 0. */
void rotate_info(const device_t *dev, rot_info_t *out);

#define ROTATE_RECORDED	0	/* 기록했다 (같은 공개키가 이미 있었던 것도) */
#define ROTATE_IDLE	1	/* 회전 중이 아니거나 공유 키 기기다 */
#define ROTATE_BAD	(-1)	/* P-256 위의 점이 아니다 */
#define ROTATE_CONFLICT	(-2)	/* 이미 다른 공개키를 기록했다 */
#define ROTATE_IO	(-3)	/* 파일에 쓰지 못했거나 표가 찼다 */

/* 기기가 ROTATE 로 올린 새 공개키. 쓰기 잠금 아래에서 부른다. */
int rotate_record(device_t *dev, const uint8_t pub[VPN_PUB_LEN_WIRE]);

#endif
