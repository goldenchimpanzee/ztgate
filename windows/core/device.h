#ifndef DEVICE_H
#define DEVICE_H

/* 기기 신원.
 *
 * 지금까지 서버는 "터널 IP 를 자칭한 누군가"만 알았다. 기기마다 고유한 ID 와
 * 비밀 키를 하나씩 주고 서버에 등록해 두면, 서버는 접속한 쪽이 등록된 그 기기인지
 * 확인할 수 있다. ID 는 이름표라 공개돼도 되고, 키는 이 기기와 서버만 안다.
 *
 * 등록(enroll)은 기기에서 한 번 한다. 여기서 만든 ID 와 키를 관리자가 서버의
 * 기기 목록에 옮겨 적는다. */

#include <stdint.h>

#include "proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct device {
	uint8_t id[DEVICE_ID_LEN];
	uint8_t key[AUTH_KEY_LEN];

	/* 등록 코드로 올라갈 때 받은 서버 공개키 (v9). 핸드셰이크에서 서버가 내미는 공개키가 이것과
	 * 다르면 답하지 않는다 — 사이에 낀 쪽이 바꿔 끼운 공개키로 감싼 기기 ID 를 보지 못하게.
	 * 손으로 올린 기기에는 없다. 비밀이 아니라서 DPAPI 로 감싸지 않는다. */
	uint8_t server_pub[VPN_PUB_LEN_WIRE];
	uint8_t has_server_pub;

	/* 고정 비밀키가 TPM 에 있다 (tpm.h). 그러면 key 는 저장하지 않고 읽을 때마다 TPM 으로 뽑는다. */
	uint8_t tpm;
	wchar_t tpm_name[40];

	/* 서버 키 회전 (docs/decisions/0013-server-key-rotation.md). 서버가 다음 키를 알리면 새 키 쌍을 만들어
	 * 그 공개키(next_pub)를 서버에 올리고, 다음 서버 공개키로 뽑은 기기 키를 여기에 둔다. 서버가 다음 키로
	 * CHALLENGE 를 내밀면 이것으로 답하고, 수락되면 지금 신원이 된다 (device_promote). */
	uint8_t next_key[AUTH_KEY_LEN];
	uint8_t next_server_pub[VPN_PUB_LEN_WIRE];
	uint8_t next_pub[VPN_PUB_LEN_WIRE];
	uint8_t has_next;
	uint8_t next_tpm;
	wchar_t next_tpm_name[40];
} device_t;

/* PC 의 신원인가 (device_use_machine_store). TPM 키도 같은 쪽에 둔다. */
int device_machine_store(void);

/* 등록에 쓸 TPM 키를 새 이름으로 만든다 (지금 신원의 키는 건드리지 않는다). 공개키를 pub 에. TPM 이
 * 없거나 실패하면 -1 — 그때는 소프트웨어 키로 등록한다. */
int device_tpm_begin(device_t *dev, uint8_t pub[VPN_PUB_LEN_WIRE]);

/* 등록이 끝났다. ok 면 dev 의 TPM 키로 기기 키를 뽑아 key 에 채우고(저장 전에), 아니면 만든 키를 지운다. */
int device_tpm_finish(device_t *dev, int ok);

#define DEVICE_OK		0
#define DEVICE_NOT_ENROLLED	1
#define DEVICE_ERROR		(-1)

/* 신원을 사용자 계정이 아니라 PC 에 둔다 (서비스용). 다른 함수를 부르기 전에 한 번 부른다. */
void device_use_machine_store(void);

/* 저장된 신원을 읽는다. */
int device_load(device_t *out);

/* 새 ID 와 키를 만들기만 한다. 저장하지 않는다. */
int device_generate(device_t *out);

/* 신원을 저장한다. 이미 있으면 덮어쓴다. 다음 신원(서버 키 회전)이 남아 있으면 지운다.
 *
 * 만드는 것과 저장하는 것을 나눈 것은 등록 코드 때문이다. 서버가 받아 준 뒤에 저장해야
 * 한다. 먼저 저장하면 서버에 닿지 못했을 때 예전 신원은 지워졌고 새 신원은 어디에도
 * 등록되지 않은 채로 남는다. */
int device_save(const device_t *dev);

/* 서버의 다음 공개키에 맞춘 새 키 쌍을 만들어(지금 신원이 TPM 이면 TPM 에) next_* 를 채우고 저장한다.
 * 지금 신원은 그대로다. 앞서 만든 다음 신원이 있으면 갈아 치운다. */
int device_next_make(device_t *dev, const uint8_t next_server_pub[VPN_PUB_LEN_WIRE]);

/* 다음 신원을 지금 신원으로 저장한다 (서버가 다음 키로 수락한 뒤). dev 도 그렇게 바뀐다. */
int device_promote(device_t *dev);

/* 새 ID 와 키를 만들어 저장한다. 이미 있으면 덮어쓴다 — 서버에 등록된 예전 키는
 * 더 이상 맞지 않게 되므로 호출자가 사용자에게 확인받아야 한다. */
int device_enroll(device_t *out);

#ifdef __cplusplus
}
#endif

#endif
