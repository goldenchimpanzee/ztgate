/* 밖에서 들어오는 바이트를 읽는 파서들의 퍼저. 첫 바이트가 대상을 고르고, 나머지가 입력이다.
 *
 *   clang -fsanitize=fuzzer,address,undefined ...   libFuzzer 로 (CI 의 fuzz 작업)
 *   gcc -DFUZZ_STANDALONE -fsanitize=address ...    파일들을 한 번씩 돌린다 (재현용)
 *
 * 대상: 헤더 / 데이터 / 포스처 / 터널 설정 디코더, 터널 안 IP 패킷(ip_parse), 흐름 표(-F)가 서버 쪽에서 온 패킷과
 * 그 안에 담긴 ICMP / ICMPv6 오류의 원래 패킷을 읽는 것, JSON 파서와 꺼내 쓰는 함수, devices.conf, acl.conf, dns.conf.
 * 서버가 인증 전에 읽는 것, 터널 너머에서 오는 것, 관리자가 고친 파일을 다시 읽는 것이다.
 *
 * 첫 바이트 % 7 이 대상이고, 5 와 6 은 첫 바이트 / 7 의 홀짝으로 한 번 더 나뉜다: 5 는 ip_parse, 12 는 흐름 표,
 * 6 은 devices.conf / acl.conf(둘째 바이트의 홀짝), 13 은 dns.conf. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "proto.h"
#include "json.h"
#include "policy.h"
#include "device.h"
#include "acl.h"
#include "ippkt.h"
#include "flow.h"
#include "dns.h"

#define TOKENS 128

static void fuzz_json(const char *s, size_t n)
{
	json_tok_t t[TOKENS];
	char out[256];
	int64_t v;
	int count = json_parse(s, n, t, TOKENS);

	if (count <= 0) {
		return;
	}
	for (int i = 0; i < count; i++) {
		json_string(s, t, i, out, sizeof(out));
		json_int64(s, t, i, &v);
		json_eq(s, t, i, "ES256");
	}
	if (t[0].type == JSON_OBJECT) {
		json_get(s, t, 0, "kid");
		json_get(s, t, 0, "exp");
	}
}

/* 파일을 읽는 로더는 경로를 받으므로 입력을 임시 파일에 써서 넘긴다. */
static void fuzz_file(int (*load)(const char *), const uint8_t *data, size_t n)
{
	char path[] = "/tmp/ztgate-fuzz-XXXXXX";
	int fd = mkstemp(path);

	if (fd < 0) {
		return;
	}
	if (write(fd, data, n) == (ssize_t)n) {
		load(path);
	}
	close(fd);
	unlink(path);
}

/* 주소 파일(-H) 없이 읽는다. host= 규칙은 이름만 확인하고 주소는 붙지 않는다. */
static int acl_load_alone(const char *path)
{
	return acl_load(path, NULL);
}

static void fuzz_tokens(const char *line)
{
	posture_req_t pr;
	user_req_t ur;
	tag_set_t tags;
	device_t dev;

	memset(&dev, 0, sizeof(dev));
	posture_req_parse(line, &pr);
	user_req_parse(line, &ur);
	tag_parse(line, &tags);
	device_token_parse(line, &dev);
	user_name_valid(line);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct msg_header h;
	struct data_header d;
	struct posture_report p;
	net_config_t c;
	char *s;

	if (size < 1) {
		return 0;
	}
	const uint8_t *in = data + 1;
	size_t n = size - 1;

	switch (data[0] % 7) {
	case 0:
		msg_decode(in, n, &h);
		break;
	case 1:
		data_decode(in, n, &d);
		break;
	case 2:
		posture_decode(in, n, &p);
		break;
	case 3:
		net_config_decode(in, n, &c, PROTOCOL_VERSION_IPV6 - (data[0] / 7) % 2);
		{
			/* v12 의 KEEPALIVE 답: rot 부분을 떼고 남은 것이 설정이다. */
			rot_info_t r;
			int k = rot_decode(in, n, &r);

			if (k > 0) {
				net_config_decode(in + k, n - (size_t)k, &c, PROTOCOL_VERSION_ROTATE);
			}
		}
		break;
	case 5: {
		/* 클라이언트가 보낸 터널 안 패킷. 결과를 다시 써 보아 읽은 범위 밖을 가리키지 않는지도 본다. */
		ip_pkt_t pk;
		char a[IPPKT_ADDR_STRLEN];

		if ((data[0] / 7) % 2) {
			/* 흐름 표: 같은 바이트를 클라이언트가 보낸 것으로 적고, 서버 쪽에서 온 것으로 판정한다. 오류
			 * 패킷이면 그 안의 원래 패킷을 읽는다. 판정 결과는 보지 않는다 (읽는 범위만 본다). */
			if (!flow_enabled()) {
				flow_enable();
			}
			flow_outbound(in, (int)n);
			flow_inbound_ok(in, (int)n);
			break;
		}
		if (ip_parse(in, n, &pk) == 0) {
			if (pk.l4_off >= 0 && (size_t)pk.l4_off > n) {
				abort();
			}
			ip_addr_str(&pk.src, a);
			ip_prefix_match(&pk.src, &pk.dst, pk.proto);
		}
		break;
	}
	case 4:
		/* 파서는 길이를 받지만, NUL 로 끝나지 않는 버퍼에서 더 읽지 않는지도 본다 */
		s = malloc(n ? n : 1);
		if (s != NULL) {
			memcpy(s, in, n);
			fuzz_json(s, n);
			free(s);
		}
		break;
	default:
		if ((data[0] / 7) % 2) {
			fuzz_file(dns_load, in, n);
			break;
		}
		s = malloc(n + 1);
		if (s != NULL) {
			memcpy(s, in, n);
			s[n] = '\0';
			fuzz_tokens(s);
			free(s);
		}
		if (n > 0 && in[0] & 1) {
			acl_init(RULES_DEFAULT);
			fuzz_file(acl_load_alone, in, n);
		}
		else {
			device_init(DEVICES_DEFAULT);
			fuzz_file(device_load, in, n);
		}
		break;
	}
	return 0;
}

#ifdef FUZZ_STANDALONE
/* 인자로 준 파일마다 한 번. 인자가 없으면 정해진 씨앗에서 만든 무작위 입력을 돈다. */
int main(int argc, char **argv)
{
	static uint8_t buf[1 << 16];

	if (argc > 1) {
		for (int i = 1; i < argc; i++) {
			FILE *f = fopen(argv[i], "rb");
			size_t n;

			if (f == NULL) {
				perror(argv[i]);
				return 1;
			}
			n = fread(buf, 1, sizeof(buf), f);
			fclose(f);
			LLVMFuzzerTestOneInput(buf, n);
		}
		return 0;
	}
	srand(1);
	for (int i = 0; i < 20000; i++) {
		size_t n = (size_t)(rand() % 600);

		for (size_t j = 0; j < n; j++) {
			buf[j] = (uint8_t)rand();
		}
		LLVMFuzzerTestOneInput(buf, n);
	}
	return 0;
}
#endif
