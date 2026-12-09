#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tunnel.h"
#include "posture.h"
#include "crypt.h"
#include "device.h"
#include "tpm.h"
#include "dpop.h"
#include "update.h"
#include "invite.h"
#include "preset.h"
#include "secdir.h"
#include "wfp.h"
#include "ippkt.h"

static HANDLE stop_event;

static BOOL WINAPI on_console_ctrl(DWORD type)
{
	(void)type;
	SetEvent(stop_event);
	return TRUE;
}

static void on_log(void *ctx, const char *line)
{
	(void)ctx;
	printf("%s\n", line);
	fflush(stdout);
}

static const char *state_name(uint8_t state)
{
	switch (state) {
	case POSTURE_ON:	return "on";
	case POSTURE_OFF:	return "off";
	default:		return "unknown";
	}
}

/* 서버에 접속하지 않고 이 단말의 포스처만 읽어 찍는다. 어댑터를 만들지 않으므로
 * 관리자 권한이 필요 없다. */
static int print_posture(void)
{
	posture_t p;

	posture_collect(&p);

	if (p.os_build != 0) {
		printf("os         %u.%u.%u\n", p.os_major, p.os_minor, p.os_build);
	} else {
		printf("os         unknown\n");
	}
	printf("firewall   %s\n", state_name(p.firewall));
	printf("antivirus  %s\n", state_name(p.antivirus));
	printf("disk       %s (BitLocker on the system drive)\n", state_name(p.disk));

	return 0;
}

/* 서버는 OpenSSL, 여기는 CNG 로 서로 다른 구현을 쓴다. 양쪽이 같은 표준 벡터를 통과하는
 * 것이 "서로의 패킷을 열 수 있다"의 근거다. 벡터와 검사는 secure.c 에 하나만 있고
 * 서버의 `vpn_server selftest` 도 같은 것을 돌린다. */
static int st(const char *name, int ok)
{
	printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
	return !ok;
}

/* 서버 목록의 글자 확인과 초대 링크 풀기. 둘 다 사람이 적거나 붙여 넣은 것을 받는 경계다. */
static int parse_selftest(void)
{
	invite_t inv;
	int failed = 0;

	failed |= st("servers: name and ip", tunnel_check_servers(L"vpn.example.com, 10.0.0.11") == 2);
	failed |= st("servers: ipv6", tunnel_check_servers(L"[2001:db8::10],2001:db8::11") == 2);
	failed |= st("servers: four", tunnel_check_servers(L"a,b,c,d") == 4);
	failed |= st("servers: five", tunnel_check_servers(L"a,b,c,d,e") == -1);
	failed |= st("servers: bad characters", tunnel_check_servers(L"vpn!1.example.com") == -1 &&
			tunnel_check_servers(L"vpn_1.corp") == 1);
	failed |= st("servers: dash at the edge", tunnel_check_servers(L"-vpn.example.com") == -1 &&
			tunnel_check_servers(L"vpn-.example.com") == -1);
	failed |= st("servers: empty label", tunnel_check_servers(L"vpn..example.com") == -1);
	failed |= st("servers: empty", tunnel_check_servers(L" , ") == -1);

	failed |= st("invite: link", invite_parse(L"ztgate://enroll?server=vpn.example.com&port=9000&code=7K2QF-9XWM4", &inv) == 0 &&
			wcscmp(inv.servers, L"vpn.example.com") == 0 && inv.port == 9000 && strcmp(inv.code, "7K2QF-9XWM4") == 0);
	failed |= st("invite: upper case, list", invite_parse(L"\"ZTGATE://ENROLL?CODE=AB&SERVER=VPN1.EXAMPLE.COM%2C10.0.0.2&PORT=443\"", &inv) == 0 &&
			wcscmp(inv.servers, L"VPN1.EXAMPLE.COM,10.0.0.2") == 0 && inv.port == 443);
	failed |= st("invite: unknown key", invite_parse(L"ztgate://enroll?server=a&port=1&code=x&v=2", &inv) == 0);
	failed |= st("invite: missing code", invite_parse(L"ztgate://enroll?server=a&port=1", &inv) == -1);
	failed |= st("invite: bad port", invite_parse(L"ztgate://enroll?server=a&port=70000&code=x", &inv) == -1);
	failed |= st("invite: bad server", invite_parse(L"ztgate://enroll?server=a%20b%21&port=1&code=x", &inv) == -1);
	failed |= st("invite: plus in value", invite_parse(L"ztgate://enroll?server=a+b&port=1&code=x", &inv) == -1);
	failed |= st("invite: %20 in server", invite_parse(L"ztgate://enroll?server=a.com%20b.com&port=1&code=x", &inv) == -1);
	failed |= st("invite: %00 in server", invite_parse(L"ztgate://enroll?server=a.com%00evil&port=1&code=x", &inv) == -1);
	failed |= st("invite: %00 in code", invite_parse(L"ztgate://enroll?server=a&port=1&code=AB%00CD", &inv) == -1);
	failed |= st("invite: control char", invite_parse(L"ztgate://enroll?server=a&port=1&code=AB%0ACD", &inv) == -1);
	failed |= st("invite: other scheme", invite_parse(L"https://enroll?server=a&port=1&code=x", &inv) == -1);
	return failed;
}

/* DPoP 증명의 htm / htu 는 IPC 로 받은 글자를 서명할 JSON 에 넣는다. 키를 열기 전에 거절하므로
 * 이 시험은 키를 만들지 않는다. */
static int dpop_selftest(void)
{
	char proof[2048];
	int failed = 0;

	failed |= st("dpop: quote in htu", dpop_make_proof(0, "POST",
			"https://rs.example/x\",\"htm\":\"GET", NULL, 0, proof, sizeof(proof)) < 0);
	failed |= st("dpop: backslash in htu", dpop_make_proof(0, "POST",
			"https://rs.example/x\\", NULL, 0, proof, sizeof(proof)) < 0);
	failed |= st("dpop: control char in htm", dpop_make_proof(0, "PO\nST",
			"https://rs.example/x", NULL, 0, proof, sizeof(proof)) < 0);
	return failed;
}

/* GUI 가 화면에 무엇을 보이는가. 서버가 판정한 값과 화면이 다르면 사용자는 무엇을 고칠지 모른다. */
static int pick_selftest(void)
{
	const posture_t local = { 10, 0, 26200, POSTURE_ON, POSTURE_ON, POSTURE_UNKNOWN };
	posture_report_t sent = { 26200, POSTURE_STATE_ON, POSTURE_STATE_OFF, POSTURE_STATE_OFF, 0 };
	posture_t out;
	int failed = 0;

	posture_pick(&out, &local, &sent);
	failed |= st("posture: service value wins", out.disk == POSTURE_OFF && out.antivirus == POSTURE_OFF &&
			out.firewall == POSTURE_ON && out.os_build == 26200);
	failed |= st("posture: os version kept", out.os_major == 10 && out.os_minor == 0);

	posture_pick(&out, &local, NULL);
	failed |= st("posture: local without service", memcmp(&out, &local, sizeof(out)) == 0);

	sent.os_build = 0;
	sent.disk = 7;
	posture_pick(&out, &local, &sent);
	failed |= st("posture: service unknowns", out.os_build == 0 && out.os_major == 0 && out.disk == POSTURE_UNKNOWN);
	return failed;
}

static int is_command(const char *word)
{
	static const char *const commands[] = { "posture", "selftest", "device", "dpop-proof", "tpm-selftest", "enroll" };

	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		if (strcmp(word, commands[i]) == 0) {
			return 1;
		}
	}
	return 0;
}

static int selftest(void)
{
	return crypt_selftest() | update_selftest() | parse_selftest() | preset_selftest() | pick_selftest() | dpop_selftest() |
		secdir_selftest() | wfp_selftest() | ip_selftest() | net_config_selftest();
}

static void print_hex(const char *label, const uint8_t *buf, size_t len)
{
	size_t i;

	printf("%s", label);
	for (i = 0; i < len; i++) {
		printf("%02x", buf[i]);
	}
	printf("\n");
}

static int show_device(void)
{
	device_t dev;
	int ret;

	ret = device_load(&dev);
	if (ret == DEVICE_NOT_ENROLLED) {
		printf("not enrolled (run: vpn_client enroll)\n");
		return 1;
	}
	if (ret != DEVICE_OK) {
		fprintf(stderr, "device identity is unreadable\n");
		return 1;
	}

	/* 키는 등록할 때 한 번만 보여 준다. */
	print_hex("device id  ", dev.id, sizeof(dev.id));
	printf("device key %s\n", dev.tpm ? "in the TPM" : "DPAPI");
	printf("server key %s\n", dev.has_server_pub ? "pinned" : "not pinned");
	SecureZeroMemory(&dev, sizeof(dev));

	return 0;
}

/* 이 기기의 ID 와 키를 만들고 서버에 등록할 값을 찍는다. */
static int enroll(int force)
{
	device_t dev;

	if (!force && device_load(&dev) != DEVICE_NOT_ENROLLED) {
		SecureZeroMemory(&dev, sizeof(dev));
		fprintf(stderr, "already enrolled. a new key invalidates the one registered on the server.\n");
		fprintf(stderr, "to replace it anyway: vpn_client enroll --force\n");
		return 1;
	}

	if (device_enroll(&dev) != DEVICE_OK) {
		fprintf(stderr, "enroll failed: %lu\n", GetLastError());
		return 1;
	}

	printf("enrolled. register these on the server (the key is shown only once):\n");
	print_hex("device id  ", dev.id, sizeof(dev.id));
	print_hex("key        ", dev.key, sizeof(dev.key));
	SecureZeroMemory(&dev, sizeof(dev));

	return 0;
}

/* 관리자가 준 등록 코드로 서버에 이 기기를 올린다. ID 와 키를 손으로 옮기지 않는다.
 *
 * 신원은 서버가 받아 준 뒤에 저장한다. 먼저 저장하면 서버에 닿지 못했을 때 예전 신원은
 * 지워졌고 새 신원은 어디에도 등록되지 않은 채로 남는다. */
static int enroll_with_code(const char *server, const char *port, const char *code, int force)
{
	tunnel_config_t cfg;
	device_t dev;
	HANDLE stop;
	char *end;
	long port_num;
	int ret = 1;
	int r;

	if (!force && device_load(&dev) != DEVICE_NOT_ENROLLED) {
		SecureZeroMemory(&dev, sizeof(dev));
		fprintf(stderr, "already enrolled. a new key invalidates the one registered on the server.\n");
		fprintf(stderr, "to replace it anyway, add --force\n");
		return 1;
	}

	memset(&cfg, 0, sizeof(cfg));
	cfg.on_log = on_log;

	if (MultiByteToWideChar(CP_ACP, 0, server, -1, cfg.servers, TUNNEL_SERVERS_LEN) == 0 ||
			tunnel_check_servers(cfg.servers) < 0) {
		fprintf(stderr, "invalid server : %s\n", server);
		return 1;
	}
	port_num = strtol(port, &end, 10);
	if (*end != '\0' || port_num <= 0 || port_num > 65535) {
		fprintf(stderr, "invalid port : %s\n", port);
		return 1;
	}
	cfg.server_port = (uint16_t)port_num;

	if (device_generate(&dev) != DEVICE_OK) {
		fprintf(stderr, "could not create a device identity\n");
		return 1;
	}

	stop = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!stop) {
		SecureZeroMemory(&dev, sizeof(dev));
		return 1;
	}

	{
		uint8_t tpub[VPN_PUB_LEN_WIRE];
		const int tpm = device_tpm_begin(&dev, tpub) == 0;

		printf("device key: %s\n", tpm ? "in the TPM" : "software (no TPM), kept with DPAPI");
		r = tunnel_enroll(&cfg, code, dev.id, dev.key, dev.server_pub, tpm ? tpub : NULL, stop);
		dev.has_server_pub = r == TUNNEL_ENROLL_OK;
		if (device_tpm_finish(&dev, r == TUNNEL_ENROLL_OK) < 0) {
			fprintf(stderr, "the TPM could not derive the device key\n");
			r = TUNNEL_ENROLL_ERROR;
		}
	}
	CloseHandle(stop);

	switch (r) {
	case TUNNEL_ENROLL_OK:
		if (device_save(&dev) != DEVICE_OK) {
			/* 서버에는 올라갔는데 이 PC 에 남기지 못했다. 그 등록은 쓸 수 없다. */
			fprintf(stderr, "the server accepted the device but the identity could not be stored here.\n");
			fprintf(stderr, "ask the administrator to remove the device and issue a new code.\n");
			break;
		}
		printf("enrolled.\n");
		print_hex("device id  ", dev.id, sizeof(dev.id));
		ret = 0;
		break;
	case TUNNEL_ENROLL_BAD_CODE:
		fprintf(stderr, "that is not an enrollment code (25 letters and digits)\n");
		break;
	case TUNNEL_ENROLL_NO_RESPONSE:
		fprintf(stderr, "no answer from the server\n");
		break;
	case TUNNEL_ENROLL_REJECTED:
		fprintf(stderr, "the server does not accept this code: mistyped, expired or already used\n");
		break;
	case TUNNEL_ENROLL_CONFLICT:
		fprintf(stderr, "the server already has this device or the address reserved for it\n");
		break;
	case TUNNEL_ENROLL_SERVER_FAILED:
		fprintf(stderr, "the server could not save the device\n");
		break;
	default:
		fprintf(stderr, "enrollment failed\n");
		break;
	}

	SecureZeroMemory(&dev, sizeof(dev));

	return ret;
}

/* 저장된 기기 신원을 설정에 싣는다. 등록하지 않은 기기는 서버가 어차피 거절하므로
 * 패킷을 보내기 전에 여기서 멈추고 무엇을 해야 하는지 알려 준다. */
static int load_identity(tunnel_config_t *cfg)
{
	device_t dev;
	int ret;

	ret = device_load(&dev);
	if (ret == DEVICE_NOT_ENROLLED) {
		fprintf(stderr, "this device is not enrolled. run: vpn_client enroll\n");
		return -1;
	}
	if (ret != DEVICE_OK) {
		fprintf(stderr, "device identity is unreadable\n");
		return -1;
	}

	memcpy(cfg->device_id, dev.id, sizeof(cfg->device_id));
	memcpy(cfg->device_key, dev.key, sizeof(cfg->device_key));
	memcpy(cfg->server_pub, dev.server_pub, sizeof(cfg->server_pub));
	cfg->has_server_pub = dev.has_server_pub;
	SecureZeroMemory(&dev, sizeof(dev));

	return 0;
}

int main(int argc, char *argv[])
{
	tunnel_config_t cfg;
	WSADATA wsa;
	char *end;
	long server_port;
	int ret = 1;

	if (argc == 2 && strcmp(argv[1], "posture") == 0) {
		return print_posture();
	}
	if (argc == 2 && strcmp(argv[1], "selftest") == 0) {
		return selftest();
	}
	if (argc == 2 && strcmp(argv[1], "device") == 0) {
		return show_device();
	}
	/* 이 사용자의 DPoP 키로 LOGIN 증명 한 줄 (token 의 ath). 서버의 verify-token 으로 맞춰 보는 데 쓴다. */
	if (argc == 3 && strcmp(argv[1], "dpop-proof") == 0) {
		char proof[1024];

		if (dpop_make_proof(0, DPOP_HTM, DPOP_HTU, argv[2], strlen(argv[2]), proof, sizeof(proof)) < 0) {
			fprintf(stderr, "cannot make a DPoP proof\n");
			return 1;
		}
		printf("%s\n", proof);
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "tpm-selftest") == 0) {
		int r = tpm_selftest();

		printf("tpm ecdh %s\n", r == 0 ? "ok (same secret as software)" : r == 1 ? "unavailable (no TPM)" : "FAILED");
		return r < 0 ? 1 : 0;
	}
	if ((argc == 5 || argc == 6) && strcmp(argv[1], "enroll") == 0) {
		if (argc == 6 && strcmp(argv[5], "--force") != 0) {
			fprintf(stderr, "usage: %s enroll <server> <port> <code> [--force]\n", argv[0]);
			return 1;
		}
		if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
			fprintf(stderr, "WSAStartup failed\n");
			return 1;
		}
		ret = enroll_with_code(argv[2], argv[3], argv[4], argc == 6);
		WSACleanup();
		return ret;
	}
	/* 관리자가 보낸 초대 링크 하나로 (invite.h). */
	if ((argc == 3 || argc == 4) && strcmp(argv[1], "enroll") == 0 && _strnicmp(argv[2], "ztgate:", 7) == 0) {
		wchar_t link[1024];
		invite_t inv;
		char servers[TUNNEL_SERVERS_LEN * 3], port[8];

		if (argc == 4 && strcmp(argv[3], "--force") != 0) {
			fprintf(stderr, "usage: %s enroll <invite-link> [--force]\n", argv[0]);
			return 1;
		}
		if (MultiByteToWideChar(CP_ACP, 0, argv[2], -1, link, 1024) == 0 || invite_parse(link, &inv) < 0 ||
				WideCharToMultiByte(CP_ACP, 0, inv.servers, -1, servers, sizeof(servers), NULL, NULL) == 0) {
			fprintf(stderr, "not an invite link (ztgate://enroll?server=...&port=...&code=...)\n");
			return 1;
		}
		snprintf(port, sizeof(port), "%u", inv.port);
		if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
			fprintf(stderr, "WSAStartup failed\n");
			return 1;
		}
		ret = enroll_with_code(servers, port, inv.code, argc == 4);
		SecureZeroMemory(&inv, sizeof(inv));
		WSACleanup();
		return ret;
	}
	if ((argc == 2 || argc == 3) && strcmp(argv[1], "enroll") == 0) {
		if (argc == 3 && strcmp(argv[2], "--force") != 0) {
			fprintf(stderr, "usage: %s enroll [--force]\n", argv[0]);
			return 1;
		}
		return enroll(argc == 3);
	}

	/* 명령 이름은 어댑터 이름으로 받지 않는다. 인자 수를 틀린 `enroll <server> <port>` 가 어댑터 "enroll" 의
	 * 터널이 되지 않게. */
	if (argc != 4 || is_command(argv[1])) {
		fprintf(stderr, "usage: %s <adapter-name> <server[,server...]> <port>\n", argv[0]);
		fprintf(stderr, "       %s posture\n", argv[0]);
		fprintf(stderr, "       %s selftest\n", argv[0]);
		fprintf(stderr, "       %s enroll <server> <port> <code> [--force]      enroll with a code from the administrator\n", argv[0]);
		fprintf(stderr, "       %s enroll <invite-link> [--force]                 the same, from a ztgate://enroll?... link\n", argv[0]);
		fprintf(stderr, "       %s enroll [--force]                             print an id and key to register by hand\n", argv[0]);
		fprintf(stderr, "       %s device\n", argv[0]);
		fprintf(stderr, "       %s tpm-selftest                                  TPM ECDH against the software one\n", argv[0]);
		fprintf(stderr, "       %s dpop-proof <token>                            a LOGIN DPoP proof with this user's key\n", argv[0]);
		fprintf(stderr, " e.g. %s ztgate vpn.example.com 9000\n", argv[0]);
		fprintf(stderr, " the tunnel address and the routes come from the server\n");
		fprintf(stderr, " enroll and device use this user's own identity (HKCU), not the service's that the GUI\n");
		fprintf(stderr, " uses; for that one see `vpn_service ctl status`\n");
		return 1;
	}

	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		fprintf(stderr, "WSAStartup failed\n");
		return 1;
	}

	memset(&cfg, 0, sizeof(cfg));
	cfg.log_packets = 1;
	cfg.on_log = on_log;

	if (MultiByteToWideChar(CP_ACP, 0, argv[1], -1, cfg.adapter_name, TUNNEL_ADAPTER_NAME_LEN) == 0) {
		fprintf(stderr, "invalid adapter name : %s\n", argv[1]);
		goto out;
	}

	/* 서버 여럿: vpn.example.com,10.0.0.11 (tunnel.h 의 TUNNEL_SERVERS_MAX) */
	if (MultiByteToWideChar(CP_ACP, 0, argv[2], -1, cfg.servers, TUNNEL_SERVERS_LEN) == 0 ||
			tunnel_check_servers(cfg.servers) < 0) {
		fprintf(stderr, "invalid server : %s\n", argv[2]);
		goto out;
	}

	server_port = strtol(argv[3], &end, 10);
	if (*end != '\0' || server_port <= 0 || server_port > 65535) {
		fprintf(stderr, "invalid port : %s\n", argv[3]);
		goto out;
	}
	cfg.server_port = (uint16_t)server_port;

	if (load_identity(&cfg) < 0) {
		goto out;
	}

	/* tunnel_run()이 핸드셰이크 대기와 메인 루프 양쪽에서 보므로 manual-reset */
	stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!stop_event) {
		fprintf(stderr, "CreateEvent failed: %lu\n", GetLastError());
		goto out;
	}
	SetConsoleCtrlHandler(on_console_ctrl, TRUE);

	ret = tunnel_run(&cfg, stop_event);

	CloseHandle(stop_event);

out:
	WSACleanup();
	return ret;
}
