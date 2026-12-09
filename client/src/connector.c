#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/wait.h>

#include "connector.h"
#include "posture.h"

#define IP_FORWARD	"/proc/sys/net/ipv4/ip_forward"
#define IP6_FORWARD	"/proc/sys/net/ipv6/conf/all/forwarding"
#define TABLE		"ztgate_connector"
#define TABLE6		"ztgate_connector6"

static int active;
static char saved_forward = '0';

/* IPv6 (connector.h) */
static int active6;
static char saved_forward6 = '0';
static char saved_ra = '\0';		/* lan 의 accept_ra 를 바꿨으면 원래 값 */
static char ra_path[64];

int connector_ifname_ok(const char *name)
{
	size_t i, n = strlen(name);

	if (n == 0 || n >= IFNAMSIZ) {
		return 0;
	}
	for (i = 0; i < n; i++) {
		char c = name[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '-')) {
			return 0;
		}
	}

	return 1;
}

static int write_char(const char *path, char v)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	int ok;

	if (fd < 0) {
		return -1;
	}
	ok = write(fd, &v, 1) == 1;
	close(fd);

	return ok ? 0 : -1;
}

static int write_forward(char v)
{
	return write_char(IP_FORWARD, v);
}

/* 한 글자를 읽는다. 읽지 못하면 -1. */
static int read_char(const char *path, char *v)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	int ok;

	if (fd < 0) {
		return -1;
	}
	ok = read(fd, v, 1) == 1;
	close(fd);
	return ok ? 0 : -1;
}

static void down6(void)
{
	if (!active6) {
		return;
	}
	nft_apply("delete table ip6 " TABLE6 "\n");
	write_char(IP6_FORWARD, saved_forward6);
	if (saved_ra != '\0') {
		write_char(ra_path, saved_ra);
		saved_ra = '\0';
	}
	active6 = 0;
}

static void up6(const char *tun_if, const char *lan_if, const uint8_t *net6)
{
	char rules[1024], net[INET6_ADDRSTRLEN];
	char ra;

	inet_ntop(AF_INET6, net6, net, sizeof(net));
	snprintf(rules, sizeof(rules),
		"table ip6 " TABLE6 "\n"
		"delete table ip6 " TABLE6 "\n"
		"table ip6 " TABLE6 " {\n"
		"	chain forward {\n"
		"		type filter hook forward priority 0; policy accept;\n"
		"		iifname \"%s\" oifname \"%s\" accept\n"
		"		iifname \"%s\" oifname \"%s\" ct state established,related accept\n"
		"		iifname \"%s\" oifname \"%s\" drop\n"
		"	}\n"
		"	chain postrouting {\n"
		"		type nat hook postrouting priority 100; policy accept;\n"
		"		ip6 saddr %s/64 oifname \"%s\" masquerade\n"
		"	}\n"
		"}\n",
		tun_if, lan_if, lan_if, tun_if, lan_if, tun_if, net, lan_if);

	if (!active6) {
		if (read_char(IP6_FORWARD, &saved_forward6) < 0) {
			printf("[connector] ipv6 not forwarded: IPv6 is off on this machine\n");
			return;
		}
		snprintf(ra_path, sizeof(ra_path), "/proc/sys/net/ipv6/conf/%s/accept_ra", lan_if);
		if (read_char(ra_path, &ra) == 0 && ra == '1' && write_char(ra_path, '2') == 0) {
			saved_ra = '1';
		}
	}
	if (write_char(IP6_FORWARD, '1') < 0 || nft_apply(rules) < 0) {
		printf("[connector] ipv6 not forwarded: could not turn on forwarding or the nft rules\n");
		active6 = 1;
		down6();
		return;
	}
	active6 = 1;
	printf("[connector] forwarding %s/64 -> %s (masquerade), replies only on the way back\n", net, lan_if);
}

int connector_up(const char *tun_if, const char *lan_if, struct in_addr tun_net, int prefix,
		const uint8_t *tun_net6)
{
	char rules[1024];
	char net[INET_ADDRSTRLEN];
	int fd;

	if (!connector_ifname_ok(tun_if) || !connector_ifname_ok(lan_if)) {
		fprintf(stderr, "[connector] bad interface name\n");
		return -1;
	}
	inet_ntop(AF_INET, &tun_net, net, sizeof(net));

	/* 앞의 두 줄은 지난번에 지우지 못하고 끝난 표가 있으면 지우는 관용구다 (없으면 만들고
	 * 지운다). 한 번에 넣으므로 중간 상태가 없다. */
	snprintf(rules, sizeof(rules),
		"table ip " TABLE "\n"
		"delete table ip " TABLE "\n"
		"table ip " TABLE " {\n"
		"	chain forward {\n"
		"		type filter hook forward priority 0; policy accept;\n"
		"		iifname \"%s\" oifname \"%s\" accept\n"
		"		iifname \"%s\" oifname \"%s\" ct state established,related accept\n"
		"		iifname \"%s\" oifname \"%s\" drop\n"
		"	}\n"
		"	chain postrouting {\n"
		"		type nat hook postrouting priority 100; policy accept;\n"
		"		ip saddr %s/%d oifname \"%s\" masquerade\n"
		"	}\n"
		"}\n",
		tun_if, lan_if, lan_if, tun_if, lan_if, tun_if, net, prefix, lan_if);

	/* 다시 부르면(터널 대역이 바뀌었을 때) 전달은 이미 1 이다. 그때 읽으면 끝날 때 되돌릴 값을 잃는다. */
	if (!active) {
		fd = open(IP_FORWARD, O_RDONLY | O_CLOEXEC);
		if (fd < 0 || read(fd, &saved_forward, 1) != 1) {
			saved_forward = '0';
		}
		if (fd >= 0) {
			close(fd);
		}
	}

	if (write_forward('1') < 0) {
		perror("[connector] " IP_FORWARD);
		return -1;
	}
	if (nft_apply(rules) < 0) {
		write_forward(saved_forward);
		return -1;
	}

	active = 1;
	printf("[connector] forwarding %s/%d -> %s (masquerade), replies only on the way back\n",
			net, prefix, lan_if);

	if (tun_net6 != NULL) {
		up6(tun_if, lan_if, tun_net6);
	}
	else {
		down6();
	}

	return 0;
}

void connector_down(void)
{
	if (!active) {
		return;
	}
	nft_apply("delete table ip " TABLE "\n");
	write_forward(saved_forward);
	active = 0;
	down6();
}
