#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include "netcfg.h"
#include "posture.h"

/* 주소, MTU, 경로는 ioctl 로 넣는다 (ifconfig / route 가 쓰던 방식).
 *
 * 요즘 도구(ip)는 rtnetlink 를 쓰고 그쪽이 여러 주소, 경로 속성까지 다룬다. 여기서 넣는 것은
 * 주소족마다 주소 하나와 게이트웨이 없는 경로 몇 개라 ioctl 로 충분하고, 메시지를 직접 짜는
 * netlink 보다 읽기 쉽다. IPv6 도 AF_INET6 소켓의 같은 ioctl(SIOCSIFADDR 에 in6_ifreq,
 * SIOCADDRT 에 in6_rtmsg)로 넣는다. */

/* linux/ipv6.h 의 것과 같다. 그 머리 파일은 netinet/in.h 와 겹치는 정의가 있어 여기에 적는다. */
struct netcfg_in6_ifreq {
	struct in6_addr ifr6_addr;
	uint32_t ifr6_prefixlen;
	int ifr6_ifindex;
};

static uint32_t prefix_mask(uint8_t prefix_len)
{
	return prefix_len == 0 ? 0 : htonl(0xFFFFFFFFu << (32 - prefix_len));
}

static void sin_set(struct sockaddr *sa, uint32_t addr)
{
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = addr;
	memcpy(sa, &sin, sizeof(sin));
}

static const char *ip4(uint32_t addr, char *dst)
{
	struct in_addr a = { .s_addr = addr };

	return inet_ntop(AF_INET, &a, dst, INET_ADDRSTRLEN);
}

int netcfg_usable(const net_config_t *c)
{
	return c->tun_ip != 0 && c->prefix_len >= NETCFG_PREFIX_MIN &&
		c->prefix_len <= NETCFG_PREFIX_MAX &&
		c->mtu >= NETCFG_MTU_MIN && c->mtu <= BUF_SIZE - PKT_OVERHEAD;
}

/* 이 대역을 터널로 돌려도 되는가. 서버 주소를 덮는 대역이면 안 된다: 서버로 가는 UDP 가
 * 터널로 들어가, 터널 패킷을 싣고 가야 할 길이 터널 자신이 되어 넣는 순간 연결이 끊긴다.
 * /0 은 여기에 오지 않는다 (full_on). */
static int route_usable(const netcfg_t *n, const net_route_t *r)
{
	int i;

	for (i = 0; i < n->n_servers; i++) {
		if ((n->servers[i].s_addr & prefix_mask(r->prefix_len)) == r->addr) {
			return 0;
		}
	}
	return 1;
}

static int route_in(const net_config_t *c, const net_route_t *r)
{
	int i;

	for (i = 0; i < c->n_routes; i++) {
		if (c->routes[i].addr == r->addr && c->routes[i].prefix_len == r->prefix_len) {
			return 1;
		}
	}

	return 0;
}

/* 게이트웨이 없이 장치만 정한 경로다. 터널은 점대점이라 다음 홉이 따로 없고, tun 에
 * 넣으면 서버가 받는다. 실패하면 -1. */
static int tun_route(int sock, const netcfg_t *n, uint32_t addr, uint8_t prefix_len, unsigned long req)
{
	char ib[INET_ADDRSTRLEN];
	struct rtentry rt;
	int add = req == SIOCADDRT;

	memset(&rt, 0, sizeof(rt));
	sin_set(&rt.rt_dst, addr);
	sin_set(&rt.rt_genmask, prefix_mask(prefix_len));
	rt.rt_flags = RTF_UP;
	rt.rt_dev = (char *)n->ifname;

	if (ioctl(sock, req, &rt) < 0 && !(add && errno == EEXIST)) {
		fprintf(stderr, "[cfg] route %c %s/%u failed: %s\n", add ? '+' : '-',
				ip4(addr, ib), prefix_len, strerror(errno));
		return -1;
	}

	printf("[cfg] route %c %s/%u\n", add ? '+' : '-', ip4(addr, ib), prefix_len);
	return 0;
}

/* ---- IPv6 (ADR 0018) ------------------------------------------------------------
 *
 * 서버가 -6 으로 IPv6 를 켜면 터널 설정에 IPv6 주소(/64)와 IPv6 경로가 온다. 주소 하나를 tun 에
 * 붙이고 경로를 IPv4 와 같은 규칙으로 넣는다: 서버의 IPv6 주소를 덮는 경로는 넣지 않고, ::/0 은
 * ::/1 과 8000::/1 로 건다. IPv6 로 적은 서버가 있으면 ::/0 은 쓰지 않는다 — 그 서버로 가는 길을
 * 고정하는 일(IPv4 의 /32)을 IPv6 에는 하지 않으므로 서버로 가는 UDP 가 터널로 들어간다. 그때도
 * 전체 터널 동안의 nft 표(ztgate_fulltunnel6)가 터널 밖 IPv6 를 막는다.
 *
 * IPv6 가 꺼진 장비(disable_ipv6, ipv6.disable=1)에서는 넣지 못한다. 그것은 IPv4 터널을 내릴 이유가
 * 아니어서 로그만 남긴다. tun 은 IFF_NOARP 라 커널이 중복 주소 검사(DAD)를 하지 않고 바로 쓴다. */

static int prefix6_covers(const uint8_t net[16], uint8_t bits, const uint8_t a[16])
{
	int full = bits / 8, rest = bits % 8;

	if (memcmp(net, a, (size_t)full) != 0) {
		return 0;
	}
	return rest == 0 || ((net[full] ^ a[full]) & (uint8_t)(0xFF << (8 - rest))) == 0;
}

static const char *ip6(const uint8_t a[16], char dst[INET6_ADDRSTRLEN])
{
	return inet_ntop(AF_INET6, a, dst, INET6_ADDRSTRLEN);
}

static int addr6_ctl(int sock6, const netcfg_t *n, const uint8_t a[16], uint8_t prefix_len, unsigned long req)
{
	char ib[INET6_ADDRSTRLEN];
	struct netcfg_in6_ifreq r;
	int add = req == SIOCSIFADDR;

	memset(&r, 0, sizeof(r));
	memcpy(&r.ifr6_addr, a, 16);
	r.ifr6_prefixlen = prefix_len;
	r.ifr6_ifindex = (int)if_nametoindex(n->ifname);
	if (r.ifr6_ifindex == 0 || (ioctl(sock6, req, &r) < 0 && !(add && errno == EEXIST))) {
		fprintf(stderr, "[cfg] ipv6 address %c %s/%u failed: %s\n", add ? '+' : '-',
				ip6(a, ib), prefix_len, strerror(errno));
		return -1;
	}
	if (add) {
		printf("[cfg] ipv6 address %s/%u\n", ip6(a, ib), prefix_len);
	}
	return 0;
}

static int tun_route6(int sock6, const netcfg_t *n, const uint8_t addr[16], uint8_t prefix_len, unsigned long req)
{
	char ib[INET6_ADDRSTRLEN];
	struct in6_rtmsg rt;
	int add = req == SIOCADDRT;

	memset(&rt, 0, sizeof(rt));
	memcpy(&rt.rtmsg_dst, addr, 16);
	rt.rtmsg_dst_len = prefix_len;
	rt.rtmsg_metric = 1;
	rt.rtmsg_flags = RTF_UP;
	rt.rtmsg_ifindex = (int)if_nametoindex(n->ifname);

	if (rt.rtmsg_ifindex == 0 || (ioctl(sock6, req, &rt) < 0 && !(add && errno == EEXIST))) {
		fprintf(stderr, "[cfg] route %c %s/%u failed: %s\n", add ? '+' : '-',
				ip6(addr, ib), prefix_len, strerror(errno));
		return -1;
	}

	printf("[cfg] route %c %s/%u\n", add ? '+' : '-', ip6(addr, ib), prefix_len);
	return 0;
}

static int route6_in(const net_config_t *c, const net_route6_t *r)
{
	int i;

	for (i = 0; i < c->n_routes6; i++) {
		if (memcmp(c->routes6[i].addr, r->addr, 16) == 0 && c->routes6[i].prefix_len == r->prefix_len) {
			return 1;
		}
	}
	return 0;
}

static void route6_ctl(int sock6, netcfg_t *n, const net_route6_t *r, unsigned long req)
{
	static const uint8_t lo_half[16] = { 0 };
	static const uint8_t hi_half[16] = { 0x80 };
	char ib[INET6_ADDRSTRLEN];
	int add = req == SIOCADDRT;
	int i;

	if (r->prefix_len == 0) {
		if (add && !n->full6) {
			if (n->n_servers6 > 0) {
				printf("[cfg] ipv6 full tunnel not used: an IPv6 server address would go into the tunnel\n");
				return;
			}
			if (tun_route6(sock6, n, lo_half, 1, SIOCADDRT) < 0) {
				return;
			}
			if (tun_route6(sock6, n, hi_half, 1, SIOCADDRT) < 0) {
				tun_route6(sock6, n, lo_half, 1, SIOCDELRT);
				return;
			}
			n->full6 = 1;
			printf("[cfg] ipv6 full tunnel on\n");
		}
		else if (!add && n->full6) {
			tun_route6(sock6, n, lo_half, 1, SIOCDELRT);
			tun_route6(sock6, n, hi_half, 1, SIOCDELRT);
			n->full6 = 0;
			printf("[cfg] ipv6 full tunnel off\n");
		}
		return;
	}
	for (i = 0; i < n->n_servers6; i++) {
		if (prefix6_covers(r->addr, r->prefix_len, n->servers6[i].s6_addr)) {
			if (add) {
				printf("[cfg] route %s/%u ignored (it covers the server address)\n",
						ip6(r->addr, ib), r->prefix_len);
			}
			return;
		}
	}

	tun_route6(sock6, n, r->addr, r->prefix_len, req);
}

/* 지금 넣어 둔 IPv6(cur, 처음이면 없음)를 want 에 맞춘다. */
static void apply6(netcfg_t *n, const net_config_t *cur, const net_config_t *want)
{
	int had = n->has_applied && cur->prefix6_len != 0;
	int addr_changed = !had || want->prefix6_len == 0 || cur->prefix6_len != want->prefix6_len ||
		memcmp(cur->tun_ip6, want->tun_ip6, 16) != 0;
	int sock6, i;

	if (!had && want->prefix6_len == 0) {
		return;
	}
	sock6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (sock6 < 0) {
		fprintf(stderr, "[cfg] ipv6 not applied: %s (IPv6 is off on this machine?)\n", strerror(errno));
		return;
	}

	if (had) {
		for (i = 0; i < cur->n_routes6; i++) {
			if (!route6_in(want, &cur->routes6[i])) {
				route6_ctl(sock6, n, &cur->routes6[i], SIOCDELRT);
			}
		}
		if (addr_changed) {
			addr6_ctl(sock6, n, cur->tun_ip6, cur->prefix6_len, SIOCDIFADDR);
		}
	}
	if (want->prefix6_len != 0) {
		if (addr_changed && addr6_ctl(sock6, n, want->tun_ip6, want->prefix6_len, SIOCSIFADDR) < 0) {
			close(sock6);
			return;
		}
		for (i = 0; i < want->n_routes6; i++) {
			if (!had || !route6_in(cur, &want->routes6[i])) {
				route6_ctl(sock6, n, &want->routes6[i], SIOCADDRT);
			}
		}
	}
	close(sock6);
}

/* ---- 전체 터널 -----------------------------------------------------------------
 *
 * 서버가 /0 을 주면 모든 IPv4 트래픽을 터널로 보낸다 (ACL 의 fulltunnel). 원래 기본 경로는
 * 그대로 두고 그보다 긴 0.0.0.0/1 과 128.0.0.0/1 을 tun 에 건다. 가장 긴 접두사가 이기므로
 * 기본 경로를 지우거나 되살릴 일이 없다. 그 전에 서버 주소마다 지금 쓰는 길(게이트웨이와
 * 장치)을 /32 로 고정한다. 고정하지 않으면 서버로 가는 UDP 도 /1 을 따라 터널로 들어간다.
 * 서버 하나라도 고정하지 못하면 전체 터널을 켜지 않는다. Windows 의 full_on (tunnel.c)과 같다.
 *
 * 지금 쓰는 길은 /proc/net/route(main 표)에서 가장 긴 접두사, 그다음 가장 작은 metric 으로
 * 고른다. 정책 라우팅(ip rule)으로 다른 표를 쓰는 장비는 그 표를 보지 못한다. 고정한 뒤에
 * 바깥 네트워크가 바뀌면(와이파이 전환 등) /32 는 옛 게이트웨이를 가리킨 채 남는다.
 *
 * 터널은 IPv4 만 싣는다. 그대로 두면 IPv6 가 되는 망에서는 IPv6 트래픽이 터널 밖으로 나가 전체 터널이
 * "모든 트래픽" 이 아니게 된다. 그래서 전체 터널을 켜는 동안 nft 표 ztgate_fulltunnel6 으로 이 장비가
 * 내보내는 IPv6 를 막는다 (docs/design/ipv6-tunnel-plan.md 의 0단계). lo, tun, 링크 로컬(fe80::/10),
 * 멀티캐스트(ff00::/8 — 이웃 탐색)와 IPv6 로 적은 서버 주소만 남기고, 나머지는 ICMPv6 의 '관리자가
 * 막음' 으로 거절해 앱이 기다리지 않고 IPv4 로 넘어가게 한다. nft 가 없으면 막지 못한다고 알리고
 * IPv4 전체 터널은 그대로 켠다 (전에도 IPv6 는 밖으로 갔다). */

#define V6_TABLE "ztgate_fulltunnel6"

static void v6_unblock(netcfg_t *n)
{
	if (!n->v6_blocked) {
		return;
	}
	if (nft_apply("delete table ip6 " V6_TABLE "\n") == 0) {
		printf("[cfg] ipv6 outside the tunnel allowed again\n");
	}
	n->v6_blocked = 0;
}

static void v6_block(netcfg_t *n)
{
	char rules[1024], servers[NETCFG_SERVERS_MAX * (INET6_ADDRSTRLEN + 2) + 64];
	char ib[INET6_ADDRSTRLEN];
	size_t off = 0;
	int i;

	servers[0] = '\0';
	for (i = 0; i < n->n_servers6; i++) {
		inet_ntop(AF_INET6, &n->servers6[i], ib, sizeof(ib));
		off += (size_t)snprintf(servers + off, sizeof(servers) - off, "%s%s",
				i == 0 ? "\t\tip6 daddr { " : ", ", ib);
	}
	if (n->n_servers6 > 0) {
		snprintf(servers + off, sizeof(servers) - off, " } accept\n");
	}

	/* 앞의 두 줄은 지난번에 지우지 못한 표를 지우는 관용구다 (connector.c 와 같다). */
	snprintf(rules, sizeof(rules),
		"table ip6 " V6_TABLE "\n"
		"delete table ip6 " V6_TABLE "\n"
		"table ip6 " V6_TABLE " {\n"
		"\tchain output {\n"
		"\t\ttype filter hook output priority 0; policy accept;\n"
		"\t\toifname \"lo\" accept\n"
		"\t\toifname \"%s\" accept\n"
		"\t\tip6 daddr { fe80::/10, ff00::/8 } accept\n"
		"%s"
		"\t\treject with icmpv6 type admin-prohibited\n"
		"\t}\n"
		"}\n", n->ifname, servers);

	if (nft_apply(rules) < 0) {
		printf("[cfg] full tunnel: ipv6 outside the tunnel is NOT blocked (nft failed)\n");
		return;
	}
	n->v6_blocked = 1;
	printf("[cfg] full tunnel: ipv6 outside the tunnel blocked (%d ipv6 server(s) kept)\n", n->n_servers6);
}

static int best_route(const netcfg_t *n, uint32_t dst, uint32_t *gw, char dev[IFNAMSIZ])
{
	char line[256], ifn[IFNAMSIZ + 1];
	unsigned int rdst, rgw, flags, metric, mask;
	int best_bits = -1, found = 0;
	unsigned int best_metric = 0;
	FILE *f;

	f = fopen("/proc/net/route", "re");
	if (f == NULL) {
		return -1;
	}
	if (fgets(line, sizeof(line), f) == NULL) {	/* 머리줄 */
		fclose(f);
		return -1;
	}
	/* 값은 커널이 네트워크 순서 그대로의 u32 를 %08X 로 찍은 것이라 s_addr 와 바로 비교된다. */
	while (fgets(line, sizeof(line), f) != NULL) {
		int bits;

		if (sscanf(line, "%15s %X %X %X %*d %*d %u %X", ifn, &rdst, &rgw, &flags, &metric, &mask) != 6) {
			continue;
		}
		if (!(flags & RTF_UP) || strcmp(ifn, n->ifname) == 0 || (dst & mask) != rdst) {
			continue;
		}
		bits = __builtin_popcount(mask);
		if (bits > best_bits || (bits == best_bits && metric < best_metric)) {
			best_bits = bits;
			best_metric = metric;
			*gw = (flags & RTF_GATEWAY) ? rgw : 0;
			memcpy(dev, ifn, IFNAMSIZ);
			found = 1;
		}
	}
	fclose(f);

	return found ? 0 : -1;
}

static int pin_ctl(int sock, const struct netcfg_pin *p, unsigned long req)
{
	struct rtentry rt;

	memset(&rt, 0, sizeof(rt));
	sin_set(&rt.rt_dst, p->dst);
	sin_set(&rt.rt_genmask, 0xFFFFFFFFu);
	rt.rt_flags = RTF_UP | RTF_HOST;
	if (p->gw != 0) {
		sin_set(&rt.rt_gateway, p->gw);
		rt.rt_flags |= RTF_GATEWAY;
	}
	rt.rt_dev = (char *)p->dev;

	return ioctl(sock, req, &rt);
}

static void full_off(int sock, netcfg_t *n)
{
	char ib[INET_ADDRSTRLEN];
	int i;

	if (n->full) {
		tun_route(sock, n, htonl(0x00000000u), 1, SIOCDELRT);
		tun_route(sock, n, htonl(0x80000000u), 1, SIOCDELRT);
		n->full = 0;
		printf("[cfg] full tunnel off\n");
	}
	v6_unblock(n);
	for (i = 0; i < n->n_pins; i++) {
		if (pin_ctl(sock, &n->pins[i], SIOCDELRT) < 0 && errno != ESRCH) {
			fprintf(stderr, "[cfg] server route %s/32 not removed: %s\n",
					ip4(n->pins[i].dst, ib), strerror(errno));
		}
	}
	n->n_pins = 0;
}

static void full_on(int sock, netcfg_t *n)
{
	char ib[INET_ADDRSTRLEN], gb[INET_ADDRSTRLEN];
	struct netcfg_pin p;
	int i;

	if (n->full) {
		return;
	}
	if (n->n_servers == 0) {
		printf("[cfg] full tunnel not used: no IPv4 server address to keep outside the tunnel\n");
		return;
	}

	for (i = 0; i < n->n_servers; i++) {
		memset(&p, 0, sizeof(p));
		p.dst = n->servers[i].s_addr;
		if (best_route(n, p.dst, &p.gw, p.dev) < 0) {
			printf("[cfg] full tunnel not used: no route to server %s\n", ip4(p.dst, ib));
			goto fail;
		}
		if (pin_ctl(sock, &p, SIOCADDRT) < 0) {
			/* 이미 있는 /32 는 다른 누군가가 넣은 것이라 쓰기만 하고 끝날 때 지우지 않는다. */
			if (errno == EEXIST) {
				continue;
			}
			printf("[cfg] full tunnel not used: server route %s/32 failed: %s\n",
					ip4(p.dst, ib), strerror(errno));
			goto fail;
		}
		n->pins[n->n_pins++] = p;
		printf("[cfg] server route %s/32 via %s dev %s\n", ip4(p.dst, ib),
				p.gw != 0 ? ip4(p.gw, gb) : "on-link", p.dev);
	}

	if (tun_route(sock, n, htonl(0x00000000u), 1, SIOCADDRT) < 0) {
		goto fail;
	}
	if (tun_route(sock, n, htonl(0x80000000u), 1, SIOCADDRT) < 0) {
		tun_route(sock, n, htonl(0x00000000u), 1, SIOCDELRT);
		goto fail;
	}
	n->full = 1;
	printf("[cfg] full tunnel on (%d server routes pinned)\n", n->n_servers);
	v6_block(n);
	return;

fail:
	full_off(sock, n);
}

static void route_ctl(int sock, netcfg_t *n, const net_route_t *r, unsigned long req)
{
	char ib[INET_ADDRSTRLEN];
	int add = req == SIOCADDRT;

	if (r->prefix_len == 0) {
		if (add) {
			full_on(sock, n);
		} else {
			full_off(sock, n);
		}
		return;
	}
	if (!route_usable(n, r)) {
		if (add) {
			printf("[cfg] route %s/%u ignored (it covers the server address)\n",
					ip4(r->addr, ib), r->prefix_len);
		}
		return;
	}

	tun_route(sock, n, r->addr, r->prefix_len, req);
}

/* ---- 내부 DNS ------------------------------------------------------------------
 *
 * systemd-resolved 의 인터페이스별 설정으로 건다. domain 앞의 ~ 는 "이 이름은 이 인터페이스의
 * DNS 로 묻되, 짧은 이름 뒤에 붙여 보지는 않는다"는 뜻이다 — 분할 DNS (proto.h). tun 장치가
 * 없어지면 resolved 가 그 설정을 스스로 버리므로 끝날 때 따로 지우지 않는다.
 *
 * resolved 를 쓰지 않는 장비(/etc/resolv.conf 를 직접 쓰는 곳)에서는 걸지 않는다. 모든 이름을
 * 회사 DNS 로 보내는 것(resolv.conf 를 바꾸는 것)은 분할 DNS 가 아니다. */
static const char *const RESOLVECTL[] = { "/usr/bin/resolvectl", "/bin/resolvectl" };

static int run_resolvectl(char *const argv[])
{
	const char *path = NULL;
	int status;
	pid_t pid;
	size_t i;

	for (i = 0; i < sizeof(RESOLVECTL) / sizeof(RESOLVECTL[0]); i++) {
		if (access(RESOLVECTL[i], X_OK) == 0) {
			path = RESOLVECTL[i];
			break;
		}
	}
	if (path == NULL) {
		fprintf(stderr, "[cfg] dns: resolvectl not found (systemd-resolved), internal names will not resolve\n");
		return -1;
	}

	/* 셸을 거치지 않는다. 이름은 net_domain_ok 를 지난 글자뿐이지만, 인자로 넘기면 그런
	 * 검사에 기대지 않아도 된다. */
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return -1;
	}
	if (pid == 0) {
		execv(path, argv);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "[cfg] dns: %s %s failed\n", argv[0], argv[1]);
		return -1;
	}

	return 0;
}

static void dns_apply(netcfg_t *n, const net_config_t *want)
{
	char ips[NET_MAX_DNS * 2][INET6_ADDRSTRLEN];
	char doms[NET_MAX_DOMAINS][NET_DOMAIN_MAX + 2];
	char *argv[3 + NET_MAX_DNS * 2 + NET_MAX_DOMAINS + 1];
	char list[NET_MAX_DNS * 2 * (INET6_ADDRSTRLEN + 2)];
	size_t off = 0;
	int i, k, n_ips = 0;

	if (want->n_domains == 0) {
		argv[0] = "resolvectl";
		argv[1] = "revert";
		argv[2] = n->ifname;
		argv[3] = NULL;
		if (run_resolvectl(argv) == 0) {
			printf("[cfg] dns: none\n");
		}
		return;
	}

	/* IPv4 서버 뒤에 IPv6 서버 (서버가 터널 안 IPv6 를 줄 때만 온다). */
	for (i = 0; i < want->n_dns; i++) {
		ip4(want->dns[i], ips[n_ips++]);
	}
	for (i = 0; i < want->n_dns6; i++) {
		inet_ntop(AF_INET6, want->dns6[i], ips[n_ips++], INET6_ADDRSTRLEN);
	}
	list[0] = '\0';
	for (i = 0; i < n_ips; i++) {
		off += (size_t)snprintf(list + off, sizeof(list) - off, "%s%s", i == 0 ? "" : ", ", ips[i]);
	}

	k = 0;
	argv[k++] = "resolvectl";
	argv[k++] = "dns";
	argv[k++] = n->ifname;
	for (i = 0; i < n_ips; i++) {
		argv[k++] = ips[i];
	}
	argv[k] = NULL;
	if (run_resolvectl(argv) < 0) {
		return;
	}

	/* "." (NET_DOMAIN_ALL, 전체 터널) 은 "~." 가 되어 모든 이름을 이 링크로 묻는다. resolved 는 기본 경로를
	 * 가진 다른 링크에도 함께 물을 수 있다. 그 질의도 기본 경로가 터널이라 터널로 나가지만, 같은 랜의
	 * DNS 서버라면 터널 밖이다. */
	k = 0;
	argv[k++] = "resolvectl";
	argv[k++] = "domain";
	argv[k++] = n->ifname;
	for (i = 0; i < want->n_domains; i++) {
		snprintf(doms[i], sizeof(doms[i]), "~%s", want->domains[i]);
		argv[k++] = doms[i];
	}
	argv[k] = NULL;
	if (run_resolvectl(argv) < 0) {
		return;
	}

	for (i = 0; i < want->n_domains; i++) {
		printf("[cfg] dns: %s -> %s\n", want->domains[i], list);
	}
}

static int ifr_ioctl(int sock, const netcfg_t *n, unsigned long req, struct ifreq *ifr, const char *what)
{
	memcpy(ifr->ifr_name, n->ifname, IFNAMSIZ);
	if (ioctl(sock, req, ifr) < 0) {
		fprintf(stderr, "[cfg] %s on %s failed: %s\n", what, n->ifname, strerror(errno));
		return -1;
	}

	return 0;
}

/* 처음 한 번만 부르는 것이 아니다. 다시 핸드셰이크했을 때와 keepalive 응답으로 새 설정이
 * 왔을 때에도 부른다. 통째로 지우고 다시 넣으면 바뀌지 않은 경로까지 잠깐 사라져 그 사이의
 * 연결이 끊기므로, 지금 넣어 둔 것(applied)과 다른 부분만 고친다. */
int netcfg_apply(netcfg_t *n, const net_config_t *want)
{
	net_config_t *cur = &n->applied;
	char ib[INET_ADDRSTRLEN];
	struct ifreq ifr;
	int sock;
	int i;
	int ret = -1;

	sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (sock < 0) {
		perror("socket");
		return -1;
	}

	/* 주소를 바꾸면 커널이 예전 주소의 대역 경로를 지우고 새 대역 경로를 넣는다. */
	if (!n->has_applied || cur->tun_ip != want->tun_ip || cur->prefix_len != want->prefix_len) {
		memset(&ifr, 0, sizeof(ifr));
		sin_set(&ifr.ifr_addr, want->tun_ip);
		if (ifr_ioctl(sock, n, SIOCSIFADDR, &ifr, "SIOCSIFADDR") < 0) {
			goto out;
		}
		memset(&ifr, 0, sizeof(ifr));
		sin_set(&ifr.ifr_netmask, prefix_mask(want->prefix_len));
		if (ifr_ioctl(sock, n, SIOCSIFNETMASK, &ifr, "SIOCSIFNETMASK") < 0) {
			goto out;
		}
		printf("[cfg] address %s/%u\n", ip4(want->tun_ip, ib), want->prefix_len);
	}

	if (!n->has_applied || cur->mtu != want->mtu) {
		memset(&ifr, 0, sizeof(ifr));
		ifr.ifr_mtu = want->mtu;
		if (ifr_ioctl(sock, n, SIOCSIFMTU, &ifr, "SIOCSIFMTU") < 0) {
			goto out;
		}
		printf("[cfg] mtu %u\n", want->mtu);
	}

	/* 장치가 내려가 있으면 경로를 넣을 수 없다. */
	if (!n->has_applied) {
		memset(&ifr, 0, sizeof(ifr));
		if (ifr_ioctl(sock, n, SIOCGIFFLAGS, &ifr, "SIOCGIFFLAGS") < 0) {
			goto out;
		}
		ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
		if (ifr_ioctl(sock, n, SIOCSIFFLAGS, &ifr, "SIOCSIFFLAGS") < 0) {
			goto out;
		}
	}

	if (n->has_applied) {
		for (i = 0; i < cur->n_routes; i++) {
			if (!route_in(want, &cur->routes[i])) {
				route_ctl(sock, n, &cur->routes[i], SIOCDELRT);
			}
		}
	}
	for (i = 0; i < want->n_routes; i++) {
		if (!n->has_applied || !route_in(cur, &want->routes[i])) {
			route_ctl(sock, n, &want->routes[i], SIOCADDRT);
		}
	}

	apply6(n, cur, want);

	if (!n->has_applied ? want->n_domains > 0 : !net_dns_equal(cur, want)) {
		dns_apply(n, want);
	}

	*cur = *want;
	n->has_applied = 1;
	ret = 0;

out:
	close(sock);

	return ret;
}

void netcfg_close(netcfg_t *n)
{
	int sock;

	if (!n->full && n->n_pins == 0 && !n->v6_blocked) {
		return;
	}
	sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (sock < 0) {
		perror("socket");
		return;
	}
	full_off(sock, n);
	close(sock);
}
