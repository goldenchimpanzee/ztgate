#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

#include "acl.h"
#include "common.h"

/* acl_init 이 잡는다. 아래의 staged 도 같은 수(cap)만큼이다. */
static int             cap;
static struct acl_rule *rules;
static int             nrules;

/* 파일은 여기에 먼저 읽고, 끝까지 문제없을 때만 위의 표로 옮긴다 (device.c 와 같다).
 * 서버가 도는 중에 다시 읽다가 중간 줄에서 실패하면, 앞의 몇 줄만 들어간 표가 남는다.
 * 기본이 거부라 대개는 닫히는 쪽이지만, 뒤에 있던 deny 가 빠지고 넓은 allow 만 남는
 * 경우에는 열린다. */
static struct acl_rule *staged;
static int             nstaged;

int acl_init(int max)
{
	if (max < 1 || max > RULES_LIMIT) {
		return -1;
	}
	if (max != cap) {
		free(rules);
		free(staged);
		rules = calloc((size_t)max, sizeof(*rules));
		staged = calloc((size_t)max, sizeof(*staged));
		if (!rules || !staged) {
			cap = 0;
			return -1;
		}
		cap = max;
	}
	nrules = 0;
	return 0;
}

/* 10진수만 받는다. atoi 는 "l6" 을 0 으로, "80,443" 을 80 으로 읽어, 오타 하나가 /0 이나
 * 모든 프로토콜처럼 넓은 규칙이 된다. */
static int parse_num(const char *s, long max, int *out)
{
	char *end;
	long v;

	if (*s < '0' || *s > '9') {
		return -1;
	}
	v = strtol(s, &end, 10);
	if (*end != '\0' || v > max) {
		return -1;
	}
	*out = (int)v;
	return 0;
}

/* "any", "10.0.0.0/8", "10.0.0.1", "fd00:20::/48", "fd00::1". any 는 bits -1. 대역의 주소에서 prefix 밖의
 * 비트는 지운다 (10.1.2.3/16 은 10.1.0.0/16). */
static int parse_cidr(const char *s, ip_addr_t *net, int *bits)
{
	char buf[64];
	char *slash;
	int max, i;

	memset(net, 0, sizeof(*net));
	if (strcmp(s, "any") == 0) {
		*bits = -1;
		return 0;
	}

	if (strlen(s) >= sizeof(buf)) {
		return -1;
	}
	strcpy(buf, s);

	slash = strchr(buf, '/');
	if (slash != NULL) {
		*slash = '\0';
	}
	if (ip_addr_parse(buf, net) < 0) {
		return -1;
	}
	max = net->family == 4 ? 32 : 128;
	*bits = max;
	if (slash != NULL && parse_num(slash + 1, max, bits) < 0) {
		return -1;
	}

	for (i = *bits; i < max; i++) {
		net->a[i / 8] &= (uint8_t)~(0x80 >> (i % 8));
	}

	return 0;
}

static int parse_proto(const char *s, unsigned char *proto)
{
	if      (strcmp(s, "any")  == 0) *proto = ACL_ANY_PROTO;
	else if (strcmp(s, "icmp") == 0) *proto = 1;
	else if (strcmp(s, "icmp6") == 0) *proto = IPPROTO_NUM_ICMPV6;
	else if (strcmp(s, "tcp")  == 0) *proto = 6;
	else if (strcmp(s, "udp")  == 0) *proto = 17;
	else {
		int v;
		if (parse_num(s, 255, &v) < 0) return -1;
		*proto = (unsigned char)v;
	}
	return 0;
}

static int parse_port(const char *s, unsigned short *lo, unsigned short *hi)
{
	char  buf[32];
	char *dash;
	int   a, b;

	if (strcmp(s, "-") == 0 || strcmp(s, "any") == 0) {
		*lo = 0;
		*hi = 65535;
		return 0;
	}

	if (strlen(s) >= sizeof(buf)) return -1;
	strcpy(buf, s);

	dash = strchr(buf, '-');
	if (dash != NULL) {
		*dash = '\0';
		if (parse_num(buf, 65535, &a) < 0 || parse_num(dash + 1, 65535, &b) < 0) return -1;
	} else {
		if (parse_num(buf, 65535, &a) < 0) return -1;
		b = a;
	}

	if (a > b) return -1;

	*lo = (unsigned short)a;
	*hi = (unsigned short)b;
	return 0;
}

/* DNS 이름: 글자, 숫자, '-' 로 된 63자까지의 칸을 '.' 으로 잇는다. 253자까지. 칸은 '-' 로 시작하거나
 * 끝나지 않는다. 대문자는 소문자로 바꿔 둔다 (DNS 는 대소문자를 가리지 않는다). */
static int host_name_ok(char *s)
{
	size_t n = strlen(s), label = 0, i;

	if (n == 0 || n >= ACL_HOST_LEN) {
		return 0;
	}
	for (i = 0; i < n; i++) {
		char c = s[i];

		if (c >= 'A' && c <= 'Z') {
			s[i] = c = (char)(c - 'A' + 'a');
		}
		if (c == '.') {
			if (label == 0 || s[i - 1] == '-') {
				return 0;
			}
			label = 0;
			continue;
		}
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
			return 0;
		}
		if (c == '-' && label == 0) {
			return 0;
		}
		if (++label > 63) {
			return 0;
		}
	}
	return label != 0 && s[n - 1] != '-';
}

/* 주소 파일(-H)에서 name 의 주소를 rule 에 붙인다. 한 줄이 "이름 주소 주소 ..." 다. 줄이 없으면
 * 주소 없이 0, 파일이 깨졌으면 -1. 파일이 없으면 모든 이름이 아직 풀리지 않은 것이다. */
static int host_lookup(FILE *hosts, struct acl_rule *r)
{
	char line[1024];
	char *tok, *save;
	int lineno = 0;

	r->n_host_addr = 0;
	if (hosts == NULL) {
		return 0;
	}
	rewind(hosts);
	while (fgets(line, sizeof(line), hosts) != NULL) {
		lineno++;
		if (strchr(line, '\n') == NULL && !feof(hosts)) {
			fprintf(stderr, "acl hosts: line %d: too long\n", lineno);
			return -1;
		}
		tok = strtok_r(line, " \t\r\n", &save);
		if (tok == NULL || tok[0] == '#') {
			continue;
		}
		if (!host_name_ok(tok)) {
			fprintf(stderr, "acl hosts: line %d: bad name '%s'\n", lineno, tok);
			return -1;
		}
		if (strcmp(tok, r->host) != 0) {
			continue;
		}
		while ((tok = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
			ip_addr_t a;

			if (ip_addr_parse(tok, &a) < 0) {
				fprintf(stderr, "acl hosts: line %d: bad address '%s'\n", lineno, tok);
				return -1;
			}
			if (r->n_host_addr == ACL_HOST_ADDRS) {
				fprintf(stderr, "acl hosts: line %d: more than %d addresses\n", lineno, ACL_HOST_ADDRS);
				return -1;
			}
			r->host_addr[r->n_host_addr++] = a;
		}
		return 0;
	}
	return 0;
}

static int host_match(const struct acl_rule *r, const ip_addr_t *dst)
{
	int k;

	for (k = 0; k < r->n_host_addr; k++) {
		if (ip_addr_equal(&r->host_addr[k], dst)) {
			return 1;
		}
	}
	return 0;
}

/* a 가 net/bits 안인가. bits -1 은 any (주소족을 가리지 않는다). */
static int net_match(const ip_addr_t *a, const ip_addr_t *net, int bits)
{
	return bits < 0 || ip_prefix_match(a, net, (unsigned)bits);
}

int acl_load(const char *path, const char *hosts_path)
{
	FILE *hosts = NULL;
	FILE *fp;
	char  line[CONF_LINE_MAX];
	char  s_src[64], s_dst[ACL_HOST_LEN + 8], s_proto[16], s_port[32], s_act[16];
	char *tok;
	int   lineno = 0;
	int   nf, used, ur;

	fp = fopen(path, "r");
	if (fp == NULL) {
		perror("fopen acl"); return -1;
	}
	if (hosts_path != NULL) {
		hosts = fopen(hosts_path, "r");
		if (hosts == NULL && errno != ENOENT) {
			perror("fopen acl hosts");
			goto fail;
		}
	}

	nstaged = 0;

	while (fgets(line, sizeof(line), fp) != NULL) {
		struct acl_rule *r;
		char *hash;

		lineno++;
		if (!CONF_LINE_WHOLE(line, fp)) {
			fprintf(stderr, "acl: line %d: longer than %d characters\n", lineno, CONF_LINE_MAX - 2);
			goto fail;
		}

		hash = strchr(line, '#');
		if (hash != NULL) {
			*hash = '\0'; 
		}

		/* 빈 줄과 주석만 있는 줄은 넘어간다. 그 밖에 필드가 모자란 줄은 실패다.
		 * 조용히 건너뛰면 deny 한 줄이 빠진 채로 뒤의 넓은 allow 가 적용된다. */
		nf = sscanf(line, "%63s %261s %15s %31s %15s%n",
				s_src, s_dst, s_proto, s_port, s_act, &used);
		if (nf <= 0) {
			continue;
		}
		if (nf != 5) {
			fprintf(stderr, "acl: line %d: expected <src> <dst> <proto> <dport> <action> [requirements]\n", lineno);
			goto fail;
		}

		if (nstaged >= cap) {
			fprintf(stderr, "acl: too many rules (max %d, -R / MAX_RULES)\n", cap);
			goto fail;
		}

		r = &staged[nstaged];
		memset(r, 0, sizeof(*r));

		if (strncmp(s_dst, "host=", 5) == 0) {
			if (!host_name_ok(s_dst + 5)) {
				fprintf(stderr, "acl: line %d: bad host name '%s' (letters, digits, - and ., at most 253)\n",
						lineno, s_dst + 5);
				goto fail;
			}
			memcpy(r->host, s_dst + 5, strlen(s_dst + 5) + 1);
			if (host_lookup(hosts, r) < 0) {
				goto fail;
			}
			if (r->n_host_addr == 0) {
				printf("acl: line %d: host %s not resolved yet, the rule matches nothing\n", lineno, r->host);
			}
			strcpy(s_dst, "any");
		}

		if (parse_cidr(s_src, &r->src_net, &r->src_bits) < 0 ||
				parse_cidr(s_dst, &r->dst_net, &r->dst_bits) < 0 ||
				parse_proto(s_proto, &r->proto) < 0 ||
				parse_port(s_port, &r->dport_lo, &r->dport_hi) < 0) {
			fprintf(stderr, "acl: parse error at line %d\n", lineno);
			goto fail;
		}

		/* 한 규칙은 한 주소족이다. 10.0.0.0/24 에서 fd00:20::/48 로 가는 패킷은 없다. */
		if (r->src_bits >= 0 && r->dst_bits >= 0 && r->src_net.family != r->dst_net.family) {
			fprintf(stderr, "acl: line %d: src and dst are different address families (IPv4 and IPv6)\n", lineno);
			goto fail;
		}
		r->family = r->src_bits >= 0 ? r->src_net.family : r->dst_bits >= 0 ? r->dst_net.family : 0;
		if (r->proto == IPPROTO_NUM_ICMPV6 && r->family == 4) {
			fprintf(stderr, "acl: line %d: icmp6 in an IPv4 rule (in IPv6 rules icmp is ICMPv6)\n", lineno);
			goto fail;
		}

		if      (strcmp(s_act, "allow") == 0) {
			r->action = ACL_ALLOW;
		}
		else if (strcmp(s_act, "deny")  == 0) {
			r->action = ACL_DENY;
		}
		else {
			fprintf(stderr, "acl: unknown action '%s' at line %d\n", s_act, lineno);
			goto fail;
		}

		/* action 뒤에 남은 단어들이 조건이다. 포스처 조건은 기기 목록과 같은 문법이고,
		 * user= / group= 은 그 규칙을 쓸 수 있는 사용자다. */
		for (tok = strtok(line + used, " \t\r\n"); tok != NULL; tok = strtok(NULL, " \t\r\n")) {
			if (strcmp(tok, "fulltunnel") == 0) {
				r->full_tunnel = 1;
				continue;
			}
			ur = tag_parse(tok, &r->tags);
			if (ur == 0) {
				continue;
			}
			if (ur < 0) {
				fprintf(stderr, "acl: line %d: bad tag '%s' (a-z 0-9 _ -, at most %d per rule)\n",
						lineno, tok, TAG_MAX);
				goto fail;
			}
			ur = user_req_parse(tok, &r->users);
			if (ur == 0) {
				continue;
			}
			if (ur < 0) {
				fprintf(stderr, "acl: line %d: bad user condition '%s' (letters, digits, . _ @ + - /; at most %d per rule)\n",
						lineno, tok, USER_REQ_MAX);
				goto fail;
			}
			if (posture_req_parse(tok, &r->require) < 0) {
				fprintf(stderr, "acl: line %d: unknown requirement '%s'\n", lineno, tok);
				goto fail;
			}
		}

		/* 조건은 "허용받으려면 이래야 한다"는 뜻이다. deny 에 붙으면 "방화벽이 켜져
		 * 있을 때만 막는다"가 되는데, 그렇게 읽히길 바라고 쓴 사람은 없을 것이다. */
		if (r->action == ACL_DENY && (!posture_req_empty(&r->require) || !user_req_empty(&r->users))) {
			fprintf(stderr, "acl: line %d: requirements are only for allow rules\n", lineno);
			goto fail;
		}

		if (r->full_tunnel && (r->action != ACL_ALLOW || r->dst_bits >= 0 || r->host[0] != '\0')) {
			fprintf(stderr, "acl: line %d: fulltunnel is only for allow rules with dst any\n", lineno);
			goto fail;
		}

		nstaged++;
	}

	fclose(fp);
	if (hosts != NULL) {
		fclose(hosts);
	}

	memcpy(rules, staged, (size_t)nstaged * sizeof(*rules));
	nrules = nstaged;

	return nrules;

fail:
	fclose(fp);
	if (hosts != NULL) {
		fclose(hosts);
	}
	return -1;
}

int acl_check(const unsigned char *pkt, int len, const posture_report_t *posture,
		const user_identity_t *who, const tag_set_t *tags)
{
	unsigned char  proto;
	ip_pkt_t       pk;
	int            ports, later, i;

	if (len <= 0 || ip_parse(pkt, (size_t)len, &pk) < 0) {
		return ACL_DENY;
	}

	/* IPv6 확장 헤더의 사슬을 끝까지 따라가지 못한 패킷은 어느 규칙에도 대지 않는다. 그 뒤에 숨은
	 * 포트로 포트 규칙을 피하는 것을 막는다 (ippkt.h). */
	if (!pk.complete) {
		return ACL_DENY;
	}
	proto = pk.proto;
	ports = proto == IPPROTO_NUM_TCP || proto == IPPROTO_NUM_UDP;

	/* 뒷조각에는 포트가 없다 — 그 자리는 데이터다. 포트를 적은 deny 는 걸지 않고, allow 는 포트를
	 * 보지 않고 맞춘다 (Cisco ACL 의 non-initial fragment 와 같다). 첫 조각은 포트로 판정되므로,
	 * 첫 조각이 막힌 패킷은 목적지에서 합쳐지지 않고 뒷조각만으로는 아무것도 전달되지 않는다.
	 * 겹치는 조각으로 첫 조각의 포트를 덮어쓰는 것은 Linux 가 합칠 때 버린다. IPv6 도 같다. */
	later = pk.later_frag;

	/* 첫 조각인데 포트가 패킷 안에 없으면 판정할 수 없다. */
	if (ports && !later && !pk.has_ports) {
		return ACL_DENY;
	}

	for (i = 0; i < nrules; i++) {
		struct acl_rule *r = &rules[i];
		unsigned char want = r->proto;

		if (r->family != 0 && r->family != pk.version) {
			continue;
		}
		if (!net_match(&pk.src, &r->src_net, r->src_bits)) {
			continue;
		}
		if (!tag_match(&r->tags, tags)) {
			continue;
		}
		if (r->host[0] != '\0' ? !host_match(r, &pk.dst) : !net_match(&pk.dst, &r->dst_net, r->dst_bits)) {
			continue;
		}

		/* icmp 는 주소족의 ICMP 다. "any any icmp any allow" 는 ping 과 ping6 을 함께 연다. */
		if (want == 1 && pk.version == 6) {
			want = IPPROTO_NUM_ICMPV6;
		}
		if (want != ACL_ANY_PROTO && want != proto) {
			continue;
		}

		if (ports && later) {
			if (r->action == ACL_DENY && (r->dport_lo != 0 || r->dport_hi != 65535)) continue;
		}
		else if (ports) {
			if (pk.dport < r->dport_lo || pk.dport > r->dport_hi) continue;
		}

		/* 주소와 포트로 규칙이 정해지고, 조건은 그 규칙 안에서 본다. 조건에 못 미쳤다고
		 * 다음 규칙으로 넘어가지 않는다 — 넘어가면 아래쪽의 넓은 allow 가 받아 줘서,
		 * "이 포트는 방화벽이 켜진 기기만"이라고 쓴 줄이 아무것도 막지 못한다. */
		if (r->action == ACL_ALLOW && !posture_req_ok(&r->require, posture)) {
			return ACL_DENY_POSTURE;
		}
		if (r->action == ACL_ALLOW && !user_req_empty(&r->users) &&
				!user_req_ok(&r->users, who, (int64_t)time(NULL))) {
			return ACL_DENY_USER;
		}

		return r->action;
	}

	return ACL_DENY;
}

int acl_has_ipv6(void)
{
	int i;

	for (i = 0; i < nrules; i++) {
		if (rules[i].family != 4) {
			return 1;
		}
	}
	return 0;
}

int acl_count(void)
{
	return nrules;
}

/* "10.0.0.0/24", "fd00:20::/48", "any". out 은 IPPKT_ADDR_STRLEN + 4 이상. */
static const char *net_str(const ip_addr_t *net, int bits, char *out)
{
	char a[IPPKT_ADDR_STRLEN];

	if (bits < 0) {
		strcpy(out, "any");
	}
	else {
		snprintf(out, IPPKT_ADDR_STRLEN + 4, "%s/%d", ip_addr_str(net, a), bits);
	}
	return out;
}

void acl_dump(void)
{
	char a[IPPKT_ADDR_STRLEN + 4], b[IPPKT_ADDR_STRLEN + 4];
	int  i, k;

	printf("--- acl (%d rules) ---\n", nrules);
	for (i = 0; i < nrules; i++) {
		struct acl_rule *r = &rules[i];

		net_str(&r->src_net, r->src_bits, a);
		if (r->host[0] != '\0') {
			printf("[%d] %s -> host=%s (%d addresses) proto=%d dport=%u-%u %s", i,
					a, r->host, r->n_host_addr,
					r->proto, r->dport_lo, r->dport_hi,
					r->action == ACL_ALLOW ? "allow" : "deny");
		}
		else {
			printf("[%d] %s -> %s proto=%d dport=%u-%u %s", i,
					a, net_str(&r->dst_net, r->dst_bits, b),
					r->proto, r->dport_lo, r->dport_hi,
					r->action == ACL_ALLOW ? "allow" : "deny");
		}
		if (!posture_req_empty(&r->require)) {
			printf("  require: firewall=%s antivirus=%s disk=%s min-build=%u",
					r->require.need_firewall ? "on" : "-",
					r->require.need_antivirus ? "on" : "-",
					r->require.need_disk ? "on" : "-",
					r->require.min_build);
		}
		for (k = 0; k < r->users.n; k++) {
			printf("%s%s=%s", k == 0 ? "  users: " : " ",
					r->users.is_group[k] ? "group" : "user", r->users.who[k]);
		}
		printf("\n");
	}
}


/* src 에서 출발하는 패킷을 허용하는 규칙들의 목적지 대역을 모은다. 서버가 그 기기에
 * "이 대역은 터널로 보내라"고 내려 줄 목록이다.
 *
 * 경로를 따로 적는 설정을 두지 않고 ACL 에서 뽑는다. 어디로 갈 수 있는지는 이미 ACL 이
 * 말하고 있다. 경로 목록을 따로 두면 둘이 어긋난다 — 경로는 있는데 규칙이 없어 터널로
 * 들어간 패킷이 버려지거나, 규칙은 있는데 경로가 없어 터널로 가지도 않는다.
 *
 * 빼는 것
 *   deny 규칙            막을 곳을 터널로 끌어올 이유가 없다
 *   목적지가 any 인 규칙  모든 트래픽을 터널로 보내라는 뜻이 된다. 서버가 인터넷으로
 *                        나가는 길까지 맡아야 하는데 그건 이 프로젝트가 하려는 일이
 *                        아니다. 접근시킬 대역은 적어서 연다
 *   터널 대역 안의 목적지 클라이언트가 터널 주소를 받으면 이미 그리로 간다
 *
 * 위쪽의 deny 가 allow 의 일부를 가리고 있어도 그 대역은 그대로 내려간다. 경로는 "어디를
 * 터널로 보낼 것인가"이고, 보낸 뒤 통과시킬지는 패킷마다 acl_check 가 정한다.
 *
 * 채운 개수를 돌려준다. 한 번에 내려 줄 수 있는 경로는 프로토콜이 정한 NET_MAX_ROUTES
 * 개라 규칙보다 적다. 자리가 모자라 빠진 규칙의 수는 dropped 에 적는다 — 빠진 대역은
 * 클라이언트가 터널로 보내지 않으므로 규칙이 있어도 닿지 않는다. */
/* 같은 경로가 이미 있으면 그대로, 자리가 없으면 dropped 를 센다. 채운 개수를 돌려준다. */
static int route_add(net_route_t *out, int n, int max, uint32_t addr, int bits, int *dropped)
{
	int k;

	for (k = 0; k < n; k++) {
		if (out[k].addr == addr && out[k].prefix_len == bits) {
			return n;
		}
	}
	if (n == max) {
		(*dropped)++;
		return n;
	}
	out[n].addr = addr;
	out[n].prefix_len = (uint8_t)bits;
	return n + 1;
}

int acl_routes(struct in_addr src, const tag_set_t *tags, struct in_addr subnet, int subnet_bits,
		net_route_t *out, int max, int *dropped)
{
	struct in_addr subnet_mask;
	const struct acl_rule *r;
	ip_addr_t src4;
	uint32_t dst;
	int n = 0;
	int i, h;

	*dropped = 0;
	subnet_mask.s_addr = subnet_bits == 0 ? 0 : htonl(0xFFFFFFFFu << (32 - subnet_bits));
	memset(&src4, 0, sizeof(src4));
	src4.family = 4;
	memcpy(src4.a, &src.s_addr, 4);

	for (i = 0; i < nrules; i++) {
		r = &rules[i];

		if (r->action != ACL_ALLOW || r->family == 6 ||
				!net_match(&src4, &r->src_net, r->src_bits) ||
				!tag_match(&r->tags, tags) ||
				(r->dst_bits < 0 && !r->full_tunnel && r->host[0] == '\0')) {
			continue;
		}

		/* 이름 규칙은 지금 붙은 IPv4 주소마다 /32 다. */
		if (r->host[0] != '\0') {
			for (h = 0; h < r->n_host_addr; h++) {
				if (r->host_addr[h].family != 4) {
					continue;
				}
				memcpy(&dst, r->host_addr[h].a, 4);
				if ((dst & subnet_mask.s_addr) == subnet.s_addr && subnet_bits > 0) {
					continue;
				}
				n = route_add(out, n, max, dst, 32, dropped);
			}
			continue;
		}

		/* dst any 는 "어디로 가든" 허용한다는 뜻이지 경로를 바꾸라는 뜻이 아니다. 기본 경로는
		 * fulltunnel 을 적은 규칙에서만 나온다. */
		if (r->dst_bits < 0) {
			n = route_add(out, n, max, 0, 0, dropped);
			continue;
		}
		memcpy(&dst, r->dst_net.a, 4);
		if (r->dst_bits >= subnet_bits && (dst & subnet_mask.s_addr) == subnet.s_addr) {
			continue;
		}

		n = route_add(out, n, max, dst, r->dst_bits, dropped);
	}

	return n;
}

static int route6_add(net_route6_t *out, int n, int max, const uint8_t addr[16], int bits, int *dropped)
{
	int k;

	for (k = 0; k < n; k++) {
		if (memcmp(out[k].addr, addr, 16) == 0 && out[k].prefix_len == bits) {
			return n;
		}
	}
	if (n == max) {
		(*dropped)++;
		return n;
	}
	memcpy(out[n].addr, addr, 16);
	out[n].prefix_len = (uint8_t)bits;
	return n + 1;
}

/* acl_routes 와 같은 규칙으로 IPv6 경로를 모은다. subnet 은 서버의 /64. */
int acl_routes6(const uint8_t src[16], const tag_set_t *tags, const uint8_t subnet[16],
		net_route6_t *out, int max, int *dropped)
{
	static const uint8_t zero[16] = { 0 };
	const struct acl_rule *r;
	ip_addr_t src6, sub6;
	int n = 0;
	int i, h;

	*dropped = 0;
	memset(&src6, 0, sizeof(src6));
	src6.family = 6;
	memcpy(src6.a, src, 16);
	sub6 = src6;
	memcpy(sub6.a, subnet, 16);

	for (i = 0; i < nrules; i++) {
		r = &rules[i];

		if (r->action != ACL_ALLOW || r->family == 4 ||
				!net_match(&src6, &r->src_net, r->src_bits) ||
				!tag_match(&r->tags, tags) ||
				(r->dst_bits < 0 && !r->full_tunnel && r->host[0] == '\0')) {
			continue;
		}

		if (r->host[0] != '\0') {
			for (h = 0; h < r->n_host_addr; h++) {
				if (r->host_addr[h].family != 6 || ip_prefix_match(&r->host_addr[h], &sub6, 64)) {
					continue;
				}
				n = route6_add(out, n, max, r->host_addr[h].a, 128, dropped);
			}
			continue;
		}

		if (r->dst_bits < 0) {
			n = route6_add(out, n, max, zero, 0, dropped);
			continue;
		}
		if (r->dst_bits >= 64 && ip_prefix_match(&r->dst_net, &sub6, 64)) {
			continue;
		}

		n = route6_add(out, n, max, r->dst_net.a, r->dst_bits, dropped);
	}

	return n;
}
