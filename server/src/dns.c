#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "dns.h"
#include "policy.h"

/* 쓰는 것. 다시 읽다 실패하면 그대로 남는다. */
static net_config_t live;

int dns_load(const char *path)
{
	net_config_t staged;
	char line[256], word[32], value[160];
	struct in_addr addr;
	struct in6_addr addr6;
	FILE *fp;
	int lineno = 0;
	int i;

	fp = fopen(path, "r");
	if (fp == NULL) {
		perror("fopen dns file");
		return -1;
	}

	memset(&staged, 0, sizeof(staged));

	while (fgets(line, sizeof(line), fp) != NULL) {
		char *hash = strchr(line, '#');

		lineno++;
		if (!CONF_LINE_WHOLE(line, fp)) {
			fprintf(stderr, "dns: line %d: longer than %zu characters\n", lineno, sizeof(line) - 2);
			goto fail;
		}
		if (hash != NULL) {
			*hash = '\0';
		}
		if (sscanf(line, "%31s", word) != 1) {
			continue;
		}
		if (sscanf(line, "%31s %159s", word, value) != 2) {
			fprintf(stderr, "dns: line %d: expected 'server <ip>' or 'domain <name>'\n", lineno);
			goto fail;
		}

		if (strcmp(word, "server") == 0 && inet_pton(AF_INET6, value, &addr6) == 1) {
			/* :: 과 링크 로컬(fe80::/10, 터널 너머에서는 인터페이스를 정할 수 없다)은 받지 않는다. */
			if (IN6_IS_ADDR_UNSPECIFIED(&addr6) || IN6_IS_ADDR_LINKLOCAL(&addr6)) {
				fprintf(stderr, "dns: line %d: bad server address '%s'\n", lineno, value);
				goto fail;
			}
			if (staged.n_dns6 >= NET_MAX_DNS) {
				fprintf(stderr, "dns: line %d: at most %d IPv6 servers\n", lineno, NET_MAX_DNS);
				goto fail;
			}
			memcpy(staged.dns6[staged.n_dns6++], &addr6, 16);
		}
		else if (strcmp(word, "server") == 0) {
			if (inet_pton(AF_INET, value, &addr) != 1 || addr.s_addr == 0) {
				fprintf(stderr, "dns: line %d: bad server address '%s'\n", lineno, value);
				goto fail;
			}
			if (staged.n_dns >= NET_MAX_DNS) {
				fprintf(stderr, "dns: line %d: at most %d servers\n", lineno, NET_MAX_DNS);
				goto fail;
			}
			staged.dns[staged.n_dns++] = addr.s_addr;
		}
		else if (strcmp(word, "domain") == 0) {
			/* 사람은 대문자나 끝의 점(corp.example.)으로 적기도 한다. 뜻이 같으니 고쳐 받는다. */
			size_t len = strlen(value);

			for (i = 0; value[i] != '\0'; i++) {
				value[i] = (char)tolower((unsigned char)value[i]);
			}
			if (len > 1 && value[len - 1] == '.') {
				value[len - 1] = '\0';
			}
			if (!net_domain_ok(value)) {
				fprintf(stderr, "dns: line %d: bad domain '%s'\n", lineno, value);
				goto fail;
			}
			if (staged.n_domains >= NET_MAX_DOMAINS) {
				fprintf(stderr, "dns: line %d: at most %d domains\n", lineno, NET_MAX_DOMAINS);
				goto fail;
			}
			strcpy(staged.domains[staged.n_domains++], value);
		}
		else {
			fprintf(stderr, "dns: line %d: unknown word '%s'\n", lineno, word);
			goto fail;
		}
	}
	fclose(fp);

	if (staged.n_domains > 0 && staged.n_dns == 0 && staged.n_dns6 == 0) {
		fprintf(stderr, "dns: domains without a server\n");
		return -1;
	}

	live = staged;
	return live.n_domains;

fail:
	fclose(fp);
	return -1;
}

void dns_fill(net_config_t *cfg, int with_v6)
{
	int i;

	cfg->n_dns = 0;
	cfg->n_dns6 = 0;
	cfg->n_domains = 0;

	/* 물을 이름이 없거나 이 세션이 쓸 수 있는 서버가 없으면 내려 주지 않는다 (dns.h). */
	if (live.n_domains == 0 || (live.n_dns == 0 && (!with_v6 || live.n_dns6 == 0))) {
		return;
	}

	cfg->n_dns = live.n_dns;
	memcpy(cfg->dns, live.dns, sizeof(cfg->dns));
	if (with_v6) {
		cfg->n_dns6 = live.n_dns6;
		memcpy(cfg->dns6, live.dns6, sizeof(cfg->dns6));
	}
	cfg->n_domains = live.n_domains;
	for (i = 0; i < live.n_domains; i++) {
		strcpy(cfg->domains[i], live.domains[i]);
	}
}
