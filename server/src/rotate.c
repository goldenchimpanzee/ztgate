#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "rotate.h"
#include "serverkey.h"
#include "secure.h"
#include "crypt.h"
#include "common.h"

#define MODE_OFF	0
#define MODE_ROTATING	1	/* 첫 줄이 다음 키 */
#define MODE_FINISHED	2	/* 첫 줄이 지금 키: 합치기 전 */

typedef struct entry {
	uint8_t id[DEVICE_ID_LEN];
	uint8_t pub[VPN_PUB_LEN_WIRE];
} entry_t;

static int mode;
static char path[512];
static entry_t *entries;
static int nentries, cap;

static void hex(const uint8_t *in, size_t len, char *out)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[i * 2] = digits[in[i] >> 4];
		out[i * 2 + 1] = digits[in[i] & 0x0f];
	}
	out[len * 2] = '\0';
}

static int unhex(const char *s, uint8_t *out, size_t len)
{
	unsigned int v;
	size_t i;

	if (strlen(s) != len * 2 || strspn(s, "0123456789abcdefABCDEF") != len * 2) {
		return -1;
	}
	for (i = 0; i < len; i++) {
		if (sscanf(s + i * 2, "%2x", &v) != 1) {
			return -1;
		}
		out[i] = (uint8_t)v;
	}
	return 0;
}

static int write_all(int fd, const char *s)
{
	size_t len = strlen(s);

	return write(fd, s, len) == (ssize_t)len && fsync(fd) == 0 ? 0 : -1;
}

/* 다음 키는 있는데 기록 파일이 없다: 첫 줄만 쓴다. 이미 있으면(다른 쪽이 먼저 만들었으면) 그대로 둔다. */
static int create_file(void)
{
	char line[8 + VPN_PUB_LEN * 2 + 2];
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	if (fd < 0) {
		return errno == EEXIST ? 0 : -1;
	}
	strcpy(line, "next ");
	hex(serverkey_next_pub(), VPN_PUB_LEN, line + 5);
	strcat(line, "\n");
	if (write_all(fd, line) < 0) {
		close(fd);
		unlink(path);
		return -1;
	}
	close(fd);
	return 0;
}

static int read_file(void)
{
	char line[256], a[160], b[160];
	uint8_t head[VPN_PUB_LEN];
	struct stat st;
	FILE *fp = fopen(path, "r");
	int lineno = 0;

	if (fp == NULL) {
		if (errno == ENOENT) {
			return 0;
		}
		fprintf(stderr, "rotate: %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (fstat(fileno(fp), &st) < 0 || (st.st_mode & (S_IRWXG | S_IRWXO))) {
		fprintf(stderr, "rotate: %s is accessible by group/others, run: chmod 600 %s\n", path, path);
		goto fail;
	}

	while (fgets(line, sizeof(line), fp) != NULL) {
		char *hash = strchr(line, '#');

		lineno++;
		if (hash != NULL) {
			*hash = '\0';
		}
		if (sscanf(line, "%159s %159s", a, b) != 2) {
			if (sscanf(line, "%159s", a) == 1) {
				fprintf(stderr, "rotate: %s: line %d: expected two words\n", path, lineno);
				goto fail;
			}
			continue;
		}
		if (mode == MODE_OFF) {
			if (strcmp(a, "next") != 0 || unhex(b, head, sizeof(head)) < 0) {
				fprintf(stderr, "rotate: %s: line %d: expected 'next <public key>'\n", path, lineno);
				goto fail;
			}
			if (serverkey_next_pub() != NULL && memcmp(head, serverkey_next_pub(), VPN_PUB_LEN) == 0) {
				mode = MODE_ROTATING;
			}
			else if (serverkey_pub() != NULL && memcmp(head, serverkey_pub(), VPN_PUB_LEN) == 0) {
				mode = MODE_FINISHED;
			}
			else {
				printf("rotate: %s is from an earlier rotation, not used\n", path);
				fclose(fp);
				return 0;
			}
			continue;
		}
		if (nentries >= cap) {
			fprintf(stderr, "rotate: %s: more lines than the device table holds\n", path);
			goto fail;
		}
		if (unhex(a, entries[nentries].id, DEVICE_ID_LEN) < 0 || unhex(b, entries[nentries].pub, VPN_PUB_LEN) < 0) {
			fprintf(stderr, "rotate: %s: line %d: expected '<id> <public key>'\n", path, lineno);
			goto fail;
		}
		nentries++;
	}
	fclose(fp);
	return 0;

fail:
	fclose(fp);
	mode = MODE_OFF;
	nentries = 0;
	return -1;
}

int rotate_load(const char *key_path, const char *device_path)
{
	int r;

	mode = MODE_OFF;
	nentries = 0;
	if (key_path == NULL) {
		return 0;
	}
	if (snprintf(path, sizeof(path), "%s.next", device_path) >= (int)sizeof(path)) {
		return -1;
	}
	if (cap != device_capacity()) {
		free(entries);
		cap = device_capacity();
		entries = calloc((size_t)cap, sizeof(*entries));
		if (entries == NULL) {
			cap = 0;
			return -1;
		}
	}

	{
		char next_path[512];

		if (snprintf(next_path, sizeof(next_path), "%s.next", key_path) >= (int)sizeof(next_path) ||
				(r = serverkey_next_load(next_path)) < 0) {
			return -1;
		}
	}
	if (r == 1 && create_file() < 0) {
		fprintf(stderr, "rotate: cannot create %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (read_file() < 0) {
		return -1;
	}
	if (r == 1 && mode != MODE_ROTATING) {
		/* 다음 키와 맞지 않는 기록 파일이 남아 있다. 관리 도구가 시작할 때 지운다. */
		fprintf(stderr, "rotate: %s does not belong to the next key; remove it to start over\n", path);
		mode = MODE_OFF;
		nentries = 0;
		return -1;
	}

	rotate_apply();
	if (mode == MODE_ROTATING) {
		printf("rotate: server key rotation in progress, %d devices moved\n", nentries);
	}
	else if (mode == MODE_FINISHED) {
		printf("rotate: rotation finished, %d devices use their new keys (not yet merged into the device list)\n",
				nentries);
	}
	return mode == MODE_ROTATING;
}

void rotate_apply(void)
{
	int i;

	for (i = 0; i < nentries; i++) {
		device_t *dev = device_find(entries[i].id);

		if (dev == NULL || !dev->has_pub) {
			continue;
		}
		if (mode == MODE_ROTATING) {
			memcpy(dev->rot_pub, entries[i].pub, VPN_PUB_LEN);
			dev->has_rot = 1;
		}
		else if (mode == MODE_FINISHED && memcmp(dev->pub, entries[i].pub, VPN_PUB_LEN) != 0) {
			uint8_t key[AUTH_KEY_LEN];

			if (secure_static_key(serverkey(), entries[i].pub, entries[i].pub, serverkey_pub(), key) == 0) {
				memcpy(dev->pub, entries[i].pub, VPN_PUB_LEN);
				memcpy(dev->key, key, AUTH_KEY_LEN);
			}
			crypt_wipe(key, sizeof(key));
		}
	}
}

int rotate_active(void)
{
	return mode == MODE_ROTATING;
}

void rotate_info(const device_t *dev, rot_info_t *out)
{
	memset(out, 0, sizeof(*out));
	if (mode != MODE_ROTATING || !dev->has_pub) {
		return;
	}
	out->active = 1;
	memcpy(out->next_pub, serverkey_next_pub(), VPN_PUB_LEN);
	if (dev->has_rot) {
		crypt_sha256(dev->rot_pub, VPN_PUB_LEN, out->recorded);
	}
}

int rotate_record(device_t *dev, const uint8_t pub[VPN_PUB_LEN_WIRE])
{
	char line[DEVICE_ID_LEN * 2 + 1 + VPN_PUB_LEN * 2 + 2];
	uint8_t probe[AUTH_KEY_LEN];
	int fd, ok;

	if (mode != MODE_ROTATING || !dev->has_pub) {
		return ROTATE_IDLE;
	}
	ok = secure_static_key(serverkey_next(), pub, pub, serverkey_next_pub(), probe) == 0;
	crypt_wipe(probe, sizeof(probe));
	if (!ok) {
		return ROTATE_BAD;
	}
	if (dev->has_rot) {
		return memcmp(dev->rot_pub, pub, VPN_PUB_LEN) == 0 ? ROTATE_RECORDED : ROTATE_CONFLICT;
	}
	if (nentries >= cap) {
		return ROTATE_IO;
	}

	hex(dev->id, DEVICE_ID_LEN, line);
	line[DEVICE_ID_LEN * 2] = ' ';
	hex(pub, VPN_PUB_LEN, line + DEVICE_ID_LEN * 2 + 1);
	strcat(line, "\n");
	fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0) {
		return ROTATE_IO;
	}
	ok = write_all(fd, line) == 0;
	close(fd);
	if (!ok) {
		return ROTATE_IO;
	}

	memcpy(entries[nentries].id, dev->id, DEVICE_ID_LEN);
	memcpy(entries[nentries].pub, pub, VPN_PUB_LEN);
	nentries++;
	memcpy(dev->rot_pub, pub, VPN_PUB_LEN);
	dev->has_rot = 1;
	return ROTATE_RECORDED;
}
