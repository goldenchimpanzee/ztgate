#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wintrust.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "update.h"
#include "crypt.h"
#include "secdir.h"
#include "json.h"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

#define MANIFEST_MAX	(16 * 1024)
#define MSI_MAX		(64 * 1024 * 1024)
#define STATE_REG_PATH	L"Software\\ztgate\\service"
#define RETRY_SAME_SEC	(24 * 3600)

/* url 을 GET 해 받은 것을 (*out, *len) 에. 2xx 가 아니면 실패. 돌려보내기는 같은 체계 안에서만 따른다
 * (WinHTTP 의 기본: https -> http 로는 가지 않는다). */
static int http_get(const wchar_t *url, int allow_http, size_t max, char **out, size_t *len)
{
	URL_COMPONENTS u;
	wchar_t host[256], path[2048];
	HINTERNET s = NULL, c = NULL, r = NULL;
	DWORD status = 0, sl = sizeof(status);
	char *buf = NULL;
	size_t n = 0;
	int ret = -1;

	memset(&u, 0, sizeof(u));
	u.dwStructSize = sizeof(u);
	u.lpszHostName = host;
	u.dwHostNameLength = sizeof(host) / sizeof(host[0]);
	u.lpszUrlPath = path;
	u.dwUrlPathLength = sizeof(path) / sizeof(path[0]);
	if (!WinHttpCrackUrl(url, 0, 0, &u) || (u.nScheme != INTERNET_SCHEME_HTTPS && !allow_http)) {
		return -1;
	}

	s = WinHttpOpen(L"ztgate-update", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
			WINHTTP_NO_PROXY_BYPASS, 0);
	if (!s) {
		return -1;
	}
	WinHttpSetTimeouts(s, 10000, 10000, 15000, 30000);
	c = WinHttpConnect(s, host, u.nPort, 0);
	r = c ? WinHttpOpenRequest(c, L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
			u.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0) : NULL;
	if (!r || !WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
			!WinHttpReceiveResponse(r, NULL) ||
			!WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
				WINHTTP_HEADER_NAME_BY_INDEX, &status, &sl, WINHTTP_NO_HEADER_INDEX) ||
			status < 200 || status >= 300) {
		goto out;
	}

	buf = malloc(max + 1);
	if (!buf) {
		goto out;
	}
	for (;;) {
		DWORD got = 0;

		if (!WinHttpReadData(r, buf + n, (DWORD)(max - n < 65536 ? max - n : 65536), &got)) {
			goto out;
		}
		if (got == 0) {
			break;
		}
		n += got;
		if (n >= max) {
			goto out;	/* 너무 크다 */
		}
	}
	buf[n] = '\0';
	*out = buf;
	*len = n;
	buf = NULL;
	ret = 0;

out:
	free(buf);
	if (r) WinHttpCloseHandle(r);
	if (c) WinHttpCloseHandle(c);
	WinHttpCloseHandle(s);
	return ret;
}

/* "0.9.1" -> 0x0000000900010000 처럼 네 칸을 16비트씩. 틀리면 0. */
static unsigned long long version_parse(const char *s)
{
	unsigned long long v = 0;
	int parts = 0;

	while (parts < 4) {
		char *end;
		unsigned long p = strtoul(s, &end, 10);

		if (end == s || p > 0xFFFF) {
			return 0;
		}
		v = v << 16 | p;
		parts++;
		if (*end == '\0') {
			break;
		}
		if (*end != '.') {
			return 0;
		}
		s = end + 1;
	}
	return v << (16 * (4 - parts));
}

static unsigned long long version_self(void)
{
	wchar_t path[MAX_PATH];
	VS_FIXEDFILEINFO *fi;
	UINT fl = 0;
	DWORD dummy, sz;
	void *data;
	unsigned long long v = 0;

	if (!GetModuleFileNameW(NULL, path, MAX_PATH) || (sz = GetFileVersionInfoSizeW(path, &dummy)) == 0) {
		return 0;
	}
	data = malloc(sz);
	if (data && GetFileVersionInfoW(path, 0, sz, data) && VerQueryValueW(data, L"\\", (void **)&fi, &fl) && fl) {
		v = (unsigned long long)fi->dwFileVersionMS << 32 | fi->dwFileVersionLS;
	}
	free(data);
	return v;
}

/* 정확히 2n 글자의 16진수 -> n 바이트. */
static int hex_bytes(const char *s, uint8_t *out, size_t n)
{
	for (size_t i = 0; i < 2 * n; i++) {
		if (!isxdigit((unsigned char)s[i])) {
			return -1;
		}
	}
	if (s[2 * n] != '\0') {
		return -1;
	}
	for (size_t i = 0; i < n; i++) {
		unsigned int b;

		sscanf(s + 2 * i, "%2x", &b);
		out[i] = (uint8_t)b;
	}
	return 0;
}

/* ECDSA P-256 / SHA-256, 서명은 r | s (CNG 의 형식 그대로). 곡선 위의 점이 아닌 공개키는 가져오기에서 걸린다. */
static int p256_verify(const uint8_t pub[UPDATE_PUB_LEN], const uint8_t *msg, size_t len, const uint8_t sig[64])
{
	struct { BCRYPT_ECCKEY_BLOB h; uint8_t xy[UPDATE_PUB_LEN]; } blob;
	BCRYPT_ALG_HANDLE alg = NULL;
	BCRYPT_KEY_HANDLE key = NULL;
	uint8_t hash[32];
	int ok = 0;

	if (crypt_sha256(msg, len, hash) < 0) {
		return 0;
	}
	blob.h.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
	blob.h.cbKey = 32;
	memcpy(blob.xy, pub, UPDATE_PUB_LEN);
	if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0)) &&
			BCRYPT_SUCCESS(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &key, (PUCHAR)&blob, sizeof(blob), 0)) &&
			BCRYPT_SUCCESS(BCryptVerifySignature(key, NULL, hash, sizeof(hash), (PUCHAR)sig, 64, 0))) {
		ok = 1;
	}
	if (key) BCryptDestroyKey(key);
	if (alg) BCryptCloseAlgorithmProvider(alg, 0);
	return ok;
}

int update_verify(const char *version, const char *sha_hex, const char *sig_hex,
		const uint8_t (*keys)[UPDATE_PUB_LEN], int n_keys)
{
	static const char label[] = "ztgate update v1\n";
	char msg[sizeof(label) + 32 + 1 + 64];
	uint8_t sig[64];
	int n, i;

	if (hex_bytes(sig_hex, sig, sizeof(sig)) < 0) {
		return 0;
	}
	n = snprintf(msg, sizeof(msg), "%s%s\n%s", label, version, sha_hex);
	if (n < 0 || (size_t)n >= sizeof(msg)) {
		return 0;
	}
	for (i = 0; i < n_keys; i++) {
		if (p256_verify(keys[i], (const uint8_t *)msg, (size_t)n, sig)) {
			return 1;
		}
	}
	return 0;
}

/* 같은 버전을 하루 안에 다시 하지 않는다. */
static int tried_recently(const char *version)
{
	char last[32] = "";
	DWORD len = sizeof(last), at = 0, al = sizeof(at);

	if (RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\ztgate\\service", "update_tried", RRF_RT_REG_SZ, NULL, last, &len) != ERROR_SUCCESS ||
			RegGetValueW(HKEY_LOCAL_MACHINE, STATE_REG_PATH, L"update_tried_at", RRF_RT_REG_DWORD, NULL, &at, &al) != ERROR_SUCCESS) {
		return 0;
	}
	return strcmp(last, version) == 0 && (DWORD)time(NULL) - at < RETRY_SAME_SEC;
}

static void mark_tried(const char *version)
{
	HKEY key;
	DWORD now = (DWORD)time(NULL);

	if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, STATE_REG_PATH, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL) != ERROR_SUCCESS) {
		return;
	}
	RegSetValueExA(key, "update_tried", 0, REG_SZ, (const BYTE *)version, (DWORD)strlen(version) + 1);
	RegSetValueExW(key, L"update_tried_at", 0, REG_DWORD, (const BYTE *)&now, sizeof(now));
	RegCloseKey(key);
}

/* 받은 MSI 를 둘 폴더. 사용자가 바꿔치기하지 못해야 한다.
 *
 * SYSTEM 이 부른 GetTempPath2W 는 C:\Windows\SystemTemp 를 돌려준다 (Windows 11, 빌드 20348 이상). 처음부터
 * SYSTEM 과 관리자만 열 수 있는 폴더라, 사용자가 미리 만들어 두거나 열어 둔 핸들이 있을 수 없다.
 * %ProgramData%\ztgate\update 는 소유자와 DACL 을 다시 걸어도, 걸기 전에 사용자가 열어 둔 폴더 핸들의 권한이
 * 남는다. 그 함수가 없는 옛 Windows 에서만 그 폴더를 쓴다. */
static int update_dir(wchar_t *dir, size_t cap)
{
	typedef DWORD (WINAPI *temp_path2_fn)(DWORD, LPWSTR);
	temp_path2_fn temp_path2;
	wchar_t base[MAX_PATH];
	DWORD n;

	temp_path2 = (temp_path2_fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTempPath2W");
	if (temp_path2 != NULL && (n = temp_path2((DWORD)cap, dir)) > 1 && n < cap) {
		if (dir[n - 1] == L'\\') {
			dir[n - 1] = L'\0';
		}
		return 0;
	}

	if (!GetEnvironmentVariableW(L"ProgramData", base, MAX_PATH)) {
		return -1;
	}
	/* 위 폴더도 맞춘다. 사용자가 소유한 위 폴더에서는 update 를 치우고 다른 것을 둘 수 있다. */
	swprintf(dir, cap, L"%ls\\ztgate", base);
	if (secdir_make(dir, SECDIR_BASE_SDDL) < 0) {
		return -1;
	}
	swprintf(dir, cap, L"%ls\\ztgate\\update", base);
	return secdir_make(dir, L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
}

/* 맨 바깥 객체의 문자열 값. 없으면 -1. */
static int str_field(const char *s, const json_tok_t *t, const char *key, char *out, size_t cap)
{
	int i = json_get(s, t, 0, key);

	return i < 0 ? -1 : json_string(s, t, i, out, cap);
}

int update_signer(const wchar_t *path, wchar_t *subject, size_t cap)
{
	GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
	WINTRUST_FILE_INFO fi;
	WINTRUST_DATA wd;
	CRYPT_PROVIDER_DATA *pd;
	CRYPT_PROVIDER_SGNR *sg;
	CRYPT_PROVIDER_CERT *pc;
	LONG st;
	int ret = -1;

	memset(&fi, 0, sizeof(fi));
	fi.cbStruct = sizeof(fi);
	fi.pcwszFilePath = path;
	memset(&wd, 0, sizeof(wd));
	wd.cbStruct = sizeof(wd);
	wd.dwUIChoice = WTD_UI_NONE;
	/* 업데이트는 오프라인일 때도 돈다. 폐지 확인 때문에 늘 실패하지 않게 받지 않고, 캐시만 쓴다. */
	wd.fdwRevocationChecks = WTD_REVOKE_NONE;
	wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
	wd.dwUnionChoice = WTD_CHOICE_FILE;
	wd.pFile = &fi;
	wd.dwStateAction = WTD_STATEACTION_VERIFY;

	st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
	if (st == TRUST_E_NOSIGNATURE || st == TRUST_E_SUBJECT_FORM_UNKNOWN || st == TRUST_E_PROVIDER_UNKNOWN) {
		ret = 0;
	} else if (st == ERROR_SUCCESS) {
		pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
		sg = pd != NULL ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
		pc = sg != NULL ? WTHelperGetProvCertFromChain(sg, 0) : NULL;
		if (pc != NULL && CertNameToStrW(X509_ASN_ENCODING, &pc->pCert->pCertInfo->Subject, CERT_X500_NAME_STR,
				subject, (DWORD)cap) > 1) {
			ret = 1;
		}
	}
	wd.dwStateAction = WTD_STATEACTION_CLOSE;
	WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
	return ret;
}

int update_signer_ok(int mine, const wchar_t *mine_subject, int msi, const wchar_t *msi_subject)
{
	/* 이 서비스의 서명이 없거나 맞지 않으면 (서명 없이 빌드한 판) 매니페스트의 서명만으로 정한다. */
	if (mine != 1) {
		return 1;
	}
	return msi == 1 && wcscmp(mine_subject, msi_subject) == 0;
}

/* 받은 MSI 를 설치해도 되는가 (update_signer_ok). 안 되면 까닭을 남긴다. */
static int signer_allows(const wchar_t *msi, update_log_fn log)
{
	wchar_t self[MAX_PATH], mine_subject[512] = L"", msi_subject[512] = L"";
	int mine, got;

	if (GetModuleFileNameW(NULL, self, MAX_PATH) == 0) {
		log("update: cannot find this program's file, not installing");
		return 0;
	}
	mine = update_signer(self, mine_subject, 512);
	if (mine != 1) {
		return 1;
	}
	got = update_signer(msi, msi_subject, 512);
	if (update_signer_ok(mine, mine_subject, got, msi_subject)) {
		return 1;
	}
	if (got == 0) {
		log("update: this service is code signed but the installer is not, not installing");
	} else if (got < 0) {
		log("update: the installer's code signature does not verify, not installing");
	} else {
		log("update: the installer is signed by \"%ls\", not by \"%ls\" like this service, not installing",
				msi_subject, mine_subject);
	}
	return 0;
}

int update_check(const wchar_t *manifest_url, int allow_http, const uint8_t (*keys)[UPDATE_PUB_LEN], int n_keys,
		update_log_fn log)
{
	json_tok_t tok[32];
	char *man = NULL, *msi = NULL;
	size_t man_len = 0, msi_len = 0;
	char version[32], msi_url[1024], sha_hex[80], sig_hex[160];
	wchar_t wurl[1024], dir[MAX_PATH], file[MAX_PATH], cmd[2 * MAX_PATH + 64];
	uint8_t want[32], got[32];
	unsigned long long newv, mine;
	STARTUPINFOW si;
	PROCESS_INFORMATION pi;
	HANDLE f;
	DWORD written;
	int n, ret = -1;

	if (n_keys <= 0) {
		log("update: no usable UpdatePublicKey policy (missing or not 128 hex), not updating");
		return -1;
	}
	if (http_get(manifest_url, allow_http, MANIFEST_MAX, &man, &man_len) < 0) {
		log("update: cannot fetch the manifest");
		return -1;
	}
	n = json_parse(man, man_len, tok, 32);
	if (n < 1 || tok[0].type != JSON_OBJECT ||
			str_field(man, tok, "version", version, sizeof(version)) < 0 ||
			str_field(man, tok, "msi", msi_url, sizeof(msi_url)) < 0 ||
			str_field(man, tok, "sha256", sha_hex, sizeof(sha_hex)) < 0 ||
			hex_bytes(sha_hex, want, sizeof(want)) < 0 || (newv = version_parse(version)) == 0) {
		log("update: the manifest is not usable");
		goto out;
	}
	/* 서명부터 본다. 맞지 않는 매니페스트는 버전도 믿지 않는다. */
	if (str_field(man, tok, "sig", sig_hex, sizeof(sig_hex)) < 0 ||
			!update_verify(version, sha_hex, sig_hex, keys, n_keys)) {
		log("update: the manifest is not signed by an UpdatePublicKey key, ignoring it");
		goto out;
	}
	mine = version_self();
	if (newv <= mine) {
		ret = 0;
		goto out;
	}
	if (tried_recently(version)) {
		ret = 0;
		goto out;
	}

	log("update: %s is available, downloading", version);
	MultiByteToWideChar(CP_UTF8, 0, msi_url, -1, wurl, 1024);
	if (http_get(wurl, allow_http, MSI_MAX, &msi, &msi_len) < 0) {
		log("update: cannot download the installer");
		goto out;
	}
	if (crypt_sha256((const uint8_t *)msi, msi_len, got) < 0 || !crypt_equal(got, want, sizeof(got))) {
		log("update: the installer does not match the manifest's sha256, not installing");
		goto out;
	}
	if (update_dir(dir, MAX_PATH) < 0) {
		log("update: cannot prepare the update folder");
		goto out;
	}
	swprintf(file, MAX_PATH, L"%ls\\ztgate-%hs.msi", dir, version);
	f = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (f == INVALID_HANDLE_VALUE || !WriteFile(f, msi, (DWORD)msi_len, &written, NULL) || written != msi_len) {
		if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
		log("update: cannot write the installer");
		goto out;
	}
	CloseHandle(f);

	if (!signer_allows(file, log)) {
		DeleteFileW(file);
		goto out;
	}

	/* msiexec 는 따로 돈다. MSI 가 이 서비스를 멈추고 새 것으로 다시 띄운다. */
	mark_tried(version);
	swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"msiexec.exe /i \"%ls\" /qn /norestart /l*v \"%ls.log\"", file, file);
	memset(&si, 0, sizeof(si));
	si.cb = sizeof(si);
	if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
		log("update: cannot start msiexec (%lu)", GetLastError());
		goto out;
	}
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	log("update: installing %s", version);
	ret = 1;

out:
	free(man);
	free(msi);
	return ret;
}

/* ---- selftest ---------------------------------------------------------------
 * tools/update/ztgate_update_sign.py 가 만든 매니페스트다 (openssl 로 서명). 여기서 CNG 로 맞으면 도구와
 * 서비스가 같은 것에 서명하고 확인한다는 뜻이다. */

static const char st_pub_a[] =
	"ac8ae8b75a48ca50ab3785aeb2a2e218c26e2be85f9c817f4f53677f1e4919eb"
	"8c14fa3ab8fd698137a80e0f5c2c866ed2bcfa7b9f0fc623be7317ea27b28fa1";
static const char st_pub_b[] =		/* 다른 키 */
	"c5d7edabe824dca9cf0ddff3eca9e0306f55d464407f165967b6adfac179cab4"
	"0843b5ba92bf12a71092199667e589c15eca601bd0dbd4dc10bb7120bce85ee0";
static const char st_sha[] = "3a03ad80fb48b7ca3d5b51e735aca8c2694c6043e3d6cefa75cfd63cb89d2da0";
static const char st_sig[] =
	"750d542b9acdbce4cb914a148a444a746e22db6e32081d761211b1032f538127"
	"f1117e05adcacb943a9e91eb4fc3d9983e546220de722873e972f2a2bc64efbe";

static int st_report(const char *name, int ok)
{
	printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
	return !ok;
}

/* 실제 파일의 Authenticode. 이 실행 파일은 0 이나 1 이어야 하고, ZTGATE_SELFTEST_SIGNED 의 파일은 1,
 * 그 사본의 가운데 한 바이트를 바꾸면 -1 이다. */
static int signer_file_tests(void)
{
	wchar_t self[MAX_PATH], subject[512], path[MAX_PATH], dir[MAX_PATH], copy[MAX_PATH];
	HANDLE f;
	LARGE_INTEGER size, mid;
	DWORD n;
	uint8_t b;
	int failed = 0, r;

	GetModuleFileNameW(NULL, self, MAX_PATH);
	r = update_signer(self, subject, 512);
	failed |= st_report(r == 1 ? "signer: this program, signed" : "signer: this program, unsigned", r >= 0);

	if (GetEnvironmentVariableW(L"ZTGATE_SELFTEST_SIGNED", path, MAX_PATH) == 0) {
		return failed;
	}
	failed |= st_report("signer: signed file", update_signer(path, subject, 512) == 1);
	GetTempPathW(MAX_PATH, dir);
	if (GetTempFileNameW(dir, L"zts", 0, copy) == 0 || !CopyFileW(path, copy, FALSE)) {
		return failed | st_report("signer: copy for tampering", 0);
	}
	f = CreateFileW(copy, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
	if (f == INVALID_HANDLE_VALUE || !GetFileSizeEx(f, &size)) {
		if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
		DeleteFileW(copy);
		return failed | st_report("signer: copy for tampering", 0);
	}
	mid.QuadPart = size.QuadPart / 2;
	SetFilePointerEx(f, mid, NULL, FILE_BEGIN);
	ReadFile(f, &b, 1, &n, NULL);
	b ^= 0xff;
	SetFilePointerEx(f, mid, NULL, FILE_BEGIN);
	WriteFile(f, &b, 1, &n, NULL);
	CloseHandle(f);
	failed |= st_report("signer: tampered file", update_signer(copy, subject, 512) == -1);
	DeleteFileW(copy);
	return failed;
}

int update_selftest(void)
{
	uint8_t k[3][UPDATE_PUB_LEN];	/* a, b, a — k + 1 부터 둘이면 [b, a] */
	const uint8_t (*keys)[UPDATE_PUB_LEN] = (const uint8_t (*)[UPDATE_PUB_LEN])k;
	char sha[sizeof(st_sha)], sig[sizeof(st_sig)];
	int failed = 0;

	hex_bytes(st_pub_a, k[0], UPDATE_PUB_LEN);
	hex_bytes(st_pub_b, k[1], UPDATE_PUB_LEN);
	memcpy(k[2], k[0], UPDATE_PUB_LEN);

	failed |= st_report("update: signed manifest", update_verify("0.9.3", st_sha, st_sig, keys, 1) == 1);
	failed |= st_report("update: another version", update_verify("0.9.4", st_sha, st_sig, keys, 1) == 0);
	memcpy(sha, st_sha, sizeof(sha));
	sha[63] = sha[63] == '0' ? '1' : '0';
	failed |= st_report("update: another installer", update_verify("0.9.3", sha, st_sig, keys, 1) == 0);
	memcpy(sig, st_sig, sizeof(sig));
	sig[10] = sig[10] == '0' ? '1' : '0';
	failed |= st_report("update: altered signature", update_verify("0.9.3", st_sha, sig, keys, 1) == 0);
	failed |= st_report("update: short signature", update_verify("0.9.3", st_sha, "abcd", keys, 1) == 0);
	failed |= st_report("update: another key", update_verify("0.9.3", st_sha, st_sig, keys + 1, 1) == 0);
	failed |= st_report("update: second of two keys", update_verify("0.9.3", st_sha, st_sig, keys + 1, 2) == 1);
	failed |= st_report("update: no key", update_verify("0.9.3", st_sha, st_sig, keys, 0) == 0);

	failed |= st_report("signer: unsigned service", update_signer_ok(0, L"", 0, L"") == 1);
	failed |= st_report("signer: same subject", update_signer_ok(1, L"CN=a", 1, L"CN=a") == 1);
	failed |= st_report("signer: another subject", update_signer_ok(1, L"CN=a", 1, L"CN=b") == 0);
	failed |= st_report("signer: unsigned installer", update_signer_ok(1, L"CN=a", 0, L"") == 0);
	failed |= st_report("signer: bad installer", update_signer_ok(1, L"CN=a", -1, L"") == 0);
	failed |= signer_file_tests();
	return failed;
}
