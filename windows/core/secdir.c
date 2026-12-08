#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdio.h>
#include <wchar.h>

#include "secdir.h"

/* 사용자가 만든 폴더는 DACL 에서 SYSTEM 을 뺐을 수 있다. SeRestorePrivilege 가 켜져 있으면
 * FILE_FLAG_BACKUP_SEMANTICS 로 여는 쪽은 DACL 과 상관없이 WRITE_DAC / WRITE_OWNER 를 받는다. SYSTEM 의
 * 토큰에는 이 권한이 있지만 꺼져 있을 수 있어 켠다. 없으면(관리자가 아닌 프로세스) 그냥 실패한다. */
static void enable_restore(void)
{
	TOKEN_PRIVILEGES tp;
	HANDLE tok;

	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) {
		return;
	}
	tp.PrivilegeCount = 1;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	if (LookupPrivilegeValueW(NULL, SE_RESTORE_NAME, &tp.Privileges[0].Luid)) {
		AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
	}
	CloseHandle(tok);
}

/* 재분석 지점을 따라가지 않고 그 이름 자체를 연다. */
static HANDLE open_dir(const wchar_t *path, DWORD *attrs)
{
	BY_HANDLE_FILE_INFORMATION fi;
	HANDLE h;

	h = CreateFileW(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
	if (h == INVALID_HANDLE_VALUE) {
		return h;
	}
	if (!GetFileInformationByHandle(h, &fi)) {
		CloseHandle(h);
		return INVALID_HANDLE_VALUE;
	}
	*attrs = fi.dwFileAttributes;
	return h;
}

/* SYSTEM 이나 Administrators 가 소유한 폴더. 관리자가 아닌 사용자는 소유자를 이렇게 둘 수 없으니, 그런
 * 폴더는 서비스나 관리자가 만든 것이다. */
static int trusted_owner(HANDLE h)
{
	PSECURITY_DESCRIPTOR sd = NULL;
	PSID o = NULL;
	int ok;

	if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &o, NULL, NULL, NULL, &sd) != ERROR_SUCCESS) {
		return 0;
	}
	ok = o && (IsWellKnownSid(o, WinLocalSystemSid) || IsWellKnownSid(o, WinBuiltinAdministratorsSid));
	LocalFree(sd);
	return ok;
}

/* path 를 path.untrusted-<틱> 으로 옮긴다. 다른 쪽이 FILE_SHARE_DELETE 없이 열어 두었으면 열지 못해 -1. */
static int move_aside(const wchar_t *path)
{
	union {
		FILE_RENAME_INFO info;
		BYTE raw[sizeof(FILE_RENAME_INFO) + (MAX_PATH + 40) * sizeof(wchar_t)];
	} r;
	wchar_t to[MAX_PATH + 40];
	HANDLE h;
	BOOL ok;

	h = CreateFileW(path, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
	if (h == INVALID_HANDLE_VALUE) {
		return -1;
	}
	swprintf(to, MAX_PATH + 40, L"%ls.untrusted-%llu", path, (unsigned long long)GetTickCount64());
	memset(&r, 0, sizeof(r));
	r.info.ReplaceIfExists = FALSE;
	r.info.RootDirectory = NULL;
	r.info.FileNameLength = (DWORD)(wcslen(to) * sizeof(wchar_t));
	memcpy(r.info.FileName, to, r.info.FileNameLength);
	ok = SetFileInformationByHandle(h, FileRenameInfo, &r.info, sizeof(r));
	CloseHandle(h);
	return ok ? 0 : -1;
}

int secdir_make(const wchar_t *path, const wchar_t *sddl)
{
	SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
	PSID owner = NULL;
	PACL dacl = NULL;
	BOOL present = FALSE, defaulted = FALSE;
	DWORD attrs = 0;
	HANDLE h;
	int tries;
	int ret = -1;

	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) {
		return -1;
	}
	if (!GetSecurityDescriptorOwner(sa.lpSecurityDescriptor, &owner, &defaulted) || !owner ||
			!GetSecurityDescriptorDacl(sa.lpSecurityDescriptor, &present, &dacl, &defaulted) || !present) {
		goto out;
	}

	enable_restore();
	/* 이름을 치운 사이 누가 같은 이름을 다시 만들 수 있어 몇 번 되풀이한다 (위 폴더가 ProgramData 일 때). */
	for (tries = 0; tries < 3 && ret < 0; tries++) {
		CreateDirectoryW(path, &sa);
		h = open_dir(path, &attrs);
		if (h == INVALID_HANDLE_VALUE) {
			break;
		}
		if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
			/* 누가 둔 링크다. RemoveDirectoryW 는 링크만 지우고 가리키던 곳은 건드리지 않는다. */
			CloseHandle(h);
			RemoveDirectoryW(path);
			continue;
		}
		if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
			CloseHandle(h);
			break;
		}
		if (!trusted_owner(h)) {
			/* 사용자가 먼저 만든 폴더다. 소유자와 DACL 을 다시 걸어도, 그 전에 사용자가 연 핸들은 DACL 을
			 * 바꾸는 권한을 그대로 가진다. 핸들은 이름이 아니라 폴더를 따라가므로, 그 폴더를 다른 이름으로
			 * 치우고 처음부터 보호된 폴더를 새로 만든다. 치우지 못하면 이 폴더에는 쓰지 않는다. */
			CloseHandle(h);
			if (move_aside(path) < 0) {
				break;
			}
			continue;
		}
		if (SetSecurityInfo(h, SE_FILE_OBJECT,
				OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
				owner, NULL, dacl, NULL) == ERROR_SUCCESS) {
			ret = 0;
		}
		CloseHandle(h);
		break;
	}

out:
	LocalFree(sa.lpSecurityDescriptor);
	return ret;
}

/* ---- selftest --------------------------------------------------------------- */

static int st(const char *name, int ok)
{
	printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
	return !ok;
}

static int elevated(void)
{
	TOKEN_ELEVATION e;
	DWORD n;
	HANDLE tok;
	int ret = 0;

	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		ret = GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &n) && e.TokenIsElevated;
		CloseHandle(tok);
	}
	return ret;
}

/* 사용자가 먼저 만든 폴더: 소유자는 이 사용자, 누구나 무엇이든 할 수 있다. */
static int make_user_dir(const wchar_t *path)
{
	SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
	wchar_t sddl[256];
	char buf[256];
	TOKEN_USER *tu = (TOKEN_USER *)buf;
	LPWSTR sid = NULL;
	DWORD n;
	HANDLE tok;
	int ok = 0;

	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		return 0;
	}
	if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n) && ConvertSidToStringSidW(tu->User.Sid, &sid)) {
		swprintf(sddl, 256, L"O:%lsD:P(A;OICI;FA;;;WD)", sid);
		if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) {
			ok = CreateDirectoryW(path, &sa) != 0;
			LocalFree(sa.lpSecurityDescriptor);
		}
		LocalFree(sid);
	}
	CloseHandle(tok);
	return ok;
}

/* path 의 지금 DACL 에 Everyone(WD) 의 허용이 있는가. */
static int everyone_allowed(const wchar_t *path)
{
	PSECURITY_DESCRIPTOR sd = NULL;
	LPWSTR text = NULL;
	int ret = 1;

	if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS &&
			ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, NULL)) {
		ret = wcsstr(text, L";WD)") != NULL;
	}
	LocalFree(text);
	LocalFree(sd);
	return ret;
}

static void remove_tree(const wchar_t *dir)
{
	WIN32_FIND_DATAW fd;
	wchar_t pat[MAX_PATH], sub[MAX_PATH];
	HANDLE f;

	swprintf(pat, MAX_PATH, L"%ls*", dir);
	f = FindFirstFileW(pat, &fd);
	if (f == INVALID_HANDLE_VALUE) {
		return;
	}
	do {
		wchar_t *slash = wcsrchr(dir, L'\\');

		swprintf(sub, MAX_PATH, L"%.*ls\\%ls", (int)(slash - dir), dir, fd.cFileName);
		RemoveDirectoryW(sub);
	} while (FindNextFileW(f, &fd));
	FindClose(f);
}

int secdir_selftest(void)
{
	static const wchar_t *const sys = L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
	wchar_t tmp[MAX_PATH], a[MAX_PATH], b[MAX_PATH];
	PACL open_dacl = NULL;
	EXPLICIT_ACCESSW ea;
	HANDLE h;
	int fail = 0;

	if (!elevated()) {
		printf("%-28s %s\n", "secdir (needs admin)", "skipped");
		return 0;
	}
	GetTempPathW(MAX_PATH, tmp);
	swprintf(a, MAX_PATH, L"%lsztgate-secdir-%lu-a", tmp, GetCurrentProcessId());
	swprintf(b, MAX_PATH, L"%lsztgate-secdir-%lu-b", tmp, GetCurrentProcessId());

	/* 공격: 사용자가 먼저 만든 폴더의 핸들(DACL 을 바꿀 수 있다)을 쥐고 있다가, 서비스가 맞춘 뒤 되돌린다. */
	fail |= st("secdir: user dir made", make_user_dir(a));
	h = CreateFileW(a, READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
			OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
	fail |= st("secdir: takes a user's dir", secdir_make(a, sys) == 0);
	memset(&ea, 0, sizeof(ea));
	ea.grfAccessPermissions = GENERIC_ALL;
	ea.grfAccessMode = SET_ACCESS;
	ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
	ea.Trustee.TrusteeForm = TRUSTEE_IS_NAME;
	ea.Trustee.ptstrName = L"EVERYONE";
	if (h != INVALID_HANDLE_VALUE && SetEntriesInAclW(1, &ea, NULL, &open_dacl) == ERROR_SUCCESS) {
		SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
				NULL, NULL, open_dacl, NULL);
		LocalFree(open_dacl);
	}
	fail |= st("secdir: an old handle can't reopen", !everyone_allowed(a));
	if (h != INVALID_HANDLE_VALUE) {
		CloseHandle(h);
	}

	/* 사용자가 이름을 못 바꾸게 쥐고 있으면 그 폴더는 쓰지 않는다. 공유 모드는 데이터 접근(여기서는 목록
	 * 읽기)을 받은 핸들만 따지므로, READ_CONTROL 만으로 연 핸들은 이름 바꾸기를 막지 못한다. */
	make_user_dir(b);
	h = CreateFileW(b, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
			FILE_FLAG_BACKUP_SEMANTICS, NULL);
	fail |= st("secdir: refuses a held dir", h != INVALID_HANDLE_VALUE && secdir_make(b, sys) < 0);
	if (h != INVALID_HANDLE_VALUE) {
		CloseHandle(h);
	}

	remove_tree(a);
	remove_tree(b);
	return fail;
}
