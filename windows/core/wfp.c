#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

#include "wfp.h"

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "iphlpapi.lib")

/* 우리 필터를 모아 두는 하위 계층. 다른 제품의 필터와 섞이지 않고, 무게(weight)는 이 안에서만 견준다. */
static const GUID ZTGATE_SUBLAYER =
	{ 0x6c1f6b2e, 0x2a8d, 0x4f43, { 0x9b, 0x4e, 0x52, 0x7a, 0x1d, 0x0c, 0x93, 0x5e } };

static HANDLE engine;

/* 전체 터널 동안의 IPv6 막기 (wfp_block_ipv6). 따로 세션과 하위 계층을 쓴다. */
static const GUID ZTGATE_SUBLAYER_V6 =
	{ 0x0f3a9c41, 0x7d2e, 0x4b8a, { 0xa1, 0x55, 0x3c, 0x9e, 0x62, 0x0b, 0xd4, 0x17 } };

static HANDLE engine6;

void wfp_clear(void)
{
	/* 동적 세션을 닫으면 그 세션이 만든 하위 계층과 필터가 모두 사라진다. */
	if (engine) {
		FwpmEngineClose0(engine);
		engine = NULL;
	}
}

static DWORD add_filter(const struct in_addr *addr, uint8_t prefix_len, FWP_ACTION_TYPE action, UINT8 weight)
{
	FWPM_FILTER_CONDITION0 cond;
	FWP_V4_ADDR_AND_MASK am;
	FWPM_FILTER0 f;
	UINT64 id;

	/* WFP 는 주소와 마스크를 호스트 바이트 순서로 받는다. */
	am.addr = ntohl(addr->s_addr);
	am.mask = prefix_len == 0 ? 0 : 0xFFFFFFFFu << (32 - prefix_len);

	memset(&cond, 0, sizeof(cond));
	cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
	cond.matchType = FWP_MATCH_EQUAL;
	cond.conditionValue.type = FWP_V4_ADDR_MASK;
	cond.conditionValue.v4AddrMask = &am;

	memset(&f, 0, sizeof(f));
	f.displayData.name = action == FWP_ACTION_BLOCK ? L"ztgate: internal network while the tunnel is down" :
		L"ztgate: the server";
	f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
	f.subLayerKey = ZTGATE_SUBLAYER;
	f.weight.type = FWP_UINT8;
	f.weight.uint8 = weight;
	f.numFilterConditions = 1;
	f.filterCondition = &cond;
	f.action.type = action;

	return FwpmFilterAdd0(engine, &f, NULL, &id);
}

int wfp_block(const net_route_t *nets, int n, const struct in_addr *allow, int n_allow)
{
	FWPM_SESSION0 session;
	FWPM_SUBLAYER0 sub;
	DWORD err;
	int i;

	wfp_clear();
	if (n == 0) {
		return 0;
	}

	memset(&session, 0, sizeof(session));
	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	err = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine);
	if (err != ERROR_SUCCESS) {
		engine = NULL;
		return -1;
	}

	err = FwpmTransactionBegin0(engine, 0);
	if (err != ERROR_SUCCESS) {
		wfp_clear();
		return -1;
	}

	memset(&sub, 0, sizeof(sub));
	sub.subLayerKey = ZTGATE_SUBLAYER;
	sub.displayData.name = L"ztgate";
	sub.weight = 0x100;
	err = FwpmSubLayerAdd0(engine, &sub, NULL);

	/* 서버는 내부 대역 안에 있어도 닿아야 한다 (그래야 터널을 다시 연다). 막는 것보다 무겁게. */
	for (i = 0; err == ERROR_SUCCESS && i < n_allow; i++) {
		err = add_filter(&allow[i], 32, FWP_ACTION_PERMIT, 15);
	}
	for (i = 0; err == ERROR_SUCCESS && i < n; i++) {
		struct in_addr a = { .s_addr = nets[i].addr };

		err = add_filter(&a, nets[i].prefix_len, FWP_ACTION_BLOCK, 1);
	}

	if (err != ERROR_SUCCESS) {
		FwpmTransactionAbort0(engine);
		wfp_clear();
		return -1;
	}
	if (FwpmTransactionCommit0(engine) != ERROR_SUCCESS) {
		wfp_clear();
		return -1;
	}
	return 0;
}

void wfp_clear_ipv6(void)
{
	if (engine6) {
		FwpmEngineClose0(engine6);
		engine6 = NULL;
	}
}

/* 나가는 IPv6 연결에 거는 필터 하나. cond 가 NULL 이면 조건 없이 모두에. */
static DWORD add_filter6(FWPM_FILTER_CONDITION0 *cond, FWP_ACTION_TYPE action, UINT8 weight, const wchar_t *name)
{
	FWPM_FILTER0 f;
	UINT64 id;

	memset(&f, 0, sizeof(f));
	f.displayData.name = (wchar_t *)name;
	f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
	f.subLayerKey = ZTGATE_SUBLAYER_V6;
	f.weight.type = FWP_UINT8;
	f.weight.uint8 = weight;
	f.numFilterConditions = cond != NULL ? 1 : 0;
	f.filterCondition = cond;
	f.action.type = action;

	return FwpmFilterAdd0(engine6, &f, NULL, &id);
}

static DWORD permit_v6_prefix(const UINT8 addr[16], UINT8 prefix_len)
{
	FWPM_FILTER_CONDITION0 cond;
	FWP_V6_ADDR_AND_MASK am;

	memcpy(am.addr, addr, 16);
	am.prefixLength = prefix_len;
	memset(&cond, 0, sizeof(cond));
	cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
	cond.matchType = FWP_MATCH_EQUAL;
	cond.conditionValue.type = FWP_V6_ADDR_MASK;
	cond.conditionValue.v6AddrMask = &am;

	return add_filter6(&cond, FWP_ACTION_PERMIT, 15, L"ztgate: ipv6 kept during the full tunnel");
}

int wfp_block_ipv6(const IN6_ADDR *allow, int n_allow, const NET_LUID *tun)
{
	FWPM_FILTER_CONDITION0 via;
	UINT64 tun_luid = tun != NULL ? tun->Value : 0;
	static const UINT8 link_local[16] = { 0xfe, 0x80 };
	static const UINT8 multicast[16] = { 0xff };
	FWPM_SESSION0 session;
	FWPM_SUBLAYER0 sub;
	FWPM_FILTER_CONDITION0 loop;
	DWORD err;
	int i;

	wfp_clear_ipv6();

	memset(&session, 0, sizeof(session));
	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	err = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine6);
	if (err != ERROR_SUCCESS) {
		engine6 = NULL;
		return -1;
	}
	err = FwpmTransactionBegin0(engine6, 0);
	if (err != ERROR_SUCCESS) {
		wfp_clear_ipv6();
		return -1;
	}

	memset(&sub, 0, sizeof(sub));
	sub.subLayerKey = ZTGATE_SUBLAYER_V6;
	sub.displayData.name = L"ztgate full tunnel ipv6";
	sub.weight = 0x100;
	err = FwpmSubLayerAdd0(engine6, &sub, NULL);

	/* 루프백(::1 과 이 PC 의 주소로 가는 것)은 망으로 나가지 않는다. */
	memset(&loop, 0, sizeof(loop));
	loop.fieldKey = FWPM_CONDITION_FLAGS;
	loop.matchType = FWP_MATCH_FLAGS_ALL_SET;
	loop.conditionValue.type = FWP_UINT32;
	loop.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
	if (err == ERROR_SUCCESS) {
		err = add_filter6(&loop, FWP_ACTION_PERMIT, 15, L"ztgate: ipv6 loopback during the full tunnel");
	}
	if (err == ERROR_SUCCESS) {
		err = permit_v6_prefix(link_local, 10);
	}
	if (err == ERROR_SUCCESS) {
		err = permit_v6_prefix(multicast, 8);
	}
	for (i = 0; err == ERROR_SUCCESS && i < n_allow; i++) {
		err = permit_v6_prefix(allow[i].u.Byte, 128);
	}
	/* 터널 안 IPv6: tun 어댑터로 나가는 것은 터널 안이다. */
	if (err == ERROR_SUCCESS && tun != NULL) {
		memset(&via, 0, sizeof(via));
		via.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
		via.matchType = FWP_MATCH_EQUAL;
		via.conditionValue.type = FWP_UINT64;
		via.conditionValue.uint64 = &tun_luid;
		err = add_filter6(&via, FWP_ACTION_PERMIT, 15, L"ztgate: ipv6 inside the tunnel");
	}
	if (err == ERROR_SUCCESS) {
		err = add_filter6(NULL, FWP_ACTION_BLOCK, 1, L"ztgate: ipv6 outside the full tunnel");
	}

	if (err != ERROR_SUCCESS) {
		FwpmTransactionAbort0(engine6);
		wfp_clear_ipv6();
		return -1;
	}
	if (FwpmTransactionCommit0(engine6) != ERROR_SUCCESS) {
		wfp_clear_ipv6();
		return -1;
	}
	return 0;
}

/* ZTGATE_SUBLAYER_V6 에 있는 필터 수. 셀 수 없으면 -1. */
static int count_v6_filters(void)
{
	FWPM_FILTER_ENUM_TEMPLATE0 tmpl;
	FWPM_SESSION0 session;
	FWPM_FILTER0 **filters = NULL;
	HANDLE e = NULL, h = NULL;
	UINT32 got = 0, i;
	int n = -1;

	memset(&session, 0, sizeof(session));
	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &e) != ERROR_SUCCESS) {
		return -1;
	}
	memset(&tmpl, 0, sizeof(tmpl));
	tmpl.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
	tmpl.actionMask = 0xFFFFFFFF;
	if (FwpmFilterCreateEnumHandle0(e, &tmpl, &h) == ERROR_SUCCESS &&
			FwpmFilterEnum0(e, h, 4096, &filters, &got) == ERROR_SUCCESS) {
		n = 0;
		for (i = 0; i < got; i++) {
			if (IsEqualGUID(&filters[i]->subLayerKey, &ZTGATE_SUBLAYER_V6)) {
				n++;
			}
		}
		FwpmFreeMemory0((void **)&filters);
	}
	if (h != NULL) {
		FwpmFilterDestroyEnumHandle0(e, h);
	}
	FwpmEngineClose0(e);
	return n;
}

static int elevated(void)
{
	TOKEN_ELEVATION te;
	HANDLE tok;
	DWORD len;
	int ok = 0;

	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		ok = GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &len) && te.TokenIsElevated;
		CloseHandle(tok);
	}
	return ok;
}

static int wfp_report(const char *name, int ok)
{
	printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
	return !ok;
}

int wfp_selftest(void)
{
	IN6_ADDR keep[2];
	NET_LUID lo;
	int failed = 0;

	if (!elevated()) {
		printf("%-28s %s\n", "wfp ipv6 (needs admin)", "skipped");
		return 0;
	}
	memset(keep, 0, sizeof(keep));
	keep[0].u.Byte[0] = 0x20;	/* 2001:db8::1, 2001:db8::2 */
	keep[0].u.Byte[1] = 0x01;
	keep[0].u.Byte[2] = 0x0d;
	keep[0].u.Byte[3] = 0xb8;
	keep[1] = keep[0];
	keep[0].u.Byte[15] = 1;
	keep[1].u.Byte[15] = 2;

	/* 루프백, 링크 로컬, 멀티캐스트, 서버마다 하나, 나머지를 막는 하나. */
	failed |= wfp_report("wfp ipv6: block, 1 server", wfp_block_ipv6(keep, 1, NULL) == 0 && count_v6_filters() == 5);
	failed |= wfp_report("wfp ipv6: again, 2 servers", wfp_block_ipv6(keep, 2, NULL) == 0 && count_v6_filters() == 6);
	/* 터널 어댑터 자리에 루프백 어댑터(번호 1)를 준다. 필터 하나가 는다. */
	if (ConvertInterfaceIndexToLuid(1, &lo) == NO_ERROR) {
		failed |= wfp_report("wfp ipv6: and the tunnel adapter", wfp_block_ipv6(keep, 1, &lo) == 0 && count_v6_filters() == 6);
	}
	wfp_clear_ipv6();
	failed |= wfp_report("wfp ipv6: cleared", count_v6_filters() == 0);
	return failed;
}
