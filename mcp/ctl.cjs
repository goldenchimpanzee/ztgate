#!/usr/bin/node
/* ztgate_ctl — MCP 서버가 sudo 로 부르는 서버 관리 프로그램.
 *
 * MCP 서버(server.js)는 일반 계정으로 돌고 권한이 필요한 일은 여기와 배포기(mcp/deploy.cjs, ztgate-deploy)로
 * 넘긴다. sudoers 는 이 둘을 인자 없이 부르는 것만 허용한다(mcp/install.sh). 그래서 MCP 쪽이 뚫려도 서버를
 * 다루는 일은 아래 COMMANDS 에 있는 것이 전부다. 배포기는 허용된 ref 의 커밋을 root 로 빌드해 깔 수 있다
 * (docs/decisions/0014-deploy-from-remote.md).
 *
 * 요청은 argv 가 아니라 stdin 의 JSON 한 덩어리로 받는다. 기기 키가 들어오는데
 * argv 는 ps 와 sudo 로그에 남는다.
 *
 * root 로 도는 코드라 npm 패키지를 쓰지 않는다. 호출한 쪽의 검증은 믿지 않고 여기서
 * 다시 한다. */
'use strict';

/* node: 접두사와 아래에서 쓰는 API 는 Node 18 부터 있다. Ubuntu 22.04 의 기본 nodejs(12)로 돌면 require 에서
 * 죽어 부른 쪽(ztgate status, 콘솔)은 이유 없이 답을 못 받는다. JSON 으로 이유를 알린다. */
if (Number(process.versions.node.split('.')[0]) < 18) {
	process.stdout.write(JSON.stringify({ ok: false, error: `ztgate_ctl needs Node.js 18 or later (this is ${process.version})` }) + '\n');
	process.exit(1);
}

const fs = require('node:fs');
const crypto = require('node:crypto');
const net = require('node:net');
const { spawnSync } = require('node:child_process');

const UNIT = 'ztgate.service';
const ETC = '/etc/ztgate';
const DEVICE_FILE = `${ETC}/devices.conf`;
const ACL_FILE = `${ETC}/acl.conf`;
const ACL_HOSTS_FILE = `${ETC}/acl-hosts`;	/* host= 이름의 주소. ztgate_hosts.py 가 쓴다 (ADR 0016) */
const ENROLL_FILE = `${ETC}/enroll.conf`;
const ENV_FILE = `${ETC}/server.env`;
/* 서버 키 회전 (docs/decisions/0013-server-key-rotation.md). 다음 키와 서버가 쓰는 기록 파일 (server/include/rotate.h). */
const KEY_FILE = `${ETC}/server.key`;
const NEXT_KEY_FILE = `${KEY_FILE}.next`;
const OLD_KEY_FILE = `${KEY_FILE}.old`;
const ROTATE_FILE = `${DEVICE_FILE}.next`;
const LOCK_FILE = `${ETC}/.ztgate.lock`;	/* server/src/enroll.c 의 config_lock 과 같은 파일 */
const ACL_APPLIED = '/run/ztgate/acl.applied';
const STATUS_SOCK = '/run/ztgate/status.sock';
const SERVER_BIN = '/opt/ztgate/server/bin/vpn_server';
const AUTH_CHECK = '/opt/ztgate/test/auth_check.py';
const AUDIT_FILE = '/var/log/ztgate/audit.log';
const AUDIT_EVENTS = ['session_open', 'session_close', 'auth_denied', 'access', 'reload', 'enrolled', 'login', 'logout',
	'admin', 'deploy', 'rotate'];

/* 감사 로그는 계속 자란다. 통째로 읽지 않고 끝에서 이만큼만 본다. */
const AUDIT_TAIL_BYTES = 4 * 1024 * 1024;

/* server/include 의 값과 같아야 한다. 기기 수는 server.env 의 MAX_DEVICES 가 정한다 (envLimit). */
const DEVICES_DEFAULT = 4096;
const RULES_DEFAULT = 1024;	/* server.env 의 MAX_RULES 가 없을 때 */
const MAX_PENDING = 256;	/* server/include/enroll.h */
const ENROLL_REQS_MAX = 256;	/* server/src/enroll.c 의 REQS_MAX (끝의 NUL 포함) */
const ENROLL_CODE_LEN = 25;	/* lib/common/include/proto.h */
const ENROLL_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const LINE_MAX = 511;	/* server/include/policy.h 의 CONF_LINE_MAX (줄바꿈 포함 512) */

const ENV = { PATH: '/usr/sbin:/usr/bin', LC_ALL: 'C' };

class CtlError extends Error {}

function fail(msg) {
	throw new CtlError(msg);
}

function run(cmd, args, opts = {}) {
	const r = spawnSync(cmd, args, {
		encoding: 'utf8',
		env: ENV,
		maxBuffer: 64 * 1024 * 1024,
		...opts,
	});

	if (r.error && r.error.code !== 'ETIMEDOUT') {
		fail(`${cmd}: ${r.error.message}`);
	}

	return r;
}

/* ---- 서버 계정이 가진 폴더의 파일 ------------------------------------------ */

/* /etc/ztgate, /run/ztgate, /var/log/ztgate 는 서버 계정(ztgate) 소유이고 sticky 비트가 없다. 서버를 차지한 쪽은
 * 그 안의 이름을 심볼릭 링크나 FIFO 로 바꿔 둘 수 있고, root 인 여기서 경로를 따라가면 링크 대상(/etc/shadow 같은
 * 것)을 읽거나 덮어쓰거나 만든다. 그래서 그 안의 파일은 O_NOFOLLOW 로 열고, 연 것이 일반 파일인지 fd 로 본다.
 * O_NONBLOCK 은 FIFO 를 열다 멈추지 않으려는 것이다 (일반 파일에는 뜻이 없다). */
const { O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_TRUNC, O_APPEND, O_NOFOLLOW, O_NONBLOCK } = fs.constants;

function openOwned(path, flags) {
	const fd = fs.openSync(path, (flags & ~O_TRUNC) | O_NOFOLLOW | O_NONBLOCK, 0o600);
	const st = fs.fstatSync(fd);

	/* 하드 링크는 fs.protected_hardlinks 가 꺼진 장비에서 남의 파일을 가리킬 수 있다. 그래서 자르는 것(O_TRUNC)도
	 * 이 검사 뒤에 한다. */
	if (!st.isFile() || st.nlink > 1) {
		fs.closeSync(fd);
		fail(`${path} is not a regular file`);
	}
	if (flags & O_TRUNC) {
		fs.ftruncateSync(fd, 0);
	}

	return fd;
}

function readOwned(path, encoding) {
	const fd = openOwned(path, O_RDONLY);

	try {
		return fs.readFileSync(fd, encoding);
	} finally {
		fs.closeSync(fd);
	}
}

function writeOwned(path, data, flags) {
	const fd = openOwned(path, O_WRONLY | O_CREAT | flags);

	try {
		fs.writeFileSync(fd, data);
	} finally {
		fs.closeSync(fd);
	}
}

/* ---- 입력 검증 ------------------------------------------------------------ */

function isIPv4(s) {
	return typeof s === 'string' &&
		/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(s) &&
		s.split('.').every((o) => Number(o) <= 255);
}

/* ACL 목적지의 host=<이름>. server/src/acl.c 의 host_name_ok 와 같은 규칙이다 (대문자는 받아 소문자로 쓴다). */
const HOST_NAME = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

function hostDst(s) {
	if (typeof s !== 'string' || !s.startsWith('host=')) {
		return null;
	}
	const name = s.slice(5).toLowerCase();

	return HOST_NAME.test(name) ? `host=${name}` : null;
}

/* acl-hosts 의 "이름 주소 주소 ..." 줄. 없거나 읽을 수 없으면 빈 것이다. */
function readAclHosts() {
	const out = {};
	let text;

	try {
		text = readOwned(ACL_HOSTS_FILE, 'utf8');
	} catch (e) {
		return out;
	}
	for (const raw of text.split('\n')) {
		const tok = raw.replace(/#.*/, '').trim().split(/\s+/).filter(Boolean);

		if (tok.length >= 1) {
			out[tok[0]] = tok.slice(1);
		}
	}
	return out;
}

/* ACL 의 주소 칸: any 는 0, IPv4 는 4, IPv6 는 6, 틀리면 null. server/src/acl.c 의 parse_cidr 와 같다
 * (IPv6 는 docs/decisions/0018-ipv6-in-tunnel.md). */
function cidrFamily(s) {
	if (s === 'any') {
		return 0;
	}
	if (typeof s !== 'string') {
		return null;
	}

	const [ip, bits, extra] = s.split('/');
	const family = isIPv4(ip) ? 4 : !ip.includes('%') && net.isIPv6(ip) ? 6 : 0;
	const max = family === 4 ? 32 : 128;

	if (extra !== undefined || family === 0) {
		return null;
	}
	return bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) <= max) ? family : null;
}

function isCidr(s) {
	return cidrFamily(s) !== null;
}

/* X(32) | Y(32) 빅엔디언 hex (lib/common/include/crypt.h 의 VPN_PUB_LEN). JWK 로 들이면 OpenSSL 이 곡선 위의
 * 점인지 본다. */
function isP256Point(hex) {
	const b64 = (h) => Buffer.from(h, 'hex').toString('base64url');

	try {
		crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64(hex.slice(0, 64)), y: b64(hex.slice(64)) }, format: 'jwk' });
		return true;
	} catch (e) {
		return false;
	}
}

function isProto(s) {
	return ['any', 'icmp', 'icmp6', 'tcp', 'udp'].includes(s) ||
		(typeof s === 'string' && /^\d{1,3}$/.test(s) && Number(s) <= 255);
}

function isPort(s) {
	if (s === 'any' || s === '-') {
		return true;
	}
	if (typeof s !== 'string' || !/^\d{1,5}(-\d{1,5})?$/.test(s)) {
		return false;
	}

	const [lo, hi = lo] = s.split('-').map(Number);

	return lo <= 65535 && hi <= 65535 && lo <= hi;
}

function wantInt(v, name, lo, hi) {
	if (!Number.isInteger(v) || v < lo || v > hi) {
		fail(`${name} must be an integer in ${lo}..${hi}`);
	}

	return v;
}

function wantId(v) {
	if (typeof v !== 'string' || !/^[0-9a-fA-F]{32}$/.test(v)) {
		fail('id must be 32 hex digits');
	}

	return v.toLowerCase();
}

/* 조건은 통째로 받는다. 빠진 항목은 "검사하지 않음"이다. */
function wantRequirements(v) {
	const r = { firewall: false, antivirus: false, disk: false, min_build: 0 };

	if (v === undefined || v === null) {
		return r;
	}
	if (typeof v !== 'object' || Array.isArray(v)) {
		fail('requirements must be an object');
	}

	for (const k of Object.keys(v)) {
		if (!(k in r)) {
			fail(`unknown requirement '${k}' (firewall, antivirus, disk, min_build)`);
		}
	}
	if (v.firewall !== undefined) {
		if (typeof v.firewall !== 'boolean') fail('requirements.firewall must be a boolean');
		r.firewall = v.firewall;
	}
	if (v.antivirus !== undefined) {
		if (typeof v.antivirus !== 'boolean') fail('requirements.antivirus must be a boolean');
		r.antivirus = v.antivirus;
	}
	if (v.disk !== undefined) {
		if (typeof v.disk !== 'boolean') fail('requirements.disk must be a boolean');
		r.disk = v.disk;
	}
	if (v.min_build !== undefined) {
		r.min_build = wantInt(v.min_build, 'requirements.min_build', 0, 0xFFFFFFFF);
	}

	return r;
}

/* 조건을 파일에 쓰는 단어로. device.c / acl.c 가 같은 문법(policy.c)을 읽는다. */
function reqTokens(r) {
	const t = [];

	if (r.firewall) t.push('firewall=on');
	if (r.antivirus) t.push('antivirus=on');
	if (r.disk) t.push('disk=on');
	if (r.min_build > 0) t.push(`min-build=${r.min_build}`);

	return t;
}

/* 파일에서 읽은 단어를 조건으로. 모르는 단어면 null. */
function parseReq(tokens) {
	const r = { firewall: false, antivirus: false, disk: false, min_build: 0 };

	for (const t of tokens) {
		const m = /^min-build=(\d+)$/.exec(t);

		if (t === 'firewall=on') {
			r.firewall = true;
		} else if (t === 'antivirus=on') {
			r.antivirus = true;
		} else if (t === 'disk=on') {
			r.disk = true;
		} else if (m) {
			r.min_build = Number(m[1]);
		} else {
			return null;
		}
	}

	return r;
}

function reqEmpty(r) {
	return !r.firewall && !r.antivirus && !r.disk && r.min_build === 0;
}

/* 이름은 줄 끝의 주석으로 들어간다. '#' 나 줄바꿈이 섞이면 파일 형식이 깨진다. */
function wantLabel(v) {
	if (v === undefined || v === null || v === '') {
		return '';
	}
	if (typeof v !== 'string' || !/^[A-Za-z0-9_.-]([A-Za-z0-9 _.-]{0,30}[A-Za-z0-9_.-])?$/.test(v)) {
		fail('label must be 1-32 characters of letters, digits, space, _ . -');
	}

	return v;
}

/* ---- 설정 파일 ------------------------------------------------------------ */

/* server.env 에 적은 표의 크기 (MAX_DEVICES 등). service.sh 가 같은 값을 서버의 옵션으로 넘긴다.
 * 적지 않았거나 숫자가 아니면 서버의 기본값이다. 바꾼 값은 서버를 다시 띄워야 서버에도 든다. */
function envLimit(key, def) {
	const v = readEnv()[key];

	return /^[1-9][0-9]{0,7}$/.test(v || '') ? Number(v) : def;
}

function readEnv() {
	const env = { PORT: '9000', TUN_IP: '10.0.0.1', PREFIX: '24', MTU: '1400' };
	let text;

	try {
		text = readOwned(ENV_FILE, 'utf8');
	} catch (e) {
		return env;
	}

	for (const line of text.split('\n')) {
		const m = /^\s*([A-Z_]+)=(.*)$/.exec(line);
		if (m) {
			/* systemd 의 EnvironmentFile 처럼 값을 감싼 따옴표 하나는 벗긴다 (PUBLIC_ADDRESS="vpn.example.com"). */
			env[m[1]] = m[2].trim().replace(/^(['"])(.*)\1$/, '$2');
		}
	}

	return env;
}

/* 초대 링크 (windows/core/invite.h 가 푼다). 서버는 밖에서 자기가 어떤 이름으로 보이는지 모르므로
 * server.env 에 PUBLIC_ADDRESS(이름이나 주소, 쉼표로 넷까지)를 적었을 때만 만든다. 포트는 PUBLIC_PORT,
 * 없으면 PORT (NAT 이나 포트 포워딩 뒤라 밖의 번호가 다를 때). */
function inviteLink(code) {
	const env = readEnv();

	if (!env.PUBLIC_ADDRESS) {
		return {};
	}
	/* 클라이언트(invite.h, tunnel_check_servers)가 받는 글자만: 이름이나 주소를 쉼표로. 틀린 값으로 만든
	 * 링크는 PC 에서 "초대 링크가 아닙니다" 로만 보인다. */
	if (!/^[A-Za-z0-9._:\[\]-]{1,253}(,[A-Za-z0-9._:\[\]-]{1,253}){0,3}$/.test(env.PUBLIC_ADDRESS.replace(/ /g, ''))) {
		return { invite_error: `PUBLIC_ADDRESS in ${ENV_FILE} is not a list of up to four names or addresses: ${env.PUBLIC_ADDRESS}` };
	}
	const port = env.PUBLIC_PORT || env.PORT;

	return { invite: `ztgate://enroll?server=${encodeURIComponent(env.PUBLIC_ADDRESS)}&port=${encodeURIComponent(port)}&code=${code}` };
}

/* 같은 디렉터리에 쓰고 rename 한다. 쓰다가 죽어도 반쯤 쓰인 기기 목록이 남지 않고,
 * 그 사이에 SIGHUP 을 받은 서버가 잘린 파일을 읽을 일도 없다. */
function writeAtomic(path, text) {
	const tmp = `${path}.tmp.${process.pid}`;
	const owner = serverAccount();
	let fd;

	/* 같은 pid 의 지난 실행이 남긴 것이다. 링크여도 unlink 는 링크만 지운다. 소유는 경로가 아니라 연 fd 에서 바꾼다.
	 * 만든 직후 그 이름이 링크로 바뀌면 chown(경로)는 링크 대상의 소유를 넘긴다. */
	fs.rmSync(tmp, { force: true });
	fd = openOwned(tmp, O_WRONLY | O_CREAT | O_EXCL);
	try {
		fs.writeFileSync(fd, text);
		/* 서버는 ztgate 계정으로 돈다 (packaging/ztgate-user.sh). root 가 쓴 600 파일은 서버가 읽지 못한다. */
		if (owner) {
			fs.fchownSync(fd, owner.uid, owner.gid);
		}
	} finally {
		fs.closeSync(fd);
	}
	fs.renameSync(tmp, path);
}

/* /etc/passwd 의 ztgate 계정. 없으면 (예전 설치, 시험) null — 그때는 root 소유 그대로 둔다. */
function serverAccount() {
	try {
		const line = fs.readFileSync('/etc/passwd', 'utf8').split('\n').find((l) => l.startsWith('ztgate:'));
		const f = line ? line.split(':') : null;

		return f ? { uid: Number(f[2]), gid: Number(f[3]) } : null;
	} catch (e) {
		return null;
	}
}

function readDevices() {
	const devices = [];
	let text;

	try {
		text = readOwned(DEVICE_FILE, 'utf8');
	} catch (e) {
		if (e.code === 'ENOENT') {
			return devices;
		}
		throw e;
	}

	text.split('\n').forEach((raw, i) => {
		const hash = raw.indexOf('#');
		const body = hash < 0 ? raw : raw.slice(0, hash);
		const label = hash < 0 ? '' : raw.slice(hash + 1).trim();
		const tok = body.trim().split(/\s+/).filter(Boolean);
		const d = {};

		if (tok.length === 0) {
			return;
		}
		if (tok.length < 3 || !/^[0-9a-fA-F]{32}$/.test(tok[0]) ||
				!/^([0-9a-fA-F]{64}|p256:[0-9a-fA-F]{128})$/.test(tok[1]) || !isIPv4(tok[2])) {
			fail(`${DEVICE_FILE}: line ${i + 1} is malformed; fix it by hand first`);
		}

		d.id = tok[0].toLowerCase();
		d.key = tok[1].toLowerCase();
		d.tunnel_ip = tok[2];
		d.label = /^[A-Za-z0-9 _.-]{1,32}$/.test(label) ? label : '';

		/* 커넥터의 대역은 반드시 들고 다닌다. 빠뜨리면 기기 목록을 다시 쓰는 순간 커넥터가
		 * 평범한 기기가 되고, 그 대역으로 가는 길이 사라진다. */
		const conds = splitConnector(tok.slice(3));
		d.connector = conds.connector;
		/* 태그도 반드시 들고 다닌다. 빠뜨리면 다시 쓰는 순간 그 기기가 태그 규칙에서 빠진다. */
		d.tags = conds.tags;
		d.requirements = parseReq(conds.rest);
		if (d.requirements === null) {
			fail(`${DEVICE_FILE}: line ${i + 1}: unknown requirement; fix it by hand first`);
		}

		devices.push(d);
	});

	return devices;
}

function writeDevices(devices) {
	const lines = [
		'# ztgate 기기 목록. MCP(ztgate_ctl)가 관리한다 — 손으로 고쳐도 되지만 주석은 줄 끝의',
		'# 이름표만 남는다. 형식은 README 의 "설정 파일".',
		'#',
		'# id (32 hex)  key (64 hex 공유 키, 또는 p256:<공개키>)  tunnel-ip  requirements  # label',
	];

	for (const d of devices) {
		let line = [d.id, d.key, d.tunnel_ip, ...reqTokens(d.requirements),
			...(d.tags || []).map((t) => `tag=${t}`),
			...(d.connector || []).map((c) => `connector=${c}`)].join(' ');

		if (d.label) {
			line += `  # ${d.label}`;
		}
		if (Buffer.byteLength(line) > LINE_MAX - 1) {
			fail('device line too long');
		}
		lines.push(line);
	}

	writeAtomic(DEVICE_FILE, lines.join('\n') + '\n');
}

/* 키는 어떤 응답에도 넣지 않는다. */
function publicDevice(d) {
	/* 공개키 기기(p256:, 등록 코드로 올라온 기기)는 서버에 비밀이 없다. 공유 키 기기는 관리자가 손으로 올린 것이다. */
	const p = { id: d.id, label: d.label, tunnel_ip: d.tunnel_ip, key_type: d.key.startsWith('p256:') ? 'p256' : 'shared',
		requirements: d.requirements };

	if (d.connector && d.connector.length > 0) {
		p.connector = d.connector;
	}
	if (d.tags && d.tags.length > 0) {
		p.tags = d.tags;
	}
	return p;
}

/* ---- 등록 코드 -------------------------------------------------------------
 * 기기의 ID 와 키를 손으로 옮기는 대신, 관리자가 코드 하나를 만들어 건넨다. 코드에서
 * 뽑은 임시 신원을 대기 목록에 적어 두면 서버가 그 코드로 온 기기를 받아 기기 목록에
 * 올리고 그 줄을 지운다 (server/include/enroll.h, lib/common/include/proto.h). */

/* secure.c 의 secure_enroll_identity 와 같아야 한다. 양쪽 selftest 와 auth_check.py 가
 * 같은 값을 확인한다. */
function enrollIdentity(code) {
	const hmac = (label) => crypto.createHmac('sha256', label).update(code, 'ascii').digest();

	return {
		id: hmac('ztgate enroll id').subarray(0, 16).toString('hex'),
		key: hmac('ztgate enroll key').toString('hex'),
	};
}

/* 0-9 와 헷갈리는 글자(I L O U)를 뺀 대문자 32개, 25자. 한 글자가 5비트라 125비트다.
 * randomInt 는 치우침 없이 뽑는다 (Math.random 은 암호용이 아니다). */
function newEnrollCode() {
	let code = '';

	for (let i = 0; i < ENROLL_CODE_LEN; i++) {
		code += ENROLL_ALPHABET[crypto.randomInt(ENROLL_ALPHABET.length)];
	}

	return code;
}

function readEnroll() {
	const now = Math.floor(Date.now() / 1000);
	const list = [];
	let text;

	try {
		text = readOwned(ENROLL_FILE, 'utf8');
	} catch (e) {
		if (e.code === 'ENOENT') {
			return list;
		}
		throw e;
	}

	for (const raw of text.split('\n')) {
		const hash = raw.indexOf('#');
		const tok = (hash < 0 ? raw : raw.slice(0, hash)).trim().split(/\s+/).filter(Boolean);
		const label = hash < 0 ? '' : raw.slice(hash + 1).trim();

		if (tok.length < 4 || !/^[0-9a-f]{32}$/.test(tok[0]) || !/^[0-9a-f]{64}$/.test(tok[1]) ||
				!isIPv4(tok[2]) || !/^\d+$/.test(tok[3])) {
			continue;
		}
		/* 만료된 줄은 여기서 빠진다. 다음에 쓸 때 파일에서도 사라진다. */
		if (Number(tok[3]) <= now) {
			continue;
		}

		list.push({
			id: tok[0],
			key: tok[1],
			tunnel_ip: tok[2],
			expires: Number(tok[3]),
			requirements: parseReq(splitConnector(tok.slice(4)).rest) || { firewall: false, antivirus: false, disk: false, min_build: 0 },
			connector: splitConnector(tok.slice(4)).connector,
			tags: splitConnector(tok.slice(4)).tags,
			label: /^[A-Za-z0-9 _.-]{1,32}$/.test(label) ? label : '',
		});
	}

	return list;
}

function writeEnroll(list) {
	const lines = [
		'# ztgate 등록 대기 목록. 관리 도구가 줄을 더하고 서버가 쓰인 줄을 지운다.',
		'# id (32 hex)  key (64 hex)  tunnel-ip  expires (unix)  requirements  # label',
	];

	for (const e of list) {
		const reqs = [...reqTokens(e.requirements), ...(e.tags || []).map((t) => `tag=${t}`),
			...(e.connector || []).map((c) => `connector=${c}`)].join(' ');
		let line = [e.id, e.key, e.tunnel_ip, e.expires, ...(reqs ? [reqs] : [])].join(' ');

		/* 서버는 만료 시각 뒤의 글이 이보다 길면 대기 목록 전체를 거부하고, 다음 시작에서는 뜨지 않는다. */
		if (Buffer.byteLength(reqs) >= ENROLL_REQS_MAX) {
			fail(`requirements, tags and connector ranges are too long for one enrollment (${Buffer.byteLength(reqs)} characters, max ${ENROLL_REQS_MAX - 1})`);
		}
		if (e.label) {
			line += `  # ${e.label}`;
		}
		lines.push(line);
	}

	writeAtomic(ENROLL_FILE, lines.join('\n') + '\n');
}

/* 키는 어떤 응답에도 넣지 않는다. id 는 코드가 아니라 코드에서 뽑은 이름표라 내줘도
 * 그것으로 등록할 수는 없다. 대기 중인 코드를 가리켜 취소할 때 쓴다. */
function publicEnroll(e) {
	return {
		id: e.id,
		label: e.label,
		tunnel_ip: e.tunnel_ip,
		requirements: e.requirements,
		...(e.connector && e.connector.length > 0 ? { connector: e.connector } : {}),
		...(e.tags && e.tags.length > 0 ? { tags: e.tags } : {}),
		expires_in_sec: e.expires - Math.floor(Date.now() / 1000),
	};
}

function ipToInt(s) {
	return s.split('.').reduce((n, o) => n * 256 + Number(o), 0);
}

function intToIp(n) {
	return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

/* 터널 대역에서 아직 아무도 쓰지 않는 가장 낮은 주소. 서버의 주소, 등록된 기기의 주소,
 * 다른 코드가 맡아 둔 주소를 뺀다. */
function freeTunnelIp(devices, pending) {
	const env = readEnv();
	const prefix = Number(env.PREFIX);
	const size = 2 ** (32 - prefix);
	const net = Math.floor(ipToInt(env.TUN_IP) / size) * size;
	const used = new Set([env.TUN_IP, ...devices.map((d) => d.tunnel_ip), ...pending.map((e) => e.tunnel_ip)]);

	/* 첫 주소(대역 자신)와 마지막 주소(브로드캐스트)는 기기에 주지 않는다. */
	for (let n = net + 1; n < net + size - 1; n++) {
		if (!used.has(intToIp(n))) {
			return intToIp(n);
		}
	}

	fail('no free address left in the tunnel subnet');
}

/* 커넥터가 맡은 대역: 기기 줄의 connector=10.101.0.0/16 이나 connector=fd00:10::/64
 * (server/include/device.h). 조건이 아니라 기기의 역할이라 requirements 와 따로 둔다. 서버와 같은
 * 규칙으로 본다 — /0 은 안 되고, 주소의 호스트 부분은 0 이어야 한다. */
const CONNECTOR_MAX_NETS = 4;

/* net.isIPv6 를 지난 글을 16바이트로. 끝에 IPv4 로 적은 것(::ffff:1.2.3.4)도 받는다. */
function ipv6Bytes(s) {
	const [head, tail] = s.includes('::') ? s.split('::') : [s, null];
	const words = (x) => (x === '' ? [] : x.split(':')).flatMap((w) => {
		if (!w.includes('.')) {
			return [parseInt(w, 16)];
		}
		const n = ipToInt(w);
		return [Math.floor(n / 65536), n % 65536];
	});
	const h = words(head);
	const t = tail === null ? [] : words(tail);
	const all = [...h, ...Array(8 - h.length - t.length).fill(0), ...t];

	return all.flatMap((w) => [w >> 8, w & 255]);
}

function isConnectorNet(s) {
	const family = cidrFamily(s);

	if ((family !== 4 && family !== 6) || !s.includes('/')) {
		return false;
	}
	const [ip, bits] = s.split('/');
	const n = Number(bits);
	if (n < 1) {
		return false;
	}
	if (family === 4) {
		const host = n === 32 ? 0 : (2 ** (32 - n)) - 1;
		return (ipToInt(ip) % (host + 1)) === 0;
	}
	return ipv6Bytes(ip).every((b, i) => {
		const keep = i < Math.floor(n / 8) ? 255 : i === Math.floor(n / 8) ? (0xff00 >> (n % 8)) & 255 : 0;
		return (b & ~keep & 255) === 0;
	});
}

/* 줄의 조건 단어들을 connector= 와 나머지로 나눈다. */
function splitConnector(tokens) {
	return {
		connector: tokens.filter((t) => t.startsWith('connector=')).map((t) => t.slice(10)),
		tags: tokens.filter((t) => t.startsWith('tag=')).map((t) => t.slice(4)),
		rest: tokens.filter((t) => !t.startsWith('connector=') && !t.startsWith('tag=')),
	};
}

/* 기기 태그: tag=eng (server/include/policy.h). 글자와 개수가 서버와 같아야 한다. */
const TAG_NAME = /^[a-z0-9_-]{1,32}$/;
const TAG_MAX = 4;

function wantTags(v, what = 'tags') {
	if (v === undefined || v === null) {
		return [];
	}
	if (!Array.isArray(v) || v.length > TAG_MAX || !v.every((t) => typeof t === 'string' && TAG_NAME.test(t))) {
		fail(`${what} must be a list of at most ${TAG_MAX} names of a-z 0-9 _ - (1-32 characters)`);
	}
	return [...new Set(v)];
}

function wantConnector(v) {
	if (v === undefined || v === null) {
		return [];
	}
	if (!Array.isArray(v) || v.length > CONNECTOR_MAX_NETS || !v.every(isConnectorNet)) {
		fail(`connector must be a list of at most ${CONNECTOR_MAX_NETS} networks like "10.101.0.0/16" or "fd00:10::/64" (no /0, host bits zero)`);
	}
	return v;
}

/* ACL 규칙의 사용자 조건: user=alice / group=dev (server/include/policy.h). 이름에 쓸 수 있는
 * 글자와 규칙 하나에 적을 수 있는 수도 서버와 같다. */
const USER_NAME = /^[A-Za-z0-9._@+\/-]{1,63}$/;
const USER_REQ_MAX = 4;

function isUserToken(t) {
	return t.startsWith('user=') || t.startsWith('group=');
}

function parseUsers(tokens) {
	const u = { users: [], groups: [] };

	for (const t of tokens) {
		if (t.startsWith('user=')) {
			u.users.push(t.slice(5));
		} else {
			u.groups.push(t.slice(6));
		}
	}

	return u;
}

function wantUsers(v, i) {
	const u = { users: [], groups: [] };

	if (v === undefined || v === null) {
		return u;
	}
	if (typeof v !== 'object' || Array.isArray(v)) {
		fail(`rule ${i}: users must be an object { users: [...], groups: [...] }`);
	}
	for (const k of Object.keys(v)) {
		if (k !== 'users' && k !== 'groups') {
			fail(`rule ${i}: unknown key '${k}' in users (users, groups)`);
		}
		if (!Array.isArray(v[k]) || !v[k].every((n) => typeof n === 'string' && USER_NAME.test(n))) {
			fail(`rule ${i}: users.${k} must be names of letters, digits and . _ @ + - / (at most 63)`);
		}
		u[k] = v[k];
	}
	if (u.users.length + u.groups.length > USER_REQ_MAX) {
		fail(`rule ${i}: at most ${USER_REQ_MAX} users and groups per rule`);
	}

	return u;
}

function readAcl() {
	let text;

	try {
		text = readOwned(ACL_FILE, 'utf8');
	} catch (e) {
		if (e.code === 'ENOENT') {
			return null;
		}
		throw e;
	}

	const rules = [];

	for (const raw of text.split('\n')) {
		const tok = raw.replace(/#.*/, '').trim().split(/\s+/).filter(Boolean);

		if (tok.length >= 5) {
			const rule = { src: tok[0], dst: tok[1], proto: tok[2], dport: tok[3], action: tok[4] };
			const conds = tok.slice(5).filter((t) => !t.startsWith('tag=') && t !== 'fulltunnel');
			const tags = tok.slice(5).filter((t) => t.startsWith('tag=')).map((t) => t.slice(4));
			const require = parseReq(conds.filter((t) => !isUserToken(t)));
			const users = parseUsers(conds.filter(isUserToken));

			if (require !== null && !reqEmpty(require)) {
				rule.require = require;
			}
			/* 사용자 조건은 반드시 돌려준다. 빠뜨리면 acl_get 으로 읽어 고친 뒤 acl_set 으로
			 * 쓰는 순간 "alice 만"이던 규칙이 모두에게 열린다. */
			if (users.users.length + users.groups.length > 0) {
				rule.users = users;
			}
			/* 태그도 같다. 빠뜨리면 "eng 기기만"이던 규칙이 모든 기기의 것이 된다. */
			if (tags.length > 0) {
				rule.tags = tags;
			}
			if (tok.slice(5).includes('fulltunnel')) {
				rule.full_tunnel = true;
			}
			rules.push(rule);
		}
	}

	return rules;
}

function aclHash() {
	try {
		return crypto.createHash('sha256').update(readOwned(ACL_FILE)).digest('hex');
	} catch (e) {
		return 'none';
	}
}

/* 서버가 지금 쓰고 있는 ACL 의 해시. service.sh 가 시작할 때 적고, 다시 읽기에
 * 성공하면 reload() 가 고쳐 적는다. ACL 없이 뜬 서버는 'none' 이다. */
function aclApplied() {
	try {
		return readOwned(ACL_APPLIED, 'utf8').trim();
	} catch (e) {
		return null;
	}
}

/* 파일은 바뀌었는데 서버는 아직 예전 규칙으로 도는 상태. 규칙을 고친 것은 SIGHUP 으로
 * 적용되지만, ACL 을 켜고 끄는 것은 서버를 다시 띄워야 한다 — 서버는 시작할 때 규칙
 * 파일을 받았는지로 ACL 을 쓸지 정하고, 도는 중에는 그걸 바꾸지 않는다. */
function aclPending(running) {
	const applied = aclApplied();

	return running && applied !== null && applied !== aclHash();
}

/* 파일의 끝 max 바이트. 중간부터 읽었으면 첫 줄은 잘려 있으므로 버린다. */
function readTail(path, max) {
	const fd = openOwned(path, O_RDONLY);

	try {
		const size = fs.fstatSync(fd).size;
		const start = Math.max(0, size - max);
		const buf = Buffer.alloc(size - start);
		const n = fs.readSync(fd, buf, 0, buf.length, start);
		const text = buf.toString('utf8', 0, n);

		return start === 0 ? text : text.slice(text.indexOf('\n') + 1);
	} finally {
		fs.closeSync(fd);
	}
}

/* ---- systemd / journal ---------------------------------------------------- */

function unit() {
	const r = run('/usr/bin/systemctl', ['show', UNIT, '--timestamp=unix',
		'-p', 'LoadState,ActiveState,SubState,MainPID,InvocationID,Result,ExecMainStatus,UnitFileState,ExecMainStartTimestamp']);
	const p = {};

	for (const line of r.stdout.split('\n')) {
		const eq = line.indexOf('=');
		if (eq > 0) {
			p[line.slice(0, eq)] = line.slice(eq + 1);
		}
	}
	if (p.LoadState !== 'loaded') {
		fail(`${UNIT} is not installed (install the ztgate-server package)`);
	}

	p.running = p.ActiveState === 'active';

	return p;
}

function journal(args) {
	const r = run('/usr/bin/journalctl', ['--no-pager', '-q', '-o', 'json', ...args]);
	const out = [];

	for (const line of r.stdout.split('\n')) {
		let e;

		if (!line) {
			continue;
		}
		try {
			e = JSON.parse(line);
		} catch (err) {
			continue;
		}
		if (typeof e.MESSAGE === 'string') {
			out.push({
				time: new Date(Number(e.__REALTIME_TIMESTAMP) / 1000).toISOString(),
				msg: e.MESSAGE,
			});
		}
	}

	return out;
}

function tailLog(n) {
	return journal(['-u', UNIT, '-n', String(n)]).map((e) => `${e.time} ${e.msg}`);
}

/* 서버에게 직접 묻는다. 상태 소켓은 접속하면 JSON 한 덩어리를 쓰고 닫는다
 * (server/include/status.h). 세션 목록과 판정 횟수는 서버의 피어 테이블에서 바로
 * 나온 값이다. */
function serverStatus() {
	return new Promise((resolve) => {
		const sock = net.connect(STATUS_SOCK);
		let buf = '';

		sock.setTimeout(2000, () => sock.destroy(new Error('timeout')));
		sock.on('data', (d) => { buf += d; });
		sock.on('error', () => resolve(null));
		sock.on('end', () => {
			try {
				resolve(JSON.parse(buf));
			} catch (e) {
				resolve(null);
			}
		});
	});
}

/* 왜 거절됐는지는 숫자가 아니라 문장으로 남는다. 그건 로그에서 읽는다. */
function rejections(invocation) {
	if (!invocation) {
		return [];
	}

	return journal([`_SYSTEMD_INVOCATION_ID=${invocation}`, '--grep', '^\\[(HS|ka|deny)\\] '])
		.filter((e) => /rejected|bad auth|unknown device|no longer registered|not its tunnel ip|^\[deny\]/.test(e.msg))
		.slice(-5)
		.map((e) => `${e.time} ${e.msg}`);
}

function tunnel(pid) {
	let dev = null;

	try {
		for (const fd of fs.readdirSync(`/proc/${pid}/fdinfo`)) {
			const m = /^iff:\s*(\S+)/m.exec(fs.readFileSync(`/proc/${pid}/fdinfo/${fd}`, 'utf8'));
			if (m) {
				dev = m[1];
				break;
			}
		}
	} catch (e) {
		return null;
	}
	if (dev === null) {
		return null;
	}

	try {
		const link = JSON.parse(run('/usr/sbin/ip', ['-j', 'addr', 'show', 'dev', dev]).stdout)[0];
		const a = (link.addr_info || []).find((x) => x.family === 'inet');

		return {
			device: dev,
			address: a ? `${a.local}/${a.prefixlen}` : null,
			mtu: link.mtu,
			up: (link.flags || []).includes('UP'),
		};
	} catch (e) {
		return { device: dev };
	}
}

async function status() {
	const u = unit();
	const env = readEnv();
	const acl = readAcl();
	const st = {
		running: u.running,
		state: `${u.ActiveState}/${u.SubState}`,
		start_at_boot: u.UnitFileState === 'enabled',
		listen: `udp/${env.PORT}`,
		tunnel_address: `${env.TUN_IP}/${env.PREFIX}`,
		registered_devices: readDevices().length,
		sync_primary: syncPrimary(),
		acl: {
			enabled: acl !== null,
			rules: acl === null ? 0 : acl.length,
			restart_required: aclPending(u.running),
		},
	};

	if (u.running) {
		st.pid = Number(u.MainPID);
		st.started_at = new Date(Number(u.ExecMainStartTimestamp.slice(1)) * 1000).toISOString();
		st.tunnel = tunnel(u.MainPID);

		const live = await serverStatus();
		if (live === null) {
			st.sessions_error = 'the server did not answer on its status socket';
		} else {
			st.uptime_sec = live.uptime_sec;
			st.sessions = live.sessions;
			st.counters = live.counters;
			/* 터널 안 IPv6 (ADR 0018): 서버의 대역과, ACL 에 IPv6 규칙이 있는지. 대역이 있는데 규칙이 없으면
			 * IPv6 는 모두 막힌다. */
			st.tunnel6 = live.tunnel6 === undefined ? null : live.tunnel6;
			if (live.acl && live.acl.ipv6_rules !== undefined) {
				st.acl.ipv6_rules = live.acl.ipv6_rules;
			}
		}
		st.recent_rejections = rejections(u.InvocationID);
	} else if (u.ActiveState === 'failed') {
		st.last_result = `${u.Result} (exit status ${u.ExecMainStatus})`;
		st.last_log = tailLog(15);
	}

	/* 서버 키 회전을 시작해 두고 끝내지 않았으면 알린다 (serverkey_rotate_status 의 요약). 회전 파일을
	 * 읽지 못해도 상태는 답한다. */
	try {
		const rot = rotationState();

		if (rot.phase !== 'idle') {
			st.key_rotation = { phase: rot.phase, public_key_devices: rot.devices.length,
				moved: rot.devices.length - rot.pending.length };
		}
	} catch (e) {
		st.key_rotation_error = e instanceof CtlError ? e.message : `internal error: ${e.code || e.name}`;
	}

	return st;
}

function systemctl(verb) {
	const r = run('/usr/bin/systemctl', [verb, UNIT], { timeout: 30000 });

	if (r.status !== 0) {
		fail(`systemctl ${verb} failed: ${(r.stderr || '').trim()}\n--- last log\n${tailLog(15).join('\n')}`);
	}
}

/* SIGHUP 을 보내고 서버가 실제로 새 목록을 받아들였는지 로그로 확인한다. 서버는
 * 파일이 마음에 들지 않으면 이전 목록을 그대로 쓰는데, 그걸 모르고 "적용됨"이라고
 * 답하면 폐기했다고 믿은 기기가 계속 붙어 있게 된다. */
function reload() {
	const u = unit();
	const filter = [`_SYSTEMD_INVOCATION_ID=${u.InvocationID}`, '--grep', '^(device|acl|enroll): reload'];
	let before, now, i, acl, dev, enroll, aclLive;

	if (!u.running) {
		return { reloaded: false, note: 'server is not running; the new files are read at the next start' };
	}

	/* ACL 을 켠 채 뜬 서버만 ACL 을 다시 읽고, 그때는 결과를 두 줄 찍는다. */
	aclLive = aclApplied() !== 'none';
	before = journal(filter).length;
	systemctl('reload');

	/* 서버는 epoll 타임아웃(1초)마다 요청을 확인한다. */
	for (i = 0; i < 30; i++) {
		now = journal(filter).slice(before);
		dev = now.find((e) => e.msg.startsWith('device:'));
		acl = now.find((e) => e.msg.startsWith('acl:'));
		if (dev && (acl || !aclLive)) {
			break;
		}
		spawnSync('/usr/bin/sleep', ['0.1']);
	}
	if (i === 30) {
		fail('sent SIGHUP but the server did not report a reload within 3s');
	}

	if (dev.msg.includes('failed')) {
		fail('server rejected the device file and kept the previous list');
	}
	/* 서버는 "enroll:" 줄을 "device:" 줄보다 먼저 찍는다. 거부된 대기 목록의 코드는 쓸 수 없고, 다음 시작에서
	 * 서버가 뜨지 않는다. */
	enroll = now.find((e) => e.msg.startsWith('enroll:'));
	if (enroll && enroll.msg.includes('failed')) {
		fail('server rejected the enrollment list and kept the previous one');
	}
	if (acl && !acl.msg.includes('failed')) {
		writeOwned(ACL_APPLIED, aclHash() + '\n', O_TRUNC);
	} else if (acl && fs.existsSync(ACL_FILE)) {
		fail('server rejected the ACL file and kept the previous rules');
	}

	return {
		reloaded: true,
		note: 'ACL rules apply from the next packet; sessions of removed devices are closed now, the others are re-evaluated against the device list at their next keepalive (within 10s)',
	};
}

/* 파일은 이미 바뀌었다. 여기서 실패를 ok:false 로 답하면 부른 쪽은 바뀌지 않았다고 믿고 다시 해서
 * "no device with this id" 를 만나거나, 만들어진 등록 코드를 끝내 보지 못한다. */
function reloadAfterWrite() {
	try {
		return reload();
	} catch (e) {
		if (!(e instanceof CtlError)) {
			process.stderr.write(`${e.stack}\n`);
		}
		return { reloaded: false, reload_error: e instanceof CtlError ? e.message : `internal error: ${e.code || e.name}` };
	}
}

/* ---- 서버 키 회전 ------------------------------------------------------------ */

/* 키 파일의 공개키 (vpn_server genkey 의 둘째 칸). 파일이 없으면 null. */
function keyPub(path) {
	let text;

	try {
		text = readOwned(path, 'utf8');
	} catch (e) {
		if (e.code === 'ENOENT') {
			return null;
		}
		throw e;
	}
	const f = text.trim().split(/\s+/);
	if (f.length < 2 || !/^[0-9a-fA-F]{128}$/.test(f[1])) {
		fail(`${path} is malformed`);
	}

	return f[1].toLowerCase();
}

/* 서버가 쓰는 기록 파일: 첫 줄 "next <공개키>", 그다음 "<id> <공개키>". 없으면 null. */
function readRotation() {
	let text;
	let head = null;
	const entries = new Map();

	try {
		text = readOwned(ROTATE_FILE, 'utf8');
	} catch (e) {
		if (e.code === 'ENOENT') {
			return null;
		}
		throw e;
	}
	for (const raw of text.split('\n')) {
		const tok = raw.split('#')[0].trim().split(/\s+/).filter(Boolean);

		if (tok.length === 0) {
			continue;
		}
		if (tok.length !== 2) {
			fail(`${ROTATE_FILE} is malformed`);
		}
		if (head === null) {
			if (tok[0] !== 'next' || !/^[0-9a-fA-F]{128}$/.test(tok[1])) {
				fail(`${ROTATE_FILE} is malformed`);
			}
			head = tok[1].toLowerCase();
		} else if (/^[0-9a-fA-F]{32}$/.test(tok[0]) && /^[0-9a-fA-F]{128}$/.test(tok[1])) {
			entries.set(tok[0].toLowerCase(), tok[1].toLowerCase());
		} else {
			fail(`${ROTATE_FILE} is malformed`);
		}
	}

	return head === null ? null : { head, entries };
}

/* rotating: 다음 키가 있다. switched: 끝냈는데(다음 키가 지금 키가 됐다) 기록을 기기 목록에 아직 합치지 않았다.
 * idle: 회전 중이 아니다. moved 는 지금 회전에서 새 공개키를 올린 기기다. */
function rotationState() {
	const cur = keyPub(KEY_FILE);
	const next = keyPub(NEXT_KEY_FILE);
	const rec = readRotation();
	const phase = next !== null ? 'rotating' : (rec !== null && rec.head === cur ? 'switched' : 'idle');
	const moved = rec !== null && ((phase === 'rotating' && rec.head === next) || phase === 'switched') ? rec.entries : new Map();
	const devices = readDevices().filter((d) => d.key.startsWith('p256:'));
	const pending = devices.filter((d) => !moved.has(d.id))
		.map((d) => ({ id: d.id, label: d.label, tunnel_ip: d.tunnel_ip, connector: (d.connector || []).length > 0 }));

	return { phase, cur, next, moved, devices, pending };
}

function rotationReport(s) {
	return {
		phase: s.phase,
		public_key_devices: s.devices.length,
		moved: s.devices.length - s.pending.length,
		not_moved: s.pending.slice(0, 200),
		old_key_kept: fs.existsSync(OLD_KEY_FILE),
	};
}

/* ---- 명령 ------------------------------------------------------------------ */

/* 기기 목록과 등록 대기 목록은 서버도 고친다 (등록 코드로 기기가 올라올 때). 읽고 → 고치고 →
 * 새 파일로 바꾸는 사이에 서로 끼면 먼저 쓴 쪽이 고친 것이 사라진다. 그 파일을 고치는 명령은
 * 서버와 같은 잠금(LOCK_FILE 의 flock)을 잡고 돈다.
 *
 * Node 에는 flock 이 없다. 잠금 파일은 여기서 O_NOFOLLOW 로 열고 (openOwned), 그 fd 를 flock(1) 에 넘겨
 * 잡게 한다. flock 은 열린 파일 설명에 걸리므로 flock(1) 이 끝나도 이 프로세스가 fd 를 닫을 때까지 남는다.
 * 이 프로세스가 죽으면 커널이 fd 를 닫아 잠금도 풀린다.
 * 서버는 200ms 만 기다리므로 잠금 안에서는 파일을 고치는 것만 한다 — 서버에 다시 읽게 하고
 * 그 결과를 기다리는 것(최대 3초)은 풀고 나서 한다 (명령이 [RELOAD] 를 돌려주면 main 이). */
const LOCKED_COMMANDS = new Set(['device_add', 'device_update', 'device_remove', 'enroll_create', 'enroll_revoke']);

/* 이중화의 부 서버 (tools/sync/ztgate-sync 가 남긴 표시). 설정은 주 서버에서만 고친다 — 여기서 고치면
 * 다음 동기화가 덮어 버리고, 그 사이에는 서버마다 판정이 다르다. */
const SYNC_MARK = `${ETC}/.sync-primary`;
const SYNCED_COMMANDS = new Set(['device_add', 'device_update', 'device_remove', 'enroll_create', 'enroll_revoke',
	'acl_set', 'acl_clear', 'serverkey_rotate_begin', 'serverkey_rotate_finish', 'serverkey_rotate_abort']);

function syncPrimary() {
	try {
		return readOwned(SYNC_MARK, 'utf8').trim();
	} catch (e) {
		return null;
	}
}

/* 배포기(mcp/deploy.cjs)가 새 패키지를 깔고 검사하는 동안에는 서버를 내리거나 다시 올리지 않는다. 검사 중의
 * 재시작은 멀쩡한 판을 되돌리게 하고, 되돌리는 중의 멈춤은 그 검사를 떨어뜨린다. 표지는 그 작업의 유닛이 아직
 * 돌고 있을 때만 믿는다 — 죽은 작업이 남긴 표지는 아무것도 막지 않는다. */
const DEPLOY_WINDOW = '/run/ztgate-deploy/window';
const DEPLOY_COMMANDS = new Set(['start', 'stop', 'restart', 'auth_check', 'serverkey_rotate_finish']);

function deployWindow() {
	let job;

	try {
		job = JSON.parse(fs.readFileSync(DEPLOY_WINDOW, 'utf8')).job;
	} catch (e) {
		return null;
	}
	const r = run('/usr/bin/systemctl', ['show', 'ztgate-deploy.service', '-p', 'ActiveState,Description']);
	const p = Object.fromEntries(r.stdout.split('\n').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

	return ['active', 'activating', 'deactivating'].includes(p.ActiveState) && p.Description === `ztgate deploy ${job}` ? job : null;
}

const RELOAD = Symbol('reload');

function withConfigLock(fn) {
	const fd = openOwned(LOCK_FILE, O_RDONLY | O_CREAT);
	const owner = serverAccount();

	try {
		/* 서버(ztgate)는 이 파일을 O_RDWR 로 연다. 여기서 처음 만든 것이면 서버에게 넘겨 둔다. */
		if (owner) {
			fs.fchownSync(fd, owner.uid, owner.gid);
		}
		const r = spawnSync('flock', ['-x', '-w', '5', '3'], { env: ENV, stdio: ['ignore', 'ignore', 'ignore', fd] });

		if (r.error) {
			fail('cannot lock the device files (flock(1) not found)');
		}
		if (r.status !== 0) {
			fail(r.status === 1 ? 'the device files are being changed by the server; try again' : 'cannot lock the device files (flock)');
		}

		return fn();
	} finally {
		fs.closeSync(fd);
	}
}

const COMMANDS = {
	status() {
		return status();	/* Promise — main 이 기다린다 */
	},

	async start() {
		if (unit().running) {
			return { changed: false, ...await status() };
		}
		systemctl('start');
		return { changed: true, ...await status() };
	},

	async stop() {
		const was = unit().running;

		systemctl('stop');
		/* 시작에 실패한 유닛은 stop 뒤에도 failed 로 남는다. 내리라고 했으면 지운다. */
		run('/usr/bin/systemctl', ['reset-failed', UNIT]);
		return { changed: was, ...await status() };
	},

	async restart() {
		systemctl('restart');
		return { changed: true, ...await status() };
	},

	reload() {
		return reload();
	},

	logs(a) {
		const lines = a.lines === undefined ? 50 : wantInt(a.lines, 'lines', 1, 500);
		const args = ['-u', UNIT];
		let out;

		if (a.contains !== undefined && typeof a.contains !== 'string') {
			fail('contains must be a string');
		}
		if (a.since_seconds !== undefined) {
			args.push('--since', `-${wantInt(a.since_seconds, 'since_seconds', 1, 7 * 86400)}s`);
		}
		/* 걸러 낼 때는 넉넉히 읽고 뒤에서 자른다. 패킷마다 한 줄씩 찍히는 로그라
		 * 마지막 N 줄만 읽어서는 찾는 줄이 거의 남지 않는다. */
		args.push('-n', a.contains ? '20000' : String(lines));

		out = journal(args);
		if (a.contains) {
			out = out.filter((e) => e.msg.includes(a.contains));
		}

		return { lines: out.slice(-lines).map((e) => `${e.time} ${e.msg}`) };
	},

	/* 감사 로그는 서버가 직접 쓰는 파일이다 (server/include/audit.h). 한 줄이 사건 하나의
	 * JSON 이라 그대로 읽어 걸러서 돌려준다. journal 의 로그와 달리 재시작해도 이어지고,
	 * 패킷마다가 아니라 사건마다 한 줄이다. */
	audit(a) {
		const lines = a.lines === undefined ? 50 : wantInt(a.lines, 'lines', 1, 500);
		const device = a.device === undefined ? null : wantId(a.device);
		const since = a.since_seconds === undefined ? null :
			Date.now() - wantInt(a.since_seconds, 'since_seconds', 1, 30 * 86400) * 1000;
		const events = [];
		let text;

		if (a.event !== undefined && !AUDIT_EVENTS.includes(a.event)) {
			fail(`event must be one of ${AUDIT_EVENTS.join(', ')}`);
		}

		try {
			text = readTail(AUDIT_FILE, AUDIT_TAIL_BYTES);
		} catch (e) {
			if (e.code === 'ENOENT') {
				return { events, note: 'no audit log yet; the server creates it when it starts' };
			}
			throw e;
		}

		for (const line of text.split('\n')) {
			let e;

			if (!line) {
				continue;
			}
			try {
				e = JSON.parse(line);
			} catch (err) {
				continue;	/* 서버가 쓰는 중인 마지막 줄 */
			}
			if ((a.event && e.event !== a.event) || (device && e.device !== device) ||
					(since !== null && Date.parse(e.time) < since)) {
				continue;
			}
			events.push(e);
		}

		return { events: events.slice(-lines) };
	},

	device_list() {
		return { devices: readDevices().map(publicDevice) };
	},

	device_add(a) {
		const devices = readDevices();
		const d = {
			id: wantId(a.id),
			key: a.key,
			tunnel_ip: a.tunnel_ip,
			requirements: wantRequirements(a.requirements),
			tags: wantTags(a.tags),
			label: wantLabel(a.label),
		};

		if (typeof d.key !== 'string' || !/^([0-9a-fA-F]{64}|p256:[0-9a-fA-F]{128})$/.test(d.key)) {
			fail('key must be 64 hex digits (a shared key) or p256:<128 hex digits> (a device public key)');
		}
		d.key = d.key.toLowerCase();
		/* 서버는 곡선 위에 없는 점이 한 줄이라도 있으면 기기 목록 전체를 거부하고, 다음 시작에서는 뜨지 않는다
		 * (server/src/device.c). 쓰기 전에 같은 검사를 한다. */
		if (d.key.startsWith('p256:') && !isP256Point(d.key.slice(5))) {
			fail('key is not a P-256 public key (p256:<X><Y>, 64 hex digits each, a point on the curve)');
		}

		if (!isIPv4(d.tunnel_ip)) {
			fail('tunnel_ip must be an IPv4 address');
		}
		if (d.tunnel_ip === readEnv().TUN_IP) {
			fail(`tunnel_ip ${d.tunnel_ip} is the server's own tunnel address`);
		}
		const maxDevices = envLimit('MAX_DEVICES', DEVICES_DEFAULT);

		if (devices.length >= maxDevices) {
			fail(`device list is full (max ${maxDevices}, MAX_DEVICES in server.env)`);
		}
		if (devices.some((x) => x.id === d.id)) {
			fail('a device with this id is already registered');
		}
		if (devices.some((x) => x.tunnel_ip === d.tunnel_ip)) {
			fail(`tunnel_ip ${d.tunnel_ip} is already assigned`);
		}
		/* 발급해 둔 등록 코드가 맡아 둔 주소. 여기에 다른 기기를 올리면 그 코드는 쓸 수 없게 된다. */
		if (readEnroll().some((x) => x.tunnel_ip === d.tunnel_ip)) {
			fail(`tunnel_ip ${d.tunnel_ip} is reserved by a pending enrollment code (enroll_list)`);
		}

		devices.push(d);
		writeDevices(devices);

		return { device: publicDevice(d), [RELOAD]: true };
	},

	device_update(a) {
		const devices = readDevices();
		const id = wantId(a.id);
		const d = devices.find((x) => x.id === id);

		if (!d) {
			fail('no device with this id');
		}
		if (a.requirements !== undefined) {
			d.requirements = wantRequirements(a.requirements);
		}
		if (a.tags !== undefined) {
			d.tags = wantTags(a.tags);
		}
		if (a.label !== undefined) {
			d.label = wantLabel(a.label);
		}
		if (a.tunnel_ip !== undefined) {
			if (!isIPv4(a.tunnel_ip)) {
				fail('tunnel_ip must be an IPv4 address');
			}
			if (a.tunnel_ip === readEnv().TUN_IP) {
				fail(`tunnel_ip ${a.tunnel_ip} is the server's own tunnel address`);
			}
			if (devices.some((x) => x !== d && x.tunnel_ip === a.tunnel_ip)) {
				fail(`tunnel_ip ${a.tunnel_ip} is already assigned`);
			}
			if (readEnroll().some((x) => x.tunnel_ip === a.tunnel_ip)) {
				fail(`tunnel_ip ${a.tunnel_ip} is reserved by a pending enrollment code (enroll_list)`);
			}
			d.tunnel_ip = a.tunnel_ip;
		}

		writeDevices(devices);

		return { device: publicDevice(d), [RELOAD]: true };
	},

	/* 코드는 이 응답에서 한 번만 나온다 (초대 링크에도 들어 있다). 파일에는 코드에서 뽑은 값만 남는다. */
	enroll_create(a) {
		const devices = readDevices();
		const pending = readEnroll();
		const ttl = a.ttl_minutes === undefined ? 15 : wantInt(a.ttl_minutes, 'ttl_minutes', 1, 1440);
		const requirements = wantRequirements(a.requirements);
		const connector = wantConnector(a.connector);
		const tags = wantTags(a.tags);
		const label = wantLabel(a.label);
		const code = newEnrollCode();
		let tunnelIp = a.tunnel_ip;

		const maxDevices = envLimit('MAX_DEVICES', DEVICES_DEFAULT);

		if (devices.length + pending.length >= maxDevices) {
			fail(`device list is full (max ${maxDevices}, counting pending enrollments; MAX_DEVICES in server.env)`);
		}
		if (pending.length >= MAX_PENDING) {
			fail(`too many pending enrollments (max ${MAX_PENDING}); revoke one or wait for it to expire`);
		}

		if (tunnelIp === undefined) {
			tunnelIp = freeTunnelIp(devices, pending);
		} else {
			if (!isIPv4(tunnelIp)) {
				fail('tunnel_ip must be an IPv4 address');
			}
			if (tunnelIp === readEnv().TUN_IP) {
				fail(`tunnel_ip ${tunnelIp} is the server's own tunnel address`);
			}
			if (devices.some((x) => x.tunnel_ip === tunnelIp) || pending.some((x) => x.tunnel_ip === tunnelIp)) {
				fail(`tunnel_ip ${tunnelIp} is already assigned`);
			}
		}

		const entry = {
			...enrollIdentity(code),
			tunnel_ip: tunnelIp,
			expires: Math.floor(Date.now() / 1000) + ttl * 60,
			requirements,
			connector,
			tags,
			label,
		};

		writeEnroll([...pending, entry]);

		/* 다섯 자씩 끊어 준다. 사람이 읽어 주거나 받아 적는 값이다. */
		const shown = code.match(/.{5}/g).join('-');
		/* 링크를 만들지 못해도(틀린 PUBLIC_ADDRESS) 코드는 이미 적혔다. 실패로 답하지 않고 이유를 함께 준다. */
		const link = inviteLink(shown);

		return {
			code: shown,
			...link,
			enrollment: publicEnroll(entry),
			how: link.invite
				? 'Send the invite link to the person at the device; opening it (or pasting it into the GUI enroll box, or "vpn_client.exe enroll <link>") enrolls. The code works once.'
				: 'On the device: "vpn_client.exe enroll <server> <port> <code>", or the GUI -> enroll. The code works once. Set PUBLIC_ADDRESS in server.env to also get an invite link.',
			[RELOAD]: true,
		};
	},

	enroll_list() {
		return { pending: readEnroll().map(publicEnroll) };
	},

	enroll_revoke(a) {
		const pending = readEnroll();
		const id = wantId(a.id);
		const left = pending.filter((e) => e.id !== id);

		if (left.length === pending.length) {
			fail('no pending enrollment with this id (it may have been used or expired)');
		}

		writeEnroll(left);

		return { revoked: id, [RELOAD]: true };
	},

	device_remove(a) {
		const devices = readDevices();
		const id = wantId(a.id);
		const left = devices.filter((x) => x.id !== id);

		if (left.length === devices.length) {
			fail('no device with this id');
		}

		writeDevices(left);

		return { removed: id, [RELOAD]: true };
	},

	acl_get() {
		const rules = readAcl();
		const running = unit().running;
		const names = (rules || []).filter((r) => r.dst.startsWith('host=')).map((r) => r.dst.slice(5));
		const known = readAclHosts();
		const resolved = {};

		/* 이름 규칙이 지금 어느 주소에 맞는지. 비어 있으면 아직 풀리지 않아 아무것에도 맞지 않는다. */
		for (const name of names) {
			resolved[name] = known[name.toLowerCase()] || [];
		}

		return {
			enabled: rules !== null,
			rules: rules || [],
			...(names.length > 0 ? { resolved } : {}),
			restart_required: aclPending(running),
			note: 'first matching rule wins; no match means deny. An allow rule with a require denies the packet when the last reported posture of the session falls short (later rules are not tried); likewise an allow rule with users only admits sessions where one of those users (or a member of one of those groups) is logged in with an unexpired token. Applies to client -> server packets only. A dst of host=<name> matches the addresses ztgate-hosts.timer last resolved for that name (resolved; empty means it matches nothing yet). Rule changes apply without a restart; turning the ACL on or off needs server_restart.',
		};
	},

	acl_set(a) {
		const lines = ['# ztgate ACL. MCP(ztgate_ctl)가 관리한다. 형식은 README 의 "설정 파일".',
			'# src  dst  proto  dport  action'];

		if (!Array.isArray(a.rules) || a.rules.length === 0) {
			fail('rules must be a non-empty array (use acl_clear to turn the ACL off)');
		}
		const maxRules = envLimit('MAX_RULES', RULES_DEFAULT);

		if (a.rules.length > maxRules) {
			fail(`too many rules (max ${maxRules}, MAX_RULES in server.env)`);
		}

		a.rules.forEach((r, i) => {
			const dport = r && r.dport !== undefined ? r.dport : 'any';

			if (!r || typeof r !== 'object') fail(`rule ${i}: must be an object`);
			if (!isCidr(r.src)) fail(`rule ${i}: bad src '${r.src}' (a.b.c.d, a.b.c.d/n, an IPv6 address or prefix, any)`);
			const host = hostDst(r.dst);

			if (!isCidr(r.dst) && host === null) {
				fail(`rule ${i}: bad dst '${r.dst}' (a.b.c.d, a.b.c.d/n, an IPv6 address or prefix, any, host=<name>)`);
			}
			if (!isProto(r.proto)) fail(`rule ${i}: bad proto '${r.proto}' (icmp, icmp6, tcp, udp, any, 0-255)`);

			/* 규칙 하나는 한 주소족이다. any 와 host= 는 어느 쪽에도 맞는다. */
			const famSrc = cidrFamily(r.src);
			const famDst = host === null ? cidrFamily(r.dst) : 0;
			if (famSrc && famDst && famSrc !== famDst) fail(`rule ${i}: src and dst are different address families (IPv4 and IPv6)`);
			if (r.proto === 'icmp6' && (famSrc || famDst) === 4) fail(`rule ${i}: icmp6 in an IPv4 rule (in IPv6 rules icmp is ICMPv6)`);
			if (!isPort(dport)) fail(`rule ${i}: bad dport '${dport}' (n, lo-hi, any)`);
			if (r.action !== 'allow' && r.action !== 'deny') fail(`rule ${i}: action must be allow or deny`);

			const require = wantRequirements(r.require);
			if (r.action === 'deny' && !reqEmpty(require)) {
				fail(`rule ${i}: require is only for allow rules`);
			}
			const users = wantUsers(r.users, i);
			if (r.action === 'deny' && users.users.length + users.groups.length > 0) {
				fail(`rule ${i}: users is only for allow rules`);
			}

			const tags = wantTags(r.tags, `rule ${i}: tags`);

			if (r.full_tunnel !== undefined && typeof r.full_tunnel !== 'boolean') {
				fail(`rule ${i}: full_tunnel must be a boolean`);
			}
			if (r.full_tunnel && (r.action !== 'allow' || r.dst !== 'any')) {
				fail(`rule ${i}: full_tunnel is only for allow rules with dst any`);
			}

			const line = [r.src, host || r.dst, r.proto, dport, r.action, ...reqTokens(require),
				...users.users.map((n) => `user=${n}`), ...users.groups.map((n) => `group=${n}`),
				...tags.map((t) => `tag=${t}`), ...(r.full_tunnel ? ['fulltunnel'] : [])].join(' ');

			/* 서버는 이보다 긴 줄이 하나라도 있으면 ACL 파일 전체를 받지 않는다 (server/src/acl.c). */
			if (Buffer.byteLength(line) > LINE_MAX - 1) {
				fail(`rule ${i}: too long for one ACL line (${Buffer.byteLength(line)} characters, max ${LINE_MAX - 1}); split its users, groups or tags over more rules`);
			}
			lines.push(line);
		});

		writeAtomic(ACL_FILE, lines.join('\n') + '\n');

		/* ACL 을 켠 채 돌고 있는 서버에는 바로 적용한다. ACL 없이 뜬 서버는 다시
		 * 읽어도 켜지지 않으므로 restart_required 로 남는다. */
		const r = unit().running && aclApplied() !== 'none' ? reloadAfterWrite() : {};

		return { ...COMMANDS.acl_get(), ...r };
	},

	acl_clear() {
		fs.rmSync(ACL_FILE, { force: true });

		return COMMANDS.acl_get();
	},

	/* 서버 키 회전 (ADR 0013). 공개키 기기(p256:)는 붙어 있는 동안 keepalive 마다 새 키를 받아 옮기고, 끝내면
	 * 모두 다음 키로 넘어간다. 공유 키 기기는 서버 키와 상관이 없다. */
	serverkey_rotate_status() {
		return rotationReport(rotationState());
	},

	serverkey_rotate_begin() {
		const s = rotationState();

		if (s.phase === 'rotating') {
			fail('a rotation is already in progress; finish or abort it');
		}
		if (s.phase === 'switched') {
			fail('the last rotation is not merged into the device list yet; run serverkey_rotate_finish');
		}
		if (s.cur === null) {
			fail(`no server key at ${KEY_FILE}`);
		}
		/* 지난 회전의 기록이면 지운다. 서버는 첫 줄이 맞지 않는 기록을 쓰지 않지만, 남아 있으면 새 다음 키와도
		 * 맞지 않아 회전을 시작하지 못한다. */
		fs.rmSync(ROTATE_FILE, { force: true });
		const r = run(SERVER_BIN, ['genkey', NEXT_KEY_FILE]);
		if (r.status !== 0) {
			fail(`cannot make the next key: ${(r.stderr || '').trim()}`);
		}
		const owner = serverAccount();
		const fd = openOwned(NEXT_KEY_FILE, O_RDONLY);
		try {
			if (owner) {
				fs.fchownSync(fd, owner.uid, owner.gid);
			}
		} finally {
			fs.closeSync(fd);
		}

		const rl = reloadAfterWrite();
		const rec = readRotation();
		if (rl.reloaded && (rec === null || rec.head !== keyPub(NEXT_KEY_FILE))) {
			fail('the server did not start the rotation (see its log); serverkey_rotate_abort removes the next key');
		}

		return {
			...rotationReport(rotationState()),
			...rl,
			note: 'connected public-key devices move at their next keepalive (within 10s); others when they next connect. Finish once not_moved is empty or only lists devices that may enroll again.',
		};
	},

	serverkey_rotate_abort() {
		if (rotationState().phase !== 'rotating') {
			fail('no rotation in progress');
		}
		fs.rmSync(NEXT_KEY_FILE, { force: true });
		fs.rmSync(ROTATE_FILE, { force: true });

		return { ...rotationReport(rotationState()), ...reloadAfterWrite() };
	},

	/* 서버를 멈추고 키를 바꾸고(되돌릴 수 없는 한 점), 기록을 기기 목록에 합치고, 띄운다. 도중에 끊기면 다시
	 * 부르면 된다: 키를 바꾼 뒤라면 서버는 뜰 때 기록으로 공개키를 덮고, 여기서는 합치기를 마저 한다. */
	serverkey_rotate_finish(req) {
		const s = rotationState();
		const running = unit().running;
		let restarted = false;

		if (s.phase === 'idle') {
			fail('no rotation to finish');
		}
		if (s.phase === 'rotating') {
			const connectors = s.pending.filter((d) => d.connector);

			if (connectors.length > 0 && req.force !== true) {
				fail(`connectors that have not moved would lose their networks: ${connectors.map((d) => d.label || d.id).join(', ')}; wait for them to connect, or pass force`);
			}
			if (running) {
				systemctl('stop');
			}
			if (fs.existsSync(KEY_FILE)) {
				fs.renameSync(KEY_FILE, OLD_KEY_FILE);
			}
			fs.renameSync(NEXT_KEY_FILE, KEY_FILE);
		}

		withConfigLock(() => {
			const devices = readDevices();

			for (const d of devices) {
				if (d.key.startsWith('p256:') && s.moved.has(d.id)) {
					d.key = `p256:${s.moved.get(d.id)}`;
				}
			}
			writeDevices(devices);
			fs.rmSync(ROTATE_FILE, { force: true });
		});

		let rl = {};
		if (s.phase === 'rotating' && running) {
			systemctl('start');
			restarted = true;
		} else if (s.phase === 'switched') {
			rl = reloadAfterWrite();
		}

		return {
			finished: true,
			restarted,
			moved: s.devices.length - s.pending.length,
			not_moved: s.pending.slice(0, 200),
			...rl,
			note: `devices in not_moved must enroll again. ${OLD_KEY_FILE} is kept; delete it once the devices have reconnected (whoever holds it can pose as the server to devices that have not).`,
		};
	},

	/* auth_check.py 는 자기 서버를 따로 띄워 tun 에 10.0.0.1/24 를 붙인다. 운영 서버와
	 * 같은 대역이라 둘이 함께 돌 수 없다. */
	auth_check() {
		let r;

		if (unit().running || run('/usr/bin/pgrep', ['-x', 'vpn_server']).status === 0) {
			fail('a vpn_server is running; stop it first (the check starts its own server on the same tunnel subnet)');
		}

		r = run('/usr/bin/python3', ['-I', AUTH_CHECK], { timeout: 180000, cwd: '/' });

		return {
			passed: r.status === 0,
			output: (r.stdout || '') + (r.stderr || ''),
		};
	},
};

/* 바꾸는 명령은 성공하든 실패하든 감사 로그에 admin 사건 한 줄을 남긴다. actor 는 부른 도구가
 * 알려 준 사람(웹 콘솔에 로그인한 이름, mcp)이고, sudo 로 부른 계정은 via 로 함께 남긴다. 서버가 같은
 * 파일에 O_APPEND 로 쓰므로 한 줄씩 덧붙이는 것끼리 섞이지 않는다. */
const MUTATING = new Set(['start', 'stop', 'restart', 'reload', 'device_add', 'device_update', 'device_remove',
	'enroll_create', 'enroll_revoke', 'acl_set', 'acl_clear', 'serverkey_rotate_begin', 'serverkey_rotate_finish',
	'serverkey_rotate_abort']);

function auditAdmin(req, out) {
	const e = {
		time: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
		event: 'admin',
		actor: typeof req.actor === 'string' && /^[A-Za-z0-9_.:@-]{1,64}$/.test(req.actor) ? req.actor : 'unknown',
		cmd: req.cmd,
		ok: out.ok,
	};

	if (process.env.SUDO_USER && /^[A-Za-z0-9_.-]{1,32}$/.test(process.env.SUDO_USER)) {
		e.via = process.env.SUDO_USER;
	}
	if (typeof req.id === 'string' && /^[0-9a-fA-F]{1,32}$/.test(req.id)) {
		e.target = req.id.toLowerCase();
	}
	if (out.device && out.device.id) {
		e.target = out.device.id;
	}
	if (Array.isArray(req.rules)) {
		e.rules = req.rules.length;
	}
	if (!out.ok) {
		e.error = String(out.error).slice(0, 200);
	}
	try {
		writeOwned(AUDIT_FILE, JSON.stringify(e) + '\n', O_APPEND);
	} catch (err) {
		process.stderr.write(`ztgate_ctl: cannot write the audit log: ${err.code || err.name}\n`);
	}
}

async function main() {
	let req, out;

	if (process.getuid() !== 0) {
		process.stderr.write('ztgate_ctl: must run as root (sudo -n ztgate_ctl)\n');
		return 2;
	}
	if (process.argv.length > 2) {
		process.stderr.write('ztgate_ctl: takes no arguments; send {"cmd": ...} on stdin\n');
		return 2;
	}

	try {
		req = JSON.parse(fs.readFileSync(0, 'utf8'));
		if (req === null || typeof req !== 'object' || !Object.hasOwn(COMMANDS, req.cmd)) {
			fail(`unknown command (${Object.keys(COMMANDS).join(', ')})`);
		}
		if (SYNCED_COMMANDS.has(req.cmd) && syncPrimary() !== null) {
			fail(`this server takes its configuration from ${syncPrimary()}; change it there`);
		}
		const deploying = DEPLOY_COMMANDS.has(req.cmd) ? deployWindow() : null;
		if (deploying !== null) {
			fail(`a deploy is installing and checking the server (job ${deploying}); wait for it with deploy_status`);
		}
		let r = LOCKED_COMMANDS.has(req.cmd)
			? await withConfigLock(() => COMMANDS[req.cmd](req))
			: await COMMANDS[req.cmd](req);
		if (r[RELOAD]) {
			delete r[RELOAD];
			r = { ...r, ...reloadAfterWrite() };
		}
		out = { ok: true, ...r };
	} catch (e) {
		/* 예상한 실패만 그대로 전한다. 그 밖의 예외는 경로 같은 내부 사정을 담고
		 * 있을 수 있으니 종류만 알린다. */
		out = { ok: false, error: e instanceof CtlError ? e.message : `internal error: ${e.code || e.name}` };
		if (!(e instanceof CtlError)) {
			process.stderr.write(`${e.stack}\n`);
		}
	}

	if (req && MUTATING.has(req.cmd)) {
		auditAdmin(req, out);
	}
	process.stdout.write(JSON.stringify(out) + '\n');

	return out.ok ? 0 : 1;
}

if (require.main === module) {
	main().then((code) => { process.exitCode = code; });
}

/* 시험이 MCP 서버(server.js)의 도구 목록과 맞춰 보고 (mcp/surface.test.cjs), 파일을 여는 길을 따로 본다 (mcp/ctl.test.cjs). */
module.exports = { COMMANDS, AUDIT_EVENTS, readOwned, writeOwned, writeAtomic, constants: { O_APPEND, O_TRUNC } };
