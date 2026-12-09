#ifndef TUN6_H
#define TUN6_H

/* 터널 안 IPv6 의 주소 (docs/decisions/0018-ipv6-in-tunnel.md).
 *
 * 서버는 -6 으로 ULA /64 하나(fdXX:XXXX:XXXX:YYYY::/64)를 받는다. 기기의 IPv6 터널 주소는 그
 * 대역의 앞 8바이트, 0 네 바이트, IPv4 터널 주소 네 바이트를 이은 것이다. 10.0.0.3 이면
 * fdXX:XXXX:XXXX:YYYY::a00:3. 기기 목록에 IPv6 주소를 따로 적지 않고, 한 기기의 두 주소가 늘
 * 짝이라 IPv6 목적지에서 IPv4 세션 표를 그대로 찾는다 (tun6_v4_of).
 *
 * -6 이 없으면 서버는 터널 안 IPv6 를 나르지 않는다. */

#include <stdint.h>
#include <netinet/in.h>

/* "fd12:3456:789a::/64" 를 받는다. /64 이고, fc00::/7 안이고, 뒤 64비트가 0 이어야 한다. 0 / -1. */
int tun6_set_prefix(const char *text);

/* -6 을 받았으면 1. */
int tun6_enabled(void);

/* v4 터널 주소의 IPv6 짝. tun6_enabled 가 아니면 out 은 0 이다. */
void tun6_addr_of(struct in_addr v4, uint8_t out[16]);

/* a 가 이 서버의 대역 안이고 가운데 네 바이트가 0 이면 끝 네 바이트를 v4 에 넣고 1. 아니면 0. */
int tun6_v4_of(const uint8_t a[16], struct in_addr *v4);

/* 대역을 글로 ("fd12:3456:789a::/64"). out 은 64바이트 이상. */
const char *tun6_prefix_str(char *out);

#endif
