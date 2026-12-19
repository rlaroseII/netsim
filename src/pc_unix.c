/*
 * A PC that runs Linux or macOS (os linux|mac in the lab file): the
 * commands that show and set a client's addressing, as each system prints
 * them. Linux: ip (addr, route, neigh, link, -br), ifconfig, hostname -I,
 * ping, traceroute, dig, nslookup, resolvectl, /etc/resolv.conf, dhclient.
 * macOS: ifconfig, ipconfig getifaddr|getpacket, networksetup, netstat -rn,
 * route -n get, arp -a, scutil --dns, ping, traceroute, dig, nslookup.
 * Changing anything needs sudo, as it does there (no password is asked).
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static const char *ifname(const Device *d)
{
    return d->os == OS_MAC ? "en0" : "eth0";
}

static int prefix_len(uint32_t mask)
{
    int n = 0;
    while (mask & 0x80000000u) {
        n++;
        mask <<= 1;
    }
    return n;
}

static void colon_mac(const uint8_t *m, char *b, int short_form)
{
    if (short_form)
        sprintf(b, "%x:%x:%x:%x:%x:%x", m[0], m[1], m[2], m[3], m[4], m[5]);
    else
        sprintf(b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static uint32_t dns_server(const Device *d)
{
    uint32_t a;
    if (d->dhcp && d->dhcp_dns)
        return d->dhcp_dns;
    if (d->pc_dns && ip_parse(d->pc_dns, &a) == 0)
        return a;
    return 0;
}

/* the IPv6 addresses: global ones (with their lengths) and the link-local one */
static int v6_list(const Device *d, uint8_t a[4][16], int pl[4], uint8_t ll[16])
{
    int n = v6_addrs(d, 0, a, pl, 4);
    v6_ll(d, 0, ll);
    return n;
}

/* --- addressing -------------------------------------------------------------------------------- */

static void linux_ip_addr(Session *s, int brief)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    int up = if_link_up(d, 0);
    char mac[24], a[48], b[16];
    colon_mac(f->mac, mac, 0);
    uint8_t v6[4][16], ll[16];
    int pl[4], n6 = v6_list(d, v6, pl, ll);
    if (brief) {
        out(s, "lo               UNKNOWN        127.0.0.1/8 ::1/128 \n");
        outf(s, "%-16s %-14s ", ifname(d), up ? "UP" : "DOWN");
        if (f->ip_set) {
            ip_str(f->ip, b);
            outf(s, "%s/%d ", b, prefix_len(f->mask));
        }
        for (int k = 0; up && k < n6; k++) {
            ip6_str(v6[k], a, 0);
            outf(s, "%s/%d ", a, pl[k]);
        }
        if (up) {
            ip6_str(ll, a, 0);
            outf(s, "%s/64 ", a);
        }
        out(s, "\n");
        return;
    }
    out(s, "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
           "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
           "    inet 127.0.0.1/8 scope host lo\n"
           "       valid_lft forever preferred_lft forever\n"
           "    inet6 ::1/128 scope host noprefixroute \n"
           "       valid_lft forever preferred_lft forever\n");
    outf(s, "2: %s: <%sBROADCAST,MULTICAST,UP%s> mtu 1500 qdisc fq_codel state %s group default qlen 1000\n",
         ifname(d), up ? "" : "NO-CARRIER,", up ? ",LOWER_UP" : "", up ? "UP" : "DOWN");
    outf(s, "    link/ether %s brd ff:ff:ff:ff:ff:ff\n", mac);
    if (f->ip_set && up) {
        char bc[16];
        ip_str(f->ip, b);
        ip_str(f->ip | ~f->mask, bc);
        outf(s, "    inet %s/%d brd %s scope global %s%s\n", b, prefix_len(f->mask), bc,
             d->dhcp ? "dynamic " : "", ifname(d));
        if (d->dhcp)
            out(s, "       valid_lft 86231sec preferred_lft 86231sec\n");
        else
            out(s, "       valid_lft forever preferred_lft forever\n");
    }
    for (int k = 0; up && k < n6; k++) {
        ip6_str(v6[k], a, 0);
        int slaac = f->v6_auto && !f->nv6;
        outf(s, "    inet6 %s/%d scope global %s\n", a, pl[k], slaac ? "dynamic mngtmpaddr " : "");
        out(s, slaac ? "       valid_lft 2591999sec preferred_lft 604799sec\n"
                     : "       valid_lft forever preferred_lft forever\n");
    }
    if (up) {
        ip6_str(ll, a, 0);
        outf(s, "    inet6 %s/64 scope link \n       valid_lft forever preferred_lft forever\n", a);
    }
}

static void linux_ifconfig(Session *s)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    int up = if_link_up(d, 0);
    char mac[24], a[48], b[16], m[16], bc[16];
    colon_mac(f->mac, mac, 0);
    outf(s, "%s: flags=%s  mtu 1500\n", ifname(d), up ? "4163<UP,BROADCAST,RUNNING,MULTICAST>"
                                                       : "4099<UP,BROADCAST,MULTICAST>");
    if (f->ip_set && up) {
        ip_str(f->ip, b);
        ip_str(f->mask, m);
        ip_str(f->ip | ~f->mask, bc);
        outf(s, "        inet %s  netmask %s  broadcast %s\n", b, m, bc);
    }
    uint8_t v6[4][16], ll[16];
    int pl[4], n6 = v6_list(d, v6, pl, ll);
    for (int k = 0; up && k < n6; k++) {
        ip6_str(v6[k], a, 0);
        outf(s, "        inet6 %s  prefixlen %d  scopeid 0x0<global>\n", a, pl[k]);
    }
    if (up) {
        ip6_str(ll, a, 0);
        outf(s, "        inet6 %s  prefixlen 64  scopeid 0x20<link>\n", a);
    }
    outf(s, "        ether %s  txqueuelen 1000  (Ethernet)\n\n", mac);
    out(s, "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
           "        inet 127.0.0.1  netmask 255.0.0.0\n"
           "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
           "        loop  txqueuelen 1000  (Local Loopback)\n\n");
}

static void mac_ifconfig(Session *s, int only_en0)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    int up = if_link_up(d, 0);
    char mac[24], a[48], b[16], bc[16];
    colon_mac(f->mac, mac, 0);
    if (!only_en0)
        out(s, "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
               "\toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>\n"
               "\tinet 127.0.0.1 netmask 0xff000000\n"
               "\tinet6 ::1 prefixlen 128 \n"
               "\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1 \n"
               "\tnd6 options=201<PERFORMNUD,DAD>\n");
    outf(s, "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>\n"
            "\tether %s\n", mac);
    uint8_t v6[4][16], ll[16];
    int pl[4], n6 = v6_list(d, v6, pl, ll);
    if (up) {
        ip6_str(ll, a, 0);
        outf(s, "\tinet6 %s%%en0 prefixlen 64 secured scopeid 0x4 \n", a);
    }
    if (f->ip_set && up) {
        ip_str(f->ip, b);
        ip_str(f->ip | ~f->mask, bc);
        outf(s, "\tinet %s netmask 0x%08x broadcast %s\n", b, f->mask, bc);
    }
    for (int k = 0; up && k < n6; k++) {
        ip6_str(v6[k], a, 0);
        outf(s, "\tinet6 %s prefixlen %d %s\n", a, pl[k], f->v6_auto && !f->nv6 ? "autoconf secured " : "");
    }
    outf(s, "\tnd6 options=201<PERFORMNUD,DAD>\n"
            "\tmedia: autoselect%s\n"
            "\tstatus: %s\n", up ? " (1000baseT <full-duplex>)" : " (none)", up ? "active" : "inactive");
}

/* --- routes and neighbours -------------------------------------------------------------------- */

static void linux_routes(Session *s, int v6)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    if (!if_link_up(d, 0))
        return;
    char a[48], b[16];
    if (v6) {
        uint8_t g6[16], a6[16], v[4][16], ll[16];
        int pl[4], n = v6_list(d, v, pl, ll);
        for (int k = 0; k < n; k++) {
            uint8_t p[16];
            memcpy(p, v[k], 16);
            for (int bit = pl[k]; bit < 128; bit++)
                p[bit / 8] &= (uint8_t)~(0x80 >> (bit % 8));
            ip6_str(p, a, 0);
            outf(s, "%s/%d dev %s proto %s metric 100 pref medium\n", a, pl[k], ifname(d),
                 f->nv6 ? "kernel" : "ra");
        }
        outf(s, "fe80::/64 dev %s proto kernel metric 1024 pref medium\n", ifname(d));
        int has = d->pc_gw6_set ? (memcpy(g6, d->pc_gw6, 16), 1) : v6_slaac(d, 0, a6, g6);
        if (has) {
            ip6_str(g6, a, 0);
            outf(s, "default via %s dev %s proto %s metric 100 pref medium\n", a, ifname(d),
                 d->pc_gw6_set ? "static" : "ra");
        }
        return;
    }
    if (!f->ip_set)
        return;
    const char *proto = d->dhcp ? "dhcp" : "static";
    ip_str(f->ip, b);
    if (d->default_gw) {
        char src[32] = "";
        if (d->dhcp)                        /* dhcp names the source; a route typed by hand doesn't */
            snprintf(src, sizeof src, "src %s ", b);
        ip_str(d->default_gw, a);
        outf(s, "default via %s dev %s proto %s %smetric 100 \n", a, ifname(d), proto, src);
    }
    ip_str(f->ip & f->mask, a);
    outf(s, "%s/%d dev %s proto kernel scope link src %s metric 100 \n", a, prefix_len(f->mask),
         ifname(d), b);
}

static void mac_routes(Session *s)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    out(s, "Routing tables\n\nInternet:\n"
           "Destination        Gateway            Flags               Netif Expire\n");
    char a[16], b[24];
    if (d->default_gw && if_link_up(d, 0)) {
        ip_str(d->default_gw, a);
        outf(s, "%-18s %-18s %-19s %5s\n", "default", a, "UGScg", "en0");
    }
    out(s, "127                127.0.0.1          UCS                   lo0       \n"
           "127.0.0.1          127.0.0.1          UH                    lo0       \n");
    if (f->ip_set && if_link_up(d, 0)) {
        uint32_t net = f->ip & f->mask;
        int plen = prefix_len(f->mask);
        /* macOS leaves off the network's trailing zero octets: 10.0.0/24 */
        int octets = (plen + 7) / 8;
        b[0] = '\0';
        for (int k = 0; k < (octets < 1 ? 1 : octets); k++)
            snprintf(b + strlen(b), sizeof b - strlen(b), "%s%u", k ? "." : "", net >> (24 - 8 * k) & 255);
        char dst[32];
        snprintf(dst, sizeof dst, "%s/%d", b, plen);
        outf(s, "%-18s %-18s %-19s %5s      !\n", dst, "link#4", "UCS", "en0");
        if (d->default_gw) {
            for (int k = 0; k < d->narp; k++)
                if (d->arp[k].ip == d->default_gw) {
                    char m[24];
                    colon_mac(d->arp[k].mac, m, 1);
                    ip_str(d->default_gw, a);
                    outf(s, "%-18s %-18s %-19s %5s   1200\n", a, m, "UHLWIir", "en0");
                }
        }
        ip_str(f->ip, a);
        outf(s, "%-18s %-18s %-19s %5s      !\n", a, "link#4", "UHLWIi", "lo0");
    }
}

static void linux_neigh(Session *s)
{
    Device *d = s->dev;
    for (int k = 0; k < d->narp; k++) {
        char a[16], m[24];
        ip_str(d->arp[k].ip, a);
        colon_mac(d->arp[k].mac, m, 0);
        outf(s, "%s dev %s lladdr %s REACHABLE \n", a, ifname(d), m);
    }
}

static void mac_arp(Session *s)
{
    Device *d = s->dev;
    for (int k = 0; k < d->narp; k++) {
        char a[16], m[24];
        ip_str(d->arp[k].ip, a);
        colon_mac(d->arp[k].mac, m, 1);
        outf(s, "? (%s) at %s on en0 ifscope [ethernet]\n", a, m);
    }
    if (d->ifs[0].ip_set) {
        char bc[16];
        ip_str(d->ifs[0].ip | ~d->ifs[0].mask, bc);
        outf(s, "? (%s) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n", bc);
    }
}

/* --- ping and traceroute ----------------------------------------------------------------------- */

/* ping to an IPv6 address: Linux's ping (or ping -6), macOS's ping6 */
static void ping_v6(Session *s, const char *target, const uint8_t a[16], int count, int said_count)
{
    Device *d = s->dev;
    int mac = d->os == OS_MAC, recv = 0, errs = 0;
    int ifidx, has_nh;
    uint8_t nh[16], me[16];
    if (!if_link_up(d, 0) || (!v6_owns(d, a) && v6_lookup(d, a, &ifidx, nh, &has_nh) < 0)) {
        out(s, mac ? "ping6: sendmsg: No route to host\n" : "ping: connect: Network is unreachable\n");
        return;
    }
    uint8_t ad[4][16];
    int pl[4];
    if (v6_addrs(d, 0, ad, pl, 4))
        memcpy(me, ad[0], 16);
    else
        v6_ll(d, 0, me);
    char as[48], ms[48];
    ip6_str(a, as, 0);
    ip6_str(me, ms, 0);
    if (mac)
        outf(s, "PING6(56=40+8+8 bytes) %s --> %s\n", ms, as);
    else
        outf(s, "PING %s (%s) 56 data bytes\n", target, as);
    for (int i = 0; i < count; i++) {
        int seq = mac ? i : i + 1;
        PingResult r;
        net_echo_seq = seq ? seq : 0x10000;
        net_ping6(d, a, &r);
        if (r.ok) {
            if (mac)
                outf(s, "16 bytes from %s, icmp_seq=%d hlim=%d time=0.%03d ms\n", as, seq, r.ttl, 400 + (i * 37) % 300);
            else
                outf(s, "64 bytes from %s: icmp_seq=%d ttl=%d time=0.%03d ms\n", as, seq, r.ttl, 400 + (i * 37) % 300);
            recv++;
        } else if (r.unreachable || r.src_arp_fail) {
            char f[48];
            ip6_str(r.unreachable ? r.from6 : me, f, 0);
            const char *why = r.src_arp_fail || r.code6 == 3 ? "Address unreachable" : "No route";
            if (mac)
                outf(s, "ping6: sendmsg: %s\n", why);
            else
                outf(s, "From %s icmp_seq=%d Destination unreachable: %s\n", f, seq, why);
            errs++;
        } else if (mac)
            outf(s, "Request timeout for icmp_seq=%d\n", seq);
    }
    if (!said_count && !mac)
        out(s, "^C\n");
    outf(s, "\n--- %s ping%s statistics ---\n", target, mac ? "6" : "");
    int loss = (count - recv) * 100 / count;
    if (mac)
        outf(s, "%d packets transmitted, %d packets received, %d.0%% packet loss\n", count, recv, loss);
    else {
        outf(s, "%d packets transmitted, %d received, ", count, recv);
        if (errs)
            outf(s, "+%d errors, ", errs);
        outf(s, "%d%% packet loss, time %dms\n", loss, (count - 1) * 1001 + 3);
    }
}

static void trace_v6(Session *s, const char *target, const uint8_t a[16])
{
    Device *d = s->dev;
    char as[48];
    ip6_str(a, as, 0);
    outf(s, "traceroute6 to %s (%s), %d hops max, %d byte packets\n", target, as, d->os == OS_MAC ? 64 : 30,
         d->os == OS_MAC ? 20 : 80);
    PingResult r;
    uint8_t hops[30][16];
    net_trace6(d, a, &r, hops);
    for (int h = 0; h < r.hops && h < 30; h++) {
        if (!r.probes[h]) {
            outf(s, "%2d  * * *\n", h + 1);
            continue;
        }
        char hb[48];
        ip6_str(hops[h], hb, 0);
        outf(s, "%2d  %s (%s)  0.%03d ms  0.%03d ms  0.%03d ms\n", h + 1, hb, hb, 300 + h * 41, 317 + h * 41,
             334 + h * 41);
    }
}

static int resolve(Session *s, const char *target, uint32_t *ip, const char *errfmt)
{
    uint32_t srv;
    if (ip_parse(target, ip) == 0)
        return 0;
    if (dns_resolve(s->dev, target, ip, &srv) == 0)
        return 0;
    outf(s, errfmt, target);
    return -1;
}

static void unix_ping(Session *s, char **t, int n)
{
    Device *d = s->dev;
    int mac = d->os == OS_MAC, count = 4, said_count = 0;
    int v6_only = !strcmp(t[0], "ping6");
    const char *target = NULL;
    for (int i = 1; i < n; i++) {
        if (!strcmp(t[i], "-c") && i + 1 < n) {
            count = atoi(t[++i]);
            said_count = 1;
        } else if (!strcmp(t[i], "-6"))
            v6_only = 1;
        else if (t[i][0] != '-')
            target = t[i];
    }
    if (!target) {
        out(s, mac ? "usage: ping [-AaDdfnoQqRrv] [-c count] [-G sweepmaxsize] host\n"
                   : "ping: usage error: Destination address required\n");
        return;
    }
    count = count < 1 ? 1 : count > 100 ? 100 : count;
    uint8_t a6[16];
    if (ip6_parse(target, a6) == 0) {
        ping_v6(s, target, a6, count, said_count);
        return;
    }
    if (v6_only) {
        outf(s, mac ? "ping6: cannot resolve %s: Unknown host\n" : "ping: %s: Address family for hostname not supported\n",
             target);
        return;
    }
    uint32_t ip;
    if (resolve(s, target, &ip, mac ? "ping: cannot resolve %s: Unknown host\n"
                                    : "ping: %s: Name or service not known\n") < 0)
        return;
    char ipb[16], own[16];
    ip_str(ip, ipb);
    ip_str(d->ifs[0].ip, own);
    int ifidx, code;
    uint32_t nh;
    if (!d->ifs[0].ip_set || !if_link_up(d, 0) || route_lookup(d, ip, &ifidx, &nh, &code) < 0) {
        out(s, mac ? "ping: sendto: No route to host\n" : "ping: connect: Network is unreachable\n");
        return;
    }
    if (mac)
        outf(s, "PING %s (%s): 56 data bytes\n", target, ipb);
    else
        outf(s, "PING %s (%s) 56(84) bytes of data.\n", target, ipb);
    int recv = 0, errs = 0;
    for (int i = 0; i < count; i++) {
        int seq = mac ? i : i + 1;
        PingResult r;
        memset(&r, 0, sizeof r);
        net_echo_seq = seq ? seq : 0x10000;    /* (macOS's first is 0) */
        net_ping(d, ip, 0, &r);
        if (r.ok) {
            outf(s, "64 bytes from %s: icmp_seq=%d ttl=%d time=0.%03d ms\n", ipb, seq, r.ttl,
                 400 + (i * 37) % 300);
            recv++;
        } else if (r.unreachable || r.src_arp_fail) {
            char f[16];
            ip_str(r.unreachable ? r.from : d->ifs[0].ip, f);
            const char *what = !r.admin ? "Destination Host Unreachable"
                               : mac ? "Communication prohibited by filter" : "Packet filtered";
            if (mac)
                outf(s, "92 bytes from %s: %s\n", f, what);
            else
                outf(s, "From %s icmp_seq=%d %s\n", f, seq, what);
            errs++;
        } else if (r.ttl_exceeded) {
            char f[16];
            ip_str(r.from, f);
            if (mac)
                outf(s, "92 bytes from %s: Time to live exceeded\n", f);
            else
                outf(s, "From %s icmp_seq=%d Time to live exceeded\n", f, seq);
            errs++;
        } else {
            if (mac)
                outf(s, "Request timeout for icmp_seq %d\n", seq);
        }
    }
    if (!said_count && !mac)
        out(s, "^C\n");
    outf(s, "\n--- %s ping statistics ---\n", target);
    int loss = (count - recv) * 100 / count;
    if (mac) {
        outf(s, "%d packets transmitted, %d packets received, %d.0%% packet loss\n", count, recv, loss);
        if (recv)
            out(s, "round-trip min/avg/max/stddev = 0.402/0.488/0.611/0.078 ms\n");
    } else {
        outf(s, "%d packets transmitted, %d received, ", count, recv);
        if (errs)
            outf(s, "+%d errors, ", errs);
        outf(s, "%d%% packet loss, time %dms\n", loss, (count - 1) * 1001 + 3);
        if (recv)
            out(s, "rtt min/avg/max/mdev = 0.402/0.488/0.611/0.078 ms\n");
    }
}

static void unix_traceroute(Session *s, char **t, int n)
{
    Device *d = s->dev;
    int mac = d->os == OS_MAC;
    const char *target = n > 1 ? t[n - 1] : NULL;
    if (!target || target[0] == '-') {
        out(s, mac ? "usage: traceroute [-adDeFInrSvx] host [packetsize]\n"
                   : "Usage:\n  traceroute [ -46dFITnreAUDV ] host [ packetlen ]\n");
        return;
    }
    uint8_t a6[16];
    if (ip6_parse(target, a6) == 0) {
        trace_v6(s, target, a6);
        return;
    }
    uint32_t ip;
    if (resolve(s, target, &ip, mac ? "traceroute: unknown host %s\n"
                                    : "%s: Name or service not known\nCannot handle \"host\" cmdline arg `%s' on position 1 (argc 1)\n") < 0)
        return;
    char ipb[16];
    ip_str(ip, ipb);
    outf(s, "traceroute to %s (%s), %s hops max, %s byte packets\n", target, ipb, mac ? "64" : "30",
         mac ? "40" : "60");
    PingResult r;
    net_trace(d, ip, &r);
    for (int h = 0; h < r.hops && h < 30; h++) {
        if (!r.probes[h]) {
            outf(s, "%2d  * * *\n", h + 1);
            continue;
        }
        char hb[16];
        ip_str(r.hop_ip[h], hb);
        outf(s, "%2d  %s (%s)", h + 1, hb, hb);
        for (int p = 0; p < 3; p++)
            outf(s, (r.probes[h] >> p & 1) ? "  0.%03d ms" : " *", 300 + h * 41 + p * 17);
        if (h == r.hops - 1 && r.unreachable && !r.ok)
            out(s, " !H");
        out(s, "\n");
    }
}

/* --- DNS ------------------------------------------------------------------------------------------ */

static const char *RRT[] = { "", "A", "AAAA", "CNAME", "MX", "NS", "PTR" };

static int rr_type(const char *w)
{
    for (int k = 1; k < 7; k++)
        if (!strcasecmp(w, RRT[k]))
            return k;
    return 0;
}

/* dig [@server] name [type] [+short] | dig -x address */
static void dig(Session *s, char **t, int n)
{
    Device *d = s->dev;
    const char *name = NULL;
    int type = 0, brief = 0;
    uint32_t server = 0;
    char arpa[48];
    for (int i = 1; i < n; i++) {
        if (t[i][0] == '@') {
            if (ip_parse(t[i] + 1, &server) < 0) {
                outf(s, "dig: couldn't get address for '%s': not found\n", t[i] + 1);
                return;
            }
        } else if (!strcmp(t[i], "+short")) {
            brief = 1;
        } else if (!strcmp(t[i], "-x") && i + 1 < n) {
            uint32_t a;
            if (ip_parse(t[++i], &a) < 0) {
                outf(s, "Invalid IP address %s\n", t[i]);
                return;
            }
            snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", a & 255, (a >> 8) & 255,
                     (a >> 16) & 255, a >> 24);
            name = arpa;
            type = RR_PTR;
        } else if (t[i][0] != '+' && t[i][0] != '-' && rr_type(t[i]) && name) {
            type = rr_type(t[i]);
        } else if (t[i][0] != '+' && t[i][0] != '-' && !name) {
            name = t[i];
        }
    }
    if (!name) {
        out(s, "dig: a name to look up: dig example.com [A|AAAA|CNAME|MX|NS] [@server] [+short]\n");
        return;
    }
    if (!type)
        type = RR_A;
    Buf ans = {0};
    int nx;
    uint32_t srv;
    int rc = dns_query(d, server, name, type, &ans, &nx, &srv);
    char sv[16];
    ip_str(srv, sv);
    if (rc == -1) {
        out(s, ";; no servers could be reached\n");
        buf_free(&ans);
        return;
    }
    if (rc == -3) {
        outf(s, ";; communications error to %s#53: timed out\n;; communications error to %s#53: "
                "timed out\n;; communications error to %s#53: timed out\n\n; <<>> DiG 9.18.28 <<>> "
                "%s\n;; global options: +cmd\n;; no servers could be reached\n", sv, sv, sv, name);
        buf_free(&ans);
        return;
    }
    int nans = 0;
    for (size_t i = 0; i < ans.len; i++)
        nans += ans.s[i] == '\n';
    if (brief) {
        for (const char *p = ans.s ? ans.s : ""; *p; ) {
            size_t l = strcspn(p, "\n");
            char line[600], *ty, *v;
            snprintf(line, sizeof line, "%.*s", (int)l, p);
            p += l + (p[l] == '\n');
            if (!(ty = strchr(line, '\t')) || !(v = strchr(ty + 1, '\t')))
                continue;
            *ty++ = '\0';
            *v++ = '\0';
            int dot = strcmp(ty, "A") && strcmp(ty, "AAAA");
            outf(s, "%s%s\n", v, dot ? "." : "");
        }
        buf_free(&ans);
        return;
    }
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char when[64];
    strftime(when, sizeof when, "%a %b %d %H:%M:%S UTC %Y", &tm);
    int id = cap_dns_last_id();
    outf(s, "\n; <<>> DiG 9.18.28 <<>> %s%s%s\n;; global options: +cmd\n;; Got answer:\n"
            ";; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n"
            ";; flags: qr aa rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 1\n\n"
            ";; QUESTION SECTION:\n;%s.\t\t\tIN\t%s\n\n", name,
            type != RR_A ? " " : "", type != RR_A ? RRT[type] : "", nx ? "NXDOMAIN" : "NOERROR", id,
            nans, name, RRT[type]);
    if (nans) {
        out(s, ";; ANSWER SECTION:\n");
        for (const char *p = ans.s; *p; ) {
            size_t l = strcspn(p, "\n");
            char line[600];
            snprintf(line, sizeof line, "%.*s", (int)l, p);
            char *f1 = strtok(line, "\t"), *f2 = strtok(NULL, "\t"), *f3 = strtok(NULL, "\t");
            int dot = strcmp(f2, "A") && strcmp(f2, "AAAA");
            char val[300];
            if (!strcmp(f2, "MX")) {        /* "10 mail.example.com." */
                snprintf(val, sizeof val, "%s.", f3);
            } else
                snprintf(val, sizeof val, "%s%s", f3, dot ? "." : "");
            outf(s, "%s.\t\t3600\tIN\t%s\t%s\n", f1, f2, val);
            p += l + (p[l] == '\n');
        }
        out(s, "\n");
    }
    outf(s, ";; Query time: 1 msec\n;; SERVER: %s#53(%s) (UDP)\n;; WHEN: %s\n;; MSG SIZE  rcvd: %d\n\n",
         sv, sv, when, 40 + 16 * nans + (int)strlen(name));
    buf_free(&ans);
}

/* nslookup as BIND prints it (Linux, macOS) */
static void bind_nslookup(Session *s, char **t, int n)
{
    Device *d = s->dev;
    const char *name = NULL;
    int type = RR_A;
    uint32_t server = 0;
    for (int i = 1; i < n; i++) {
        if (!strncasecmp(t[i], "-type=", 6) || !strncasecmp(t[i], "-query=", 7) ||
            !strncasecmp(t[i], "-q=", 3)) {
            type = rr_type(strchr(t[i], '=') + 1);
            if (!type) {
                outf(s, "unknown query type: %s\n", strchr(t[i], '=') + 1);
                return;
            }
        } else if (!name) {
            name = t[i];
        } else if (ip_parse(t[i], &server) < 0) {
            outf(s, ";; Got bad address for %s\n", t[i]);
            return;
        }
    }
    if (!name) {
        out(s, "> (netsim: name it on the line: nslookup NAME [SERVER])\n");
        return;
    }
    uint32_t ip;
    char arpa[48];
    if (ip_parse(name, &ip) == 0) {
        snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255,
                 (ip >> 16) & 255, ip >> 24);
        type = RR_PTR;
    }
    Buf ans = {0};
    int nx;
    uint32_t srv;
    int rc = dns_query(d, server, type == RR_PTR && ip_parse(name, &ip) == 0 ? arpa : name, type, &ans,
                       &nx, &srv);
    char sv[16];
    ip_str(srv, sv);
    if (rc == -1) {
        out(s, ";; connection timed out; no servers could be reached\n\n");
        buf_free(&ans);
        return;
    }
    if (rc == -3) {
        outf(s, ";; communications error to %s#53: timed out\n;; communications error to %s#53: "
                "timed out\n;; no servers could be reached\n\n", sv, sv);
        buf_free(&ans);
        return;
    }
    outf(s, "Server:\t\t%s\nAddress:\t%s#53\n\n", sv, sv);
    if (nx) {
        outf(s, "** server can't find %s: NXDOMAIN\n\n", name);
        buf_free(&ans);
        return;
    }
    if (!ans.len) {
        outf(s, "*** Can't find %s: No answer\n\n", name);
        buf_free(&ans);
        return;
    }
    for (const char *p = ans.s; *p; ) {
        size_t l = strcspn(p, "\n");
        char line[600];
        snprintf(line, sizeof line, "%.*s", (int)l, p);
        char *f1 = strtok(line, "\t"), *f2 = strtok(NULL, "\t"), *f3 = strtok(NULL, "\t");
        if (!strcmp(f2, "CNAME"))
            outf(s, "%s\tcanonical name = %s.\n", f1, f3);
        else if (!strcmp(f2, "A") || !strcmp(f2, "AAAA"))
            outf(s, "Name:\t%s\nAddress: %s\n", f1, f3);
        else if (!strcmp(f2, "MX"))
            outf(s, "%s\tmail exchanger = %s.\n", f1, f3);
        else if (!strcmp(f2, "NS"))
            outf(s, "%s\tnameserver = %s.\n", f1, f3);
        else if (!strcmp(f2, "PTR"))
            outf(s, "%s\tname = %s.\n", f1, f3);
        p += l + (p[l] == '\n');
    }
    out(s, "\n");
    buf_free(&ans);
}

/* --- changing it ---------------------------------------------------------------------------------- */

static void set_static(Device *d, uint32_t ip, uint32_t mask, uint32_t gw, int set_gw)
{
    d->ifs[0].ip = ip;
    d->ifs[0].mask = mask;
    d->ifs[0].ip_set = ip != 0;
    if (set_gw)
        d->default_gw = gw;
    d->dhcp = 0;
    d->narp = 0;
    lab_changed();
}

/* a lease, as dhclient -v prints its exchange; 0, or -1 */
static int lease(Session *s, int verbose)
{
    Device *d = s->dev;
    uint32_t ip, mask, gw, dns, srv;
    char nm[8];
    snprintf(nm, sizeof nm, "%s", ifname(d));
    if (verbose)
        outf(s, "DHCPDISCOVER on %s to 255.255.255.255 port 67 interval 3 (xid=0x5f3a91c2)\n", nm);
    if (!if_link_up(d, 0) || dhcp_request(d, 0, &ip, &mask, &gw, &dns, &srv) < 0) {
        if (verbose)
            outf(s, "DHCPDISCOVER on %s to 255.255.255.255 port 67 interval 7 (xid=0x5f3a91c2)\n"
                    "No DHCPOFFERS received.\nNo working leases in persistent database - sleeping.\n", nm);
        return -1;
    }
    char a[16], sv[16];
    ip_str(ip, a);
    ip_str(srv, sv);
    if (verbose)
        outf(s, "DHCPOFFER of %s from %s\nDHCPREQUEST for %s on %s to 255.255.255.255 port 67 "
                "(xid=0x5f3a91c2)\nDHCPACK of %s from %s (xid=0x5f3a91c2)\nbound to %s -- renewal in "
                "43200 seconds.\n", a, sv, a, nm, a, sv, a);
    d->ifs[0].ip = ip;
    d->ifs[0].mask = mask;
    d->ifs[0].ip_set = 1;
    d->default_gw = gw;
    d->dhcp = 1;
    d->dhcp_server = srv;
    d->dhcp_dns = dns;
    d->lease_got = time(NULL);
    d->narp = 0;
    lab_changed();
    return 0;
}

static int need_root(Session *s, int sudo, const char *what)
{
    if (sudo)
        return 1;
    outf(s, "%s", what);
    return 0;
}

/* ip addr add|del A/P dev eth0, ip addr flush dev eth0, ip route add|del default via G */
static void linux_ip_change(Session *s, char **t, int n, int at, int sudo)
{
    Device *d = s->dev;
    const char *obj = t[at], *verb = at + 1 < n ? t[at + 1] : "";
    int is_addr = !strncmp(obj, "a", 1), is_route = !strncmp(obj, "r", 1);
    if (!need_root(s, sudo, "RTNETLINK answers: Operation not permitted\n"))
        return;
    if (is_addr && !strcmp(verb, "flush")) {
        set_static(d, 0, 0, 0, 1);
        return;
    }
    if (is_addr && (!strcmp(verb, "add") || !strcmp(verb, "del"))) {
        uint32_t ip;
        int plen = 24;
        char buf[64];
        snprintf(buf, sizeof buf, "%s", at + 2 < n ? t[at + 2] : "");
        char *sl = strchr(buf, '/');
        if (sl) {
            *sl = '\0';
            plen = atoi(sl + 1);
        } else
            plen = 32;
        if (ip_parse(buf, &ip) < 0 || plen < 1 || plen > 32) {
            outf(s, "Error: any valid prefix is expected rather than \"%s\".\n", at + 2 < n ? t[at + 2] : "");
            return;
        }
        uint32_t mask = plen == 32 ? 0xffffffffu : ~(0xffffffffu >> plen);
        if (!strcmp(verb, "add")) {
            if (d->ifs[0].ip_set && d->ifs[0].ip == ip) {
                out(s, "RTNETLINK answers: File exists\n");
                return;
            }
            set_static(d, ip, mask, 0, 0);
        } else {
            if (!d->ifs[0].ip_set || d->ifs[0].ip != ip) {
                out(s, "RTNETLINK answers: Cannot assign requested address\n");
                return;
            }
            set_static(d, 0, 0, 0, 1);
        }
        return;
    }
    if (is_route && (!strcmp(verb, "add") || !strcmp(verb, "del") || !strcmp(verb, "replace"))) {
        uint32_t gw = 0;
        for (int i = at + 2; i + 1 < n; i++)
            if (!strcmp(t[i], "via") && ip_parse(t[i + 1], &gw) < 0) {
                outf(s, "Error: inet prefix is expected rather than \"%s\".\n", t[i + 1]);
                return;
            }
        if (!strcmp(verb, "del")) {
            if (!d->default_gw) {
                out(s, "RTNETLINK answers: No such process\n");
                return;
            }
            d->default_gw = 0;
        } else {
            if (!strcmp(verb, "add") && d->default_gw) {
                out(s, "RTNETLINK answers: File exists\n");
                return;
            }
            if (!d->ifs[0].ip_set || (gw & d->ifs[0].mask) != (d->ifs[0].ip & d->ifs[0].mask)) {
                out(s, "Error: Nexthop has invalid gateway.\n");
                return;
            }
            d->default_gw = gw;
        }
        lab_changed();
        return;
    }
    out(s, "Command line is not complete. Try option \"help\"\n");
}

static void linux_ip(Session *s, char **t, int n, int sudo)
{
    int at = 1, brief = 0, v6 = 0;
    while (at < n && t[at][0] == '-') {
        brief |= !strcmp(t[at], "-br") || !strcmp(t[at], "-brief");
        v6 |= !strcmp(t[at], "-6");
        at++;
    }
    if (at >= n) {
        out(s, "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
               "where  OBJECT := { address | link | neighbor | route | ... }\n");
        return;
    }
    const char *obj = t[at], *verb = at + 1 < n ? t[at + 1] : "show";
    int show = !strcmp(verb, "show") || !strcmp(verb, "list") || !strcmp(verb, "ls");
    int is_addr = !strcmp(obj, "a") || !strcmp(obj, "addr") || !strcmp(obj, "address");
    int is_route = !strcmp(obj, "r") || !strcmp(obj, "ro") || !strcmp(obj, "route");
    int is_neigh = !strcmp(obj, "n") || !strcmp(obj, "neigh") || !strcmp(obj, "neighbor") ||
                   !strcmp(obj, "neighbour");
    int is_link = !strcmp(obj, "l") || !strcmp(obj, "link");
    if (!is_addr && !is_route && !is_neigh && !is_link) {
        outf(s, "Object \"%s\" is unknown, try \"ip help\".\n", obj);
        return;
    }
    if (!show) {
        if (is_neigh && !strcmp(verb, "flush")) {
            if (need_root(s, sudo, "RTNETLINK answers: Operation not permitted\n"))
                s->dev->narp = 0;
            return;
        }
        if (is_addr || is_route) {
            linux_ip_change(s, t, n, at, sudo);
            return;
        }
        outf(s, "Command \"%s\" is unknown, try \"ip %s help\".\n", verb, obj);
        return;
    }
    if (is_addr)
        linux_ip_addr(s, brief);
    else if (is_route)
        linux_routes(s, v6);
    else if (is_neigh)
        linux_neigh(s);
    else {
        Device *d = s->dev;
        char mac[24];
        colon_mac(d->ifs[0].mac, mac, 0);
        int up = if_link_up(d, 0);
        out(s, "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default "
               "qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n");
        outf(s, "2: %s: <%sBROADCAST,MULTICAST,UP%s> mtu 1500 qdisc fq_codel state %s mode DEFAULT group "
                "default qlen 1000\n    link/ether %s brd ff:ff:ff:ff:ff:ff\n", ifname(d),
             up ? "" : "NO-CARRIER,", up ? ",LOWER_UP" : "", up ? "UP" : "DOWN", mac);
    }
}

/* networksetup -getinfo|-setmanual|-setdhcp|-getdnsservers|-setdnsservers Ethernet ... */
static void networksetup(Session *s, char **t, int n, int sudo)
{
    Device *d = s->dev;
    if (n < 3) {
        out(s, "networksetup -getinfo <networkservice>\nnetworksetup -setmanual <networkservice> <ip> "
               "<subnet> <router>\nnetworksetup -setdhcp <networkservice>\nnetworksetup -getdnsservers "
               "<networkservice>\nnetworksetup -setdnsservers <networkservice> <dns1>\n");
        return;
    }
    if (strcasecmp(t[2], "Ethernet")) {
        outf(s, "%s is not a recognized network service.\n** Error: The parameters were not valid.\n", t[2]);
        return;
    }
    char a[16], m[16], g[16], mac[24];
    if (!strcmp(t[1], "-getinfo")) {
        Iface *f = &d->ifs[0];
        colon_mac(f->mac, mac, 0);
        outf(s, "%s Configuration\n", d->dhcp ? "DHCP" : "Manual");
        if (f->ip_set) {
            ip_str(f->ip, a);
            ip_str(f->mask, m);
            outf(s, "IP address: %s\nSubnet mask: %s\n", a, m);
        }
        if (d->default_gw) {
            ip_str(d->default_gw, g);
            outf(s, "Router: %s\n", g);
        } else
            out(s, "Router: (null)\n");
        if (d->dhcp)
            out(s, "Client ID: \n");
        uint8_t v6[4][16], ll[16];
        int pl[4], n6 = v6_list(d, v6, pl, ll);
        if (n6) {
            char a6[48];
            ip6_str(v6[0], a6, 0);
            outf(s, "IPv6: Automatic\nIPv6 IP address: %s\n", a6);
        } else
            out(s, "IPv6: Automatic\nIPv6 IP address: none\nIPv6 Router: none\n");
        outf(s, "Ethernet Address: %s\n", mac);
        return;
    }
    if (!strcmp(t[1], "-getdnsservers")) {
        uint32_t ns = dns_server(d);
        if (ns && !(d->dhcp && d->dhcp_dns)) {
            ip_str(ns, a);
            outf(s, "%s\n", a);
        } else
            out(s, "There aren't any DNS Servers set on Ethernet.\n");
        return;
    }
    if (!need_root(s, sudo, "You must run this tool as root, or with sudo, to change network "
                            "settings.\n** Error: The operation couldn't be completed.\n"))
        return;
    if (!strcmp(t[1], "-setdhcp")) {
        lease(s, 0);
        return;
    }
    if (!strcmp(t[1], "-setmanual") && n >= 6) {
        uint32_t ip, mask, gw;
        if (ip_parse(t[3], &ip) < 0 || ip_parse(t[4], &mask) < 0 || !mask_valid(mask) ||
            ip_parse(t[5], &gw) < 0) {
            out(s, "** Error: The parameters were not valid.\n");
            return;
        }
        set_static(d, ip, mask, gw, 1);
        return;
    }
    if (!strcmp(t[1], "-setdnsservers") && n >= 4) {
        uint32_t ns;
        if (!strcasecmp(t[3], "empty")) {
            free(d->pc_dns);
            d->pc_dns = NULL;
        } else if (ip_parse(t[3], &ns) == 0) {
            free(d->pc_dns);
            d->pc_dns = xstrdup(t[3]);
        } else {
            outf(s, "%s is not a valid IP address.\n", t[3]);
            return;
        }
        lab_changed();
        return;
    }
    out(s, "** Error: The parameters were not valid.\n");
}

static void ipconfig_mac(Session *s, char **t, int n, int sudo)
{
    Device *d = s->dev;
    char a[16];
    if (n >= 3 && !strcmp(t[1], "getifaddr")) {
        if (d->ifs[0].ip_set && if_link_up(d, 0)) {
            ip_str(d->ifs[0].ip, a);
            outf(s, "%s\n", a);
        }
        return;
    }
    if (n >= 3 && !strcmp(t[1], "getpacket")) {
        if (!d->dhcp || !d->dhcp_server)
            return;
        char m[16], g[16], ns[16], sv[16], mac[24];
        ip_str(d->ifs[0].ip, a);
        ip_str(d->ifs[0].mask, m);
        ip_str(d->default_gw, g);
        ip_str(d->dhcp_dns, ns);
        ip_str(d->dhcp_server, sv);
        colon_mac(d->ifs[0].mac, mac, 1);
        outf(s, "op = BOOTREPLY\nhtype = 1\nflags = 0\nhlen = 6\nhops = 0\nxid = 0x5f3a91c2\nsecs = 0\n"
                "ciaddr = 0.0.0.0\nyiaddr = %s\nsiaddr = 0.0.0.0\ngiaddr = 0.0.0.0\nchaddr = %s\n"
                "sname = \nfile = \noptions:\nOptions count is 6\ndhcp_message_type (uint8): ACK 0x5\n"
                "server_identifier (ip): %s\nlease_time (uint32): 0x15180\nsubnet_mask (ip): %s\n"
                "router (ip_mult): {%s}\ndomain_name_server (ip_mult): {%s}\nend (none): \n",
             a, mac, sv, m, g, d->dhcp_dns ? ns : "");
        return;
    }
    if (n >= 3 && !strcmp(t[1], "set") && sudo) {      /* ipconfig set en0 DHCP */
        if (n >= 4 && !strcasecmp(t[3], "DHCP"))
            lease(s, 0);
        return;
    }
    out(s, "usage: ipconfig <command> <args>\nwhere <command> is one of waitall, getifaddr, ifcount, "
           "getoption, getiflist, getsummary, getpacket, getv6packet, getra, set, setverbose\n");
}

static void scutil_dns(Session *s)
{
    uint32_t ns = dns_server(s->dev);
    out(s, "DNS configuration\n\nresolver #1\n");
    if (ns) {
        char a[16];
        ip_str(ns, a);
        outf(s, "  nameserver[0] : %s\n", a);
    }
    out(s, "  if_index : 4 (en0)\n  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n");
}

/* --- the shell ------------------------------------------------------------------------------------ */


void pc_unix_begin(Session *s)
{
    Device *d = s->dev;
    if (d->os == OS_MAC)
        sess_out(s, "\nLast login: Tue Dec 15 09:00:00 on ttys000\n(netsim)\n");
    else
        sess_out(s, "\nWelcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-49-generic x86_64)\n(netsim)\n\n");
}

void pc_unix_prompt(Session *s, char *p, size_t n)
{
    Device *d = s->dev;
    if (d->os == OS_MAC)
        snprintf(p, n, "%s:~ user$ ", d->name);
    else
        snprintf(p, n, "user@%s:~$ ", d->name);
}

void pc_unix_run(Session *s, char **t, int n)
{
    Device *d = s->dev;
    int mac = d->os == OS_MAC, sudo = 0;
    if (!strcmp(t[0], "sudo")) {
        if (n == 1) {
            out(s, "usage: sudo command\n");
            return;
        }
        sudo = 1;
        t++;
        n--;
    }
    const char *c = t[0];
    char a[16];
    if (!strcmp(c, "ping") || !strcmp(c, "ping6")) {
        unix_ping(s, t, n);
    } else if (!strcmp(c, "traceroute") || !strcmp(c, "traceroute6")) {
        unix_traceroute(s, t, n);
    } else if (!strcmp(c, "dig")) {
        dig(s, t, n);
    } else if (!strcmp(c, "nslookup")) {
        bind_nslookup(s, t, n);
    } else if (!strcmp(c, "ifconfig")) {
        if (mac)
            mac_ifconfig(s, n > 1 && !strcmp(t[1], "en0"));
        else
            linux_ifconfig(s);
    } else if (!strcmp(c, "ip") && !mac) {
        linux_ip(s, t, n, sudo);
    } else if (!strcmp(c, "hostname")) {
        if (n > 1 && !strcmp(t[1], "-I") && !mac) {
            if (d->ifs[0].ip_set && if_link_up(d, 0)) {
                ip_str(d->ifs[0].ip, a);
                outf(s, "%s \n", a);
            } else
                out(s, "\n");
        } else
            outf(s, "%s\n", d->name);
    } else if (!strcmp(c, "cat") && n > 1 && !strcmp(t[1], "/etc/resolv.conf")) {
        uint32_t ns = dns_server(d);
        if (mac)
            out(s, "#\n# macOS Notice\n#\n# This file is not consulted for DNS hostname resolution...\n#\n");
        else
            out(s, "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n"
                   "# Do not edit.\n");
        if (ns) {
            ip_str(ns, a);
            outf(s, "nameserver %s\n", mac ? a : "127.0.0.53");
            if (!mac)
                out(s, "options edns0 trust-ad\nsearch .\n");
        }
    } else if (!strcmp(c, "resolvectl") && !mac) {
        uint32_t ns = dns_server(d);
        if (n >= 4 && !strcmp(t[1], "dns")) {   /* resolvectl dns eth0 10.2.2.100 */
            uint32_t x;
            if (!need_root(s, sudo, "Failed to set DNS configuration: Access denied\n"))
                return;
            if (ip_parse(t[3], &x) < 0) {
                outf(s, "Failed to parse DNS server address: %s\n", t[3]);
                return;
            }
            free(d->pc_dns);
            d->pc_dns = xstrdup(t[3]);
            lab_changed();
            return;
        }
        ip_str(ns, a);
        outf(s, "Global\n       Protocols: +LLMNR +mDNS -DNSOverTLS DNSSEC=no/unsupported\n"
                "resolv.conf mode: stub\n\nLink 2 (%s)\n    Current Scopes: %s\n         Protocols: "
                "+DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n", ifname(d), ns ? "DNS" : "none");
        if (ns)
            outf(s, "Current DNS Server: %s\n       DNS Servers: %s\n", a, a);
    } else if (!strcmp(c, "dhclient") && !mac) {
        if (!need_root(s, sudo, "RTNETLINK answers: Operation not permitted\nOpen a socket for LPF: "
                                "Operation not permitted\n"))
            return;
        int release = 0, verbose = 0;
        for (int i = 1; i < n; i++) {
            release |= !strcmp(t[i], "-r");
            verbose |= !strcmp(t[i], "-v");
        }
        if (release) {
            if (verbose && d->dhcp && d->dhcp_server) {
                char sv[16];
                ip_str(d->ifs[0].ip, a);
                ip_str(d->dhcp_server, sv);
                outf(s, "DHCPRELEASE of %s on %s to %s port 67 (xid=0x5f3a91c3)\n", a, ifname(d), sv);
            }
            set_static(d, 0, 0, 0, 1);
            d->dhcp = 1;
            return;
        }
        lease(s, verbose);
    } else if (!strcmp(c, "netstat") && n > 1 && strchr(t[1], 'r')) {
        if (mac)
            mac_routes(s);
        else {
            char g[16], m[16], net[16];
            out(s, "Kernel IP routing table\nDestination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n");
            if (d->default_gw && if_link_up(d, 0)) {
                ip_str(d->default_gw, g);
                outf(s, "0.0.0.0         %-15s 0.0.0.0         UG        0 0          0 eth0\n", g);
            }
            if (d->ifs[0].ip_set && if_link_up(d, 0)) {
                ip_str(d->ifs[0].ip & d->ifs[0].mask, net);
                ip_str(d->ifs[0].mask, m);
                outf(s, "%-15s 0.0.0.0         %-15s U         0 0          0 eth0\n", net, m);
            }
        }
    } else if (!strcmp(c, "route") && mac && n >= 4 && !strcmp(t[1], "-n") && !strcmp(t[2], "get")) {
        if (!d->default_gw) {
            out(s, "route: writing to routing socket: not in table\n");
            return;
        }
        ip_str(d->default_gw, a);
        outf(s, "   route to: default\ndestination: default\n       mask: default\n    gateway: %s\n"
                "  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n", a);
    } else if (!strcmp(c, "arp") && n > 1 && (!strcmp(t[1], "-a") || !strcmp(t[1], "-an") || !strcmp(t[1], "-n"))) {
        if (mac)
            mac_arp(s);
        else
            linux_neigh(s);
    } else if (!strcmp(c, "networksetup") && mac) {
        networksetup(s, t, n, sudo);
    } else if (!strcmp(c, "ipconfig") && mac) {
        ipconfig_mac(s, t, n, sudo);
    } else if (!strcmp(c, "scutil") && mac && n > 1 && !strcmp(t[1], "--dns")) {
        scutil_dns(s);
    } else if (!strcmp(c, "curl")) {
        pc_curl_cmd(s, n > 1 ? t[n - 1] : NULL);
    } else if (!strcmp(c, "scp")) {
        pc_scp(s, t, n);
    } else if (!strcmp(c, "tcpdump") || (!strcmp(c, "tshark") && !mac)) {
        cap_pc_tcpdump(s, t, n, sudo, !strcmp(c, "tshark"));
    } else if (cap_pc_jobs(s, t, n, sudo)) {
        ;
    } else if (!strcmp(c, "rm") && n > 1) {
        for (int i = 1; i < n; i++) {
            if (t[i][0] == '-')
                continue;
            int k = file_find(d, t[i]);
            if (k < 0) {
                outf(s, "rm: cannot remove '%s': No such file or directory\n", t[i]);
                continue;
            }
            free(d->files[k].data);
            d->files[k] = d->files[--d->nfiles];
            lab_changed();
        }
    } else if (!strcmp(c, "ls")) {
        for (int k = 0; k < d->nfiles; k++)
            outf(s, "%s%s", k ? "  " : "", d->files[k].name);
        if (d->nfiles)
            out(s, "\n");
    } else if (!strcmp(c, "cat") && n > 1) {
        if (!pc_type_file(s, t[1]))
            outf(s, "cat: %s: No such file or directory\n", t[1]);
    } else if (!strcmp(c, "whoami")) {
        out(s, sudo ? "root\n" : "user\n");
    } else if (!strcmp(c, "uname")) {
        out(s, mac ? "Darwin\n" : "Linux\n");
    } else if (!strcmp(c, "clear")) {
        sess_out(s, "\033[H\033[2J");
    } else if (!strcmp(c, "exit") || !strcmp(c, "logout")) {
        if (!s->script)
            s->closing = 1;
    } else if (!strcmp(c, "help")) {
        if (mac)
            out(s, "netsim's macOS: ifconfig [en0], ipconfig getifaddr|getpacket en0, networksetup -getinfo "
                   "Ethernet, sudo networksetup -setmanual|-setdhcp|-setdnsservers Ethernet ..., netstat -rn, "
                   "route -n get default, arp -a, scutil --dns, ping [-c N], traceroute, dig, nslookup, curl, "
                   "ssh, scp, ls, rm, sudo tcpdump [-i en0] [-nn] [-c N] [-w F] [filter] [&], tcpdump -r F, jobs, "
                   "kill %1, fg\n");
        else
            out(s, "netsim's Linux: ip [-br] addr|route|neigh|link, ip -6 route, sudo ip addr add|del|flush, "
                   "sudo ip route add|del default via G, ifconfig, hostname -I, cat /etc/resolv.conf, "
                   "resolvectl [status|dns eth0 X], sudo dhclient [-v] [-r] eth0, ping [-c N], traceroute, "
                   "dig, nslookup, curl, ssh, scp, ls, cat, rm, sudo tcpdump [-i eth0] [-nn] [-c N] [-w F] [-v] [-e] "
                   "[filter] [&], tcpdump -r F, tshark -r F [-Y filter] [-V], jobs, kill %1, fg\n");
    } else if (mac) {
        outf(s, "zsh: command not found: %s\n", c);
    } else {
        outf(s, "%s: command not found\n", c);
    }
}
