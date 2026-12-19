/*
 * A PC: a Windows command prompt with what the CCNA uses on hosts:
 * ipconfig, ping, tracert, arp, and netsh to set an address.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void dash_mac(const uint8_t *m, char *b)
{
    sprintf(b, "%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

void pc_begin(Session *s)
{
    if (s->dev->os != OS_WINDOWS)
        pc_unix_begin(s);
    else
        sess_out(s, "\nMicrosoft Windows [Version 10.0.19045.3803]\n(netsim)\n\n");
    cli_prompt(s);
}

static void ipconfig(Session *s, int all)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    out(s, "\nWindows IP Configuration\n\n");
    if (all) {
        outf(s, "   Host Name . . . . . . . . . . . . : %s\n", d->name);
        out(s, "   Primary Dns Suffix  . . . . . . . : \n"
               "   Node Type . . . . . . . . . . . . : Hybrid\n"
               "   IP Routing Enabled. . . . . . . . : No\n"
               "   WINS Proxy Enabled. . . . . . . . : No\n");
    }
    out(s, "\nEthernet adapter Ethernet0:\n\n");
    if (!if_link_up(d, 0)) {
        out(s, "   Media State . . . . . . . . . . . : Media disconnected\n"
               "   Connection-specific DNS Suffix  . : \n");
        if (all) {
            char m[20];
            dash_mac(f->mac, m);
            out(s, "   Description . . . . . . . . . . . : Intel(R) 82574L Gigabit Network Connection\n");
            outf(s, "   Physical Address. . . . . . . . . : %s\n", m);
            out(s, "   DHCP Enabled. . . . . . . . . . . : No\n"
                   "   Autoconfiguration Enabled . . . . : Yes\n");
        }
        out(s, "\n");
        return;
    }
    out(s, "   Connection-specific DNS Suffix  . : \n");
    char ip[16] = "", m[16] = "", gw[16] = "";
    if (all) {
        char mac[20];
        dash_mac(f->mac, mac);
        out(s, "   Description . . . . . . . . . . . : Intel(R) 82574L Gigabit Network Connection\n");
        outf(s, "   Physical Address. . . . . . . . . : %s\n", mac);
        outf(s, "   DHCP Enabled. . . . . . . . . . . : %s\n"
                "   Autoconfiguration Enabled . . . . : Yes\n", d->dhcp ? "Yes" : "No");
    }
    /* IPv6: the global addresses, then the link-local one (Windows' %zone: 12) */
    {
        uint8_t ad[4][16], ll[16];
        int pl[4];
        int na = v6_addrs(d, 0, ad, pl, 4);
        char a6[48];
        for (int k = 0; k < na; k++) {
            ip6_str(ad[k], a6, 0);
            outf(s, "   IPv6 Address. . . . . . . . . . . : %s%s\n", a6, all ? "(Preferred) " : "");
        }
        v6_ll(d, 0, ll);
        ip6_str(ll, a6, 0);
        outf(s, "   Link-local IPv6 Address . . . . . : %s%%12%s\n", a6, all ? "(Preferred) " : "");
    }
    if (f->ip_set) {
        ip_str(f->ip, ip);
        ip_str(f->mask, m);
        outf(s, "   IPv4 Address. . . . . . . . . . . : %s%s\n", ip, all ? "(Preferred) " : "");
        outf(s, "   Subnet Mask . . . . . . . . . . . : %s\n", m);
    } else {
        /* no address: Windows gives itself one */
        uint8_t *x = f->mac;
        outf(s, "   Autoconfiguration IPv4 Address. . : 169.254.%d.%d%s\n", x[4], x[5] ? x[5] : 1,
             all ? "(Preferred) " : "");
        out(s, "   Subnet Mask . . . . . . . . . . . : 255.255.0.0\n");
    }
    if (d->default_gw)
        ip_str(d->default_gw, gw);
    {
        uint8_t g6[16], a6[16];
        int has6 = 0;
        if (d->pc_gw6_set) {
            memcpy(g6, d->pc_gw6, 16);
            has6 = 1;
        } else
            has6 = v6_slaac(d, 0, a6, g6);
        if (has6) {
            char gs[48];
            ip6_str(g6, gs, 0);
            int ll = g6[0] == 0xfe && (g6[1] & 0xc0) == 0x80;
            outf(s, "   Default Gateway . . . . . . . . . : %s%s\n", gs, ll ? "%12" : "");
            if (gw[0])
                outf(s, "                                       %s\n", gw);
        } else
            outf(s, "   Default Gateway . . . . . . . . . : %s\n", gw);
    }
    if (all && d->dhcp && d->dhcp_server) {
        char t1[64], t2[64], sv[16];
        struct tm tm;
        time_t got = d->lease_got, exp = d->lease_got + 86400;
        localtime_r(&got, &tm);
        strftime(t1, sizeof t1, "%A, %B %e, %Y %I:%M:%S %p", &tm);
        localtime_r(&exp, &tm);
        strftime(t2, sizeof t2, "%A, %B %e, %Y %I:%M:%S %p", &tm);
        ip_str(d->dhcp_server, sv);
        outf(s, "   Lease Obtained. . . . . . . . . . : %s\n   Lease Expires . . . . . . . . . . : %s\n", t1, t2);
        outf(s, "   DHCP Server . . . . . . . . . . . : %s\n", sv);
    }
    if (all) {
        char dn[16] = "";
        if (d->dhcp && d->dhcp_dns)
            ip_str(d->dhcp_dns, dn);
        outf(s, "   DNS Servers . . . . . . . . . . . : %s\n", dn[0] ? dn : d->pc_dns ? d->pc_dns : "");
        out(s, "   NetBIOS over Tcpip. . . . . . . . : Enabled\n");
    }
    out(s, "\n");
}

static void ping6(Session *s, const uint8_t a[16], int count)
{
    Device *d = s->dev;
    char as[48];
    ip6_str(a, as, 0);
    outf(s, "\nPinging %s with 32 bytes of data:\n", as);
    int recv = 0, fail = 0;
    uint8_t own[16];
    v6_ll(d, 0, own);
    for (int i = 0; i < count; i++) {
        int ifidx, has_nh;
        uint8_t nh[16];
        if (!if_link_up(d, 0) || (!v6_owns(d, a) && v6_lookup(d, a, &ifidx, nh, &has_nh) < 0)) {
            out(s, "PING: transmit failed. General failure. \n");
            fail++;
            continue;
        }
        PingResult r;
        net_ping6(d, a, &r);
        if (r.ok) {
            outf(s, "Reply from %s: time<1ms\n", as);
            recv++;
        } else if (r.unreachable) {
            char f[48];
            ip6_str(r.from6, f, 0);
            outf(s, "Reply from %s: Destination %s unreachable.\n", f, r.code6 == 3 ? "host" : "net");
            recv++;
        } else if (r.src_arp_fail) {
            uint8_t ad[4][16];
            int pl[4];
            char f[48];
            ip6_str(v6_addrs(d, 0, ad, pl, 4) ? ad[0] : own, f, 0);
            outf(s, "Reply from %s: Destination host unreachable.\n", f);
            recv++;
        } else
            out(s, "Request timed out.\n");
    }
    outf(s, "\nPing statistics for %s:\n", as);
    outf(s, "    Packets: Sent = %d, Received = %d, Lost = %d (%d%% loss),\n", count, recv, count - recv,
         (count - recv) * 100 / count);
    if (recv && !fail)
        out(s, "Approximate round trip times in milli-seconds:\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms\n");
}

static void ping(Session *s, const char *target, int count)
{
    Device *d = s->dev;
    uint8_t a6[16];
    if (strchr(target, ':') && ip6_parse(target, a6) == 0) {
        ping6(s, a6, count);
        return;
    }
    uint32_t ip, srv;
    int named = 0;
    if (ip_parse(target, &ip) < 0) {
        if (dns_resolve(d, target, &ip, &srv) != 0) {
            outf(s, "Ping request could not find host %s. Please check the name and try again.\n", target);
            return;
        }
        named = 1;
    }
    char ipb[16];
    ip_str(ip, ipb);
    if (named)
        outf(s, "\nPinging %s [%s] with 32 bytes of data:\n", target, ipb);
    else
        outf(s, "\nPinging %s with 32 bytes of data:\n", ipb);
    int recv = 0, fail = 0;
    char own[16];
    ip_str(d->ifs[0].ip, own);
    for (int i = 0; i < count; i++) {
        if (!d->ifs[0].ip_set || !if_link_up(d, 0)) {
            out(s, "PING: transmit failed. General failure. \n");
            fail++;
            continue;
        }
        int ifidx, code;
        uint32_t nh;
        if (route_lookup(d, ip, &ifidx, &nh, &code) < 0) {
            out(s, "PING: transmit failed. General failure. \n");
            fail++;
            continue;
        }
        PingResult r;
        net_ping(d, ip, 0, &r);
        if (r.ok) {
            outf(s, "Reply from %s: bytes=32 time<1ms TTL=%d\n", ipb, r.ttl);
            recv++;
        } else if (r.unreachable) {
            char f[16];
            ip_str(r.from, f);
            /* an access list's "administratively prohibited": Windows says net unreachable */
            outf(s, "Reply from %s: Destination %s unreachable.\n", f, r.admin ? "net" : "host");
            recv++;
        } else if (r.ttl_exceeded) {
            char f[16];
            ip_str(r.from, f);
            outf(s, "Reply from %s: TTL expired in transit.\n", f);
            recv++;
        } else if (r.src_arp_fail) {
            outf(s, "Reply from %s: Destination host unreachable.\n", own);
            recv++;
        } else {
            out(s, "Request timed out.\n");
        }
    }
    outf(s, "\nPing statistics for %s:\n", ipb);
    int sent = count;
    outf(s, "    Packets: Sent = %d, Received = %d, Lost = %d (%d%% loss),\n", sent, recv, sent - recv,
         (sent - recv) * 100 / sent);
    if (recv && !fail)
        out(s, "Approximate round trip times in milli-seconds:\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms\n");
}

static void tracert6(Session *s, const uint8_t a[16])
{
    char as[48];
    ip6_str(a, as, 0);
    outf(s, "\nTracing route to %s over a maximum of 30 hops\n\n", as);
    PingResult r;
    uint8_t hops[30][16];
    net_trace6(s->dev, a, &r, hops);
    for (int h = 0; h < r.hops && h < 30; h++) {
        if (!r.probes[h]) {
            outf(s, "%3d     *        *        *     Request timed out.\n", h + 1);
            continue;
        }
        char hs[48];
        ip6_str(hops[h], hs, 0);
        if (h == r.hops - 1 && r.unreachable)
            outf(s, "%3d  %s  reports: Destination %s unreachable.\n", h + 1, hs, r.code6 == 3 ? "host" : "net");
        else
            outf(s, "%3d    <1 ms    <1 ms    <1 ms  %s \n", h + 1, hs);
    }
    out(s, "\nTrace complete.\n");
}

static void tracert(Session *s, const char *target)
{
    Device *d = s->dev;
    uint8_t a6[16];
    if (strchr(target, ':') && ip6_parse(target, a6) == 0) {
        tracert6(s, a6);
        return;
    }
    uint32_t ip, srv;
    if (ip_parse(target, &ip) < 0 && dns_resolve(d, target, &ip, &srv) != 0) {
        outf(s, "Unable to resolve target system name %s.\n", target);
        return;
    }
    char ipb[16];
    ip_str(ip, ipb);
    if (!d->ifs[0].ip_set || !if_link_up(d, 0)) {
        out(s, "Unable to contact IP driver. General failure.\n");
        return;
    }
    outf(s, "\nTracing route to %s over a maximum of 30 hops\n\n", ipb);
    PingResult r;
    net_trace(d, ip, &r);
    for (int h = 0; h < 30; h++) {
        int last = h == r.hops - 1;
        Buf b = {0};
        buf_printf(&b, "%3d  ", h + 1);
        for (int p = 0; p < 3; p++)
            buf_adds(&b, h < r.hops && (r.probes[h] >> p & 1) ? "  <1 ms  " : "     *   ");
        if (h < r.hops && r.probes[h]) {
            char hb[16];
            ip_str(r.hop_ip[h], hb);
            if (last && r.unreachable)
                outf(s, "%3d  %s  reports: Destination host unreachable.\n", h + 1, hb);
            else
                outf(s, "%s %s \n", b.s, hb);
        } else {
            outf(s, "%s  Request timed out.\n", b.s);
        }
        buf_free(&b);
        if (last && (r.ok || r.unreachable))
            break;
    }
    out(s, "\nTrace complete.\n");
}

static void arp_a(Session *s)
{
    Device *d = s->dev;
    if (!d->ifs[0].ip_set || !d->narp) {
        out(s, "No ARP Entries Found.\n");
        return;
    }
    char ip[16];
    ip_str(d->ifs[0].ip, ip);
    outf(s, "\nInterface: %s --- 0x4\n  Internet Address      Physical Address      Type\n", ip);
    for (int i = 0; i < d->narp; i++) {
        char a[16], m[20];
        ip_str(d->arp[i].ip, a);
        dash_mac(d->arp[i].mac, m);
        for (char *p = m; *p; p++)
            *p = (char)tolower((unsigned char)*p);
        outf(s, "  %-21s %-21s %-10s\n", a, m, "dynamic");
    }
    uint32_t bc = d->ifs[0].ip | ~d->ifs[0].mask;
    ip_str(bc, ip);
    outf(s, "  %-21s %-21s %-10s\n", ip, "ff-ff-ff-ff-ff-ff", "static");
}

static void curl(Session *s, const char *url);

/* what a capture sees of a page fetched: HTTP in the clear, or TLS's hello and then sealed records */
static void web_wire(TcpConn *c, const char *host, int https, const char *server, int os)
{
    char req[300], rep[400];
    if (!https) {
        snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.%d.0\r\nAccept: */*\r\n\r\n",
                 host, os == OS_WINDOWS ? 4 : 5);
        char body[80];
        snprintf(body, sizeof body, "served by %s\n", server);
        snprintf(rep, sizeof rep, "HTTP/1.1 200 OK\r\nServer: netsim\r\nContent-Type: text/html\r\n"
                                  "Content-Length: %zu\r\n\r\n%s", strlen(body), body);
        net_tcp_send(c, 0, TH_PSH | TH_ACK, req, (int)strlen(req));
        net_tcp_send(c, 1, TH_PSH | TH_ACK, rep, (int)strlen(rep));
        net_tcp_send(c, 0, TH_ACK, NULL, 0);
        net_tcp_close(c);
        return;
    }
    /* a Client Hello: TLS 1.2 on the outside, the name it wants in the clear (SNI) */
    uint8_t h[400];
    uint32_t ipx;
    int named = ip_parse(host, &ipx) != 0;
    size_t nl = named ? strlen(host) : 0;
    if (nl > 200)
        nl = 200;
    int n = 0;
    h[n++] = 0x16, h[n++] = 3, h[n++] = 1, n += 2;          /* record: handshake */
    h[n++] = 1, n += 3;                                     /* client hello */
    h[n++] = 3, h[n++] = 3;
    for (int i = 0; i < 32; i++)
        h[n++] = (uint8_t)(i * 37 + 11);                    /* random */
    h[n++] = 0;                                             /* session id */
    h[n++] = 0, h[n++] = 2, h[n++] = 0x13, h[n++] = 0x01;   /* TLS_AES_128_GCM_SHA256 */
    h[n++] = 1, h[n++] = 0;                                 /* compression: none */
    int ext = n;
    n += 2;
    if (named) {
        h[n++] = 0, h[n++] = 0;                             /* server_name */
        h[n++] = (uint8_t)((nl + 5) >> 8), h[n++] = (uint8_t)(nl + 5);
        h[n++] = (uint8_t)((nl + 3) >> 8), h[n++] = (uint8_t)(nl + 3);
        h[n++] = 0;
        h[n++] = (uint8_t)(nl >> 8), h[n++] = (uint8_t)nl;
        memcpy(h + n, host, nl);
        n += (int)nl;
    }
    h[n++] = 0, h[n++] = 0x2b, h[n++] = 0, h[n++] = 3, h[n++] = 2, h[n++] = 3, h[n++] = 4;  /* supported: 1.3 */
    h[n++] = 0, h[n++] = 0x0a, h[n++] = 0, h[n++] = 4, h[n++] = 0, h[n++] = 2, h[n++] = 0, h[n++] = 0x1d; /* x25519 */
    h[n++] = 0, h[n++] = 0x33, h[n++] = 0, h[n++] = 38, h[n++] = 0, h[n++] = 36;            /* key_share */
    h[n++] = 0, h[n++] = 0x1d, h[n++] = 0, h[n++] = 32;
    for (int i = 0; i < 32; i++)
        h[n++] = (uint8_t)(i * 91 + 5);
    h[ext] = (uint8_t)((n - ext - 2) >> 8), h[ext + 1] = (uint8_t)(n - ext - 2);
    h[3] = (uint8_t)((n - 5) >> 8), h[4] = (uint8_t)(n - 5);
    h[6] = 0, h[7] = (uint8_t)((n - 9) >> 8), h[8] = (uint8_t)(n - 9);
    net_tcp_send(c, 0, TH_PSH | TH_ACK, h, n);
    /* Server Hello (TLS 1.3, its key share), Change Cipher Spec, then sealed records */
    uint8_t sh[200];
    int m = 0;
    sh[m++] = 0x16, sh[m++] = 3, sh[m++] = 3, m += 2;
    int hs = m;
    sh[m++] = 2, m += 3;
    sh[m++] = 3, sh[m++] = 3;
    for (int i = 0; i < 32; i++)
        sh[m++] = (uint8_t)(i * 53 + 17);
    sh[m++] = 0;
    sh[m++] = 0x13, sh[m++] = 0x01, sh[m++] = 0;
    sh[m++] = 0, sh[m++] = 46;                              /* extensions */
    sh[m++] = 0, sh[m++] = 0x2b, sh[m++] = 0, sh[m++] = 2, sh[m++] = 3, sh[m++] = 4;
    sh[m++] = 0, sh[m++] = 0x33, sh[m++] = 0, sh[m++] = 36, sh[m++] = 0, sh[m++] = 0x1d, sh[m++] = 0, sh[m++] = 32;
    for (int i = 0; i < 32; i++)
        sh[m++] = (uint8_t)(i * 29 + 3);
    sh[3] = (uint8_t)((m - 5) >> 8), sh[4] = (uint8_t)(m - 5);
    sh[hs + 1] = 0, sh[hs + 2] = (uint8_t)((m - hs - 4) >> 8), sh[hs + 3] = (uint8_t)(m - hs - 4);
    sh[m++] = 0x14, sh[m++] = 3, sh[m++] = 3, sh[m++] = 0, sh[m++] = 1, sh[m++] = 1;
    sh[m++] = 0x17, sh[m++] = 3, sh[m++] = 3, sh[m++] = 0, sh[m++] = 40;
    for (int i = 0; i < 40; i++)
        sh[m++] = (uint8_t)(i * 211 + 101);
    net_tcp_send(c, 1, TH_PSH | TH_ACK, sh, m);
    uint8_t ad[120];
    for (int i = 0; i < (int)sizeof ad; i++)
        ad[i] = (uint8_t)(i * 151 + 7);
    ad[0] = 0x17, ad[1] = 3, ad[2] = 3, ad[3] = 0, ad[4] = sizeof ad - 5;
    net_tcp_send(c, 0, TH_PSH | TH_ACK, ad, sizeof ad);     /* the request: sealed */
    net_tcp_send(c, 1, TH_PSH | TH_ACK, ad, sizeof ad);     /* the page: sealed */
    net_tcp_close(c);
}

int pc_curl_cmd(Session *s, const char *url)
{
    curl(s, url);
    return 0;
}

/* curl http://IP[:port]/ : a web server answers with a line saying who it is */
static void curl(Session *s, const char *url)
{
    if (!url) {
        out(s, "curl: try 'curl --help' for more information\n");
        return;
    }
    const char *h = url;
    int https = 0;
    if (!strncasecmp(h, "http://", 7))
        h += 7;
    else if (!strncasecmp(h, "https://", 8)) {
        h += 8;
        https = 1;
    }
    char host[64];
    size_t l = strcspn(h, ":/");
    snprintf(host, sizeof host, "%.*s", (int)l, h);
    int port = https ? 443 : 80;
    if (h[l] == ':')
        port = atoi(h + l + 1);
    uint32_t ip;
    uint32_t dsrv;
    if (ip_parse(host, &ip) < 0 && dns_resolve(s->dev, host, &ip, &dsrv) != 0) {
        outf(s, "curl: (6) Could not resolve host: %s\n", host);
        return;
    }
    if (!s->dev->ifs[0].ip_set || !if_link_up(s->dev, 0)) {
        outf(s, "curl: (7) Failed to connect to %s port %d after 0 ms: Couldn't connect to server\n", host, port);
        return;
    }
    PingResult r;
    int st = net_connect(s->dev, ip, P_TCP, port, &r);
    if (st == 0) {
        Device *who = NULL;
        for (int i = 0; i < LAB.ndev; i++)
            for (int k = 0; k < LAB.devs[i].nif; k++)
                if (LAB.devs[i].ifs[k].ip_set && LAB.devs[i].ifs[k].ip == (r.from ? r.from : ip))
                    who = &LAB.devs[i];
        outf(s, "served by %s\n", who ? who->name : host);
        if (cap_on())
            web_wire(&net_last_conn, host, https, who ? who->name : host, s->dev->os);
    } else if (st == 1 || st == 2)
        outf(s, "curl: (7) Failed to connect to %s port %d after %d ms: Couldn't connect to server\n", host, port,
             st == 1 ? 3 : 15);
    else
        outf(s, "curl: (28) Failed to connect to %s port %d after 21046 ms: Timed out\n", host, port);
}

/* telnet IP [port]: whether the connection opens (the session itself: a router's, in netsim console) */
static void tcp_open(Session *s, const char *host, int port)
{
    uint32_t ip;
    if (!host || ip_parse(host, &ip) < 0) {
        outf(s, "Connecting To %s...Could not open connection to the host, on port %d: Connect failed\n",
             host ? host : "", port);
        return;
    }
    outf(s, "Connecting To %s...", host);
    PingResult r;
    int st = net_connect(s->dev, ip, P_TCP, port, &r);
    if (st == 0)
        outf(s, "\n(netsim: connected to %s port %d; this PC's telnet does not go further: "
                "use a device's own console)\n", host, port);
    else
        outf(s, "Could not open connection to the host, on port %d: Connect failed\n", port);
}

/* netsh interface ipv4 set address name="Ethernet0" static IP MASK [GW] */
/* netsh interface ipv6 add|delete address "Ethernet0" ADDR[/LEN] ; add|delete route ::/0 "Ethernet0" GW */
static void netsh6(Session *s, char **t, int n)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[0];
    int add = -1, i = 0;
    for (; i < n; i++)
        if (!strcasecmp(t[i], "add") || !strcasecmp(t[i], "delete")) {
            add = !strcasecmp(t[i], "add");
            break;
        }
    if (add < 0 || i + 2 >= n) {
        out(s, "The syntax supplied for this command is not valid. Check help for the correct syntax.\n\n"
               "Usage: netsh interface ipv6 add address \"Ethernet0\" <IPv6 address>[/<length>]\n"
               "   or: netsh interface ipv6 add route ::/0 \"Ethernet0\" <gateway>\n\n");
        return;
    }
    if (!strcasecmp(t[i + 1], "address")) {
        const char *w = t[n - 1];
        uint8_t a[16];
        int plen = 64;
        if ((strchr(w, '/') ? ip6_prefix_parse(w, a, &plen) : ip6_parse(w, a)) < 0) {
            out(s, "The parameter is incorrect.\n\n");
            return;
        }
        int at = -1;
        for (int k = 0; k < f->nv6; k++)
            if (!memcmp(f->v6[k].a, a, 16))
                at = k;
        if (add) {
            if (at >= 0) {
                out(s, "The object already exists.\n\n");
                return;
            }
            if (f->nv6 < 4) {
                memcpy(f->v6[f->nv6].a, a, 16);
                f->v6[f->nv6].plen = plen;
                f->v6[f->nv6++].eui = 0;
            }
        } else if (at >= 0)
            f->v6[at] = f->v6[--f->nv6];
        else {
            out(s, "Element not found.\n\n");
            return;
        }
    } else if (!strcasecmp(t[i + 1], "route")) {
        uint8_t g[16];
        if (add && ip6_parse(t[n - 1], g) < 0) {
            out(s, "The parameter is incorrect.\n\n");
            return;
        }
        if (add) {
            memcpy(d->pc_gw6, g, 16);
            d->pc_gw6_set = 1;
        } else
            d->pc_gw6_set = 0;
    }
    free(d->nd);
    d->nd = NULL;
    d->nnd = 0;
    lab_changed();
    out(s, "Ok.\n\n");
}

static void netsh(Session *s, char **t, int n)
{
    Device *d = s->dev;
    int st = -1;
    for (int i = 0; i < n; i++) {
        if (!strcasecmp(t[i], "ipv6")) {
            netsh6(s, t, n);
            return;
        }
        /* netsh interface ipv4 set dnsservers "Ethernet0" static A.B.C.D */
        if (!strcasecmp(t[i], "dnsservers") || !strcasecmp(t[i], "dns") || !strcasecmp(t[i], "dnsserver")) {
            uint32_t a;
            if (ip_parse(t[n - 1], &a) < 0) {
                out(s, "The parameter is incorrect.\n\n");
                return;
            }
            free(d->pc_dns);
            d->pc_dns = xstrdup(t[n - 1]);
            lab_changed();
            out(s, "\n");
            return;
        }
    }
    for (int i = 0; i < n; i++) {
        if (!strcasecmp(t[i], "static"))
            st = i;
        if (!strcasecmp(t[i], "dhcp") || !strcasecmp(t[i], "source=dhcp")) {
            d->dhcp = 1;
            d->ifs[0].ip = d->ifs[0].mask = 0;
            d->ifs[0].ip_set = 0;
            d->default_gw = 0;
            uint32_t ip, mask, gw, dns, srv;
            if (dhcp_request(d, 0, &ip, &mask, &gw, &dns, &srv) == 0) {
                d->ifs[0].ip = ip;
                d->ifs[0].mask = mask;
                d->ifs[0].ip_set = 1;
                d->default_gw = gw;
                d->dhcp_server = srv;
                d->dhcp_dns = dns;
                d->lease_got = time(NULL);
            }
            lab_changed();
            out(s, "\n");
            return;
        }
    }
    if (st < 0 || st + 2 >= n) {
        out(s, "The syntax supplied for this command is not valid. Check help for the correct syntax.\n\n"
               "Usage: set address name=<string> source=static address=<IP address> mask=<IP mask> gateway=<IP address>\n"
               "   or: netsh interface ipv4 set address \"Ethernet0\" static <IP address> <mask> [<gateway>]\n\n");
        return;
    }
    uint32_t ip, mask, gw = 0;
    if (ip_parse(t[st + 1], &ip) < 0 || ip_parse(t[st + 2], &mask) < 0 || !mask_valid(mask) ||
        (st + 3 < n && ip_parse(t[st + 3], &gw) < 0)) {
        out(s, "The parameter is incorrect.\n\n");
        return;
    }
    d->ifs[0].ip = ip;
    d->ifs[0].mask = mask;
    d->ifs[0].ip_set = 1;
    d->default_gw = gw;
    d->dhcp = 0;
    d->narp = 0;
    lab_changed();
    out(s, "\n");
}

void pc_run_line(Session *s, const char *line)
{
    char copy[512];
    snprintf(copy, sizeof copy, "%s", line);
    char *t[32];
    int n = 0;
    char *save;
    for (char *w = strtok_r(copy, " \t", &save); w && n < 32; w = strtok_r(NULL, " \t", &save))
        t[n++] = w;
    if (!n) {
        if (s->dev->os != OS_WINDOWS)
            cap_pc_flush(s);    /* Enter: whatever a background capture printed meanwhile */
        return;
    }
    if (pc_remote(s, t, n))
        return;
    if (s->dev->os != OS_WINDOWS) {
        pc_unix_run(s, t, n);
        cap_pc_flush(s);
        return;
    }
    if (!strcasecmp(t[0], "ipconfig")) {
        if (n > 1 && !strcasecmp(t[1], "/all"))
            ipconfig(s, 1);
        else if (n > 1 && !strcasecmp(t[1], "/renew"))
            pc_dhcp_renew(s);
        else if (n > 1 && !strcasecmp(t[1], "/release"))
            pc_dhcp_release(s);
        else
            ipconfig(s, 0);
    } else if (!strcasecmp(t[0], "ping")) {
        int count = 4;
        const char *target = NULL;
        for (int i = 1; i < n; i++) {
            if (!strcasecmp(t[i], "-n") && i + 1 < n)
                count = atoi(t[++i]);
            else if (!strcasecmp(t[i], "-t"))
                count = 4;
            else if (!strcmp(t[i], "-6") || !strcmp(t[i], "-4"))
                ;
            else
                target = t[i];
        }
        if (!target) {
            out(s, "\nUsage: ping [-t] [-n count] target_name\n\n");
            return;
        }
        ping(s, target, count < 1 ? 1 : count > 100 ? 100 : count);
    } else if (!strcasecmp(t[0], "tracert")) {
        if (n < 2)
            out(s, "\nUsage: tracert target_name\n\n");
        else
            tracert(s, t[n - 1]);
    } else if (!strcasecmp(t[0], "arp")) {
        if (n > 1 && (!strcasecmp(t[1], "-a") || !strcasecmp(t[1], "-g")))
            arp_a(s);
        else if (n > 1 && !strcasecmp(t[1], "-d")) {
            s->dev->narp = 0;
        } else
            out(s, "\nDisplays and modifies the IP-to-Physical address translation tables used by\n"
                   "address resolution protocol (ARP).\n\nARP -a [inet_addr]\nARP -d inet_addr\n\n");
    } else if (!strcasecmp(t[0], "curl") || !strcasecmp(t[0], "curl.exe")) {
        curl(s, n > 1 ? t[n - 1] : NULL);
    } else if (!strcasecmp(t[0], "telnet")) {
        tcp_open(s, n > 1 ? t[1] : NULL, n > 2 ? atoi(t[2]) : 23);
    } else if (!strcasecmp(t[0], "nslookup")) {
        pc_nslookup(s, n, t);
    } else if (!strcasecmp(t[0], "dir")) {
        pc_dir(s);
    } else if (!strcasecmp(t[0], "scp") || !strcasecmp(t[0], "scp.exe")) {
        pc_scp(s, t, n);
    } else if (!strcasecmp(t[0], "type") || !strcasecmp(t[0], "more")) {
        if (n > 1 && !strcasecmp(t[1], "syslog.txt"))
            pc_type_syslog(s);
        else if (n > 1 && pc_type_file(s, t[1]))
            ;
        else
            out(s, "The system cannot find the file specified.\n");
    } else if (!strcasecmp(t[0], "snmpget") || !strcasecmp(t[0], "snmpwalk") || !strcasecmp(t[0], "snmpset")) {
        pc_snmp(s, t, n);
    } else if (!strcasecmp(t[0], "netsh")) {
        netsh(s, t, n);
    } else if (!strcasecmp(t[0], "hostname")) {
        outf(s, "%s\n", s->dev->name);
    } else if (!strcasecmp(t[0], "cls")) {
        sess_out(s, "\033[H\033[2J");
    } else if (!strcasecmp(t[0], "exit")) {
        if (!s->script)
            s->closing = 1;
    } else if (!strcasecmp(t[0], "help")) {
        out(s, "ARP            Displays and modifies the IP-to-Physical address translation tables.\n"
               "CLS            Clears the screen.\n"
               "EXIT           Quits the command prompt.\n"
               "HOSTNAME       Prints the name of this computer.\n"
               "IPCONFIG       Displays the IP configuration (/all for more).\n"
               "NETSH          Sets the address: netsh interface ipv4 set address \"Ethernet0\" static IP MASK [GATEWAY]\n"
               "PING           Sends echo requests (-n count).\n"
               "TRACERT        Traces the route to a host.\n");
    } else {
        outf(s, "'%s' is not recognized as an internal or external command,\noperable program or batch file.\n", t[0]);
    }
    out(s, "\n");
}
