/*
 * IPv6 commands: ipv6 unicast-routing, interface addresses (global,
 * EUI-64, link-local, autoconfig, enable), ipv6 route; ping and traceroute
 * to IPv6 addresses; show ipv6 interface [brief], route, neighbors; and
 * their lines in the running-config.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int targets(Session *s, int *l)
{
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        return s->nrange;
    }
    l[0] = s->cur_if;
    return 1;
}

static int is_ll(const uint8_t *a)
{
    return a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
}

static void prefix_of(const uint8_t *a, int plen, uint8_t *out)
{
    memset(out, 0, 16);
    memcpy(out, a, (size_t)(plen / 8));
    if (plen % 8)
        out[plen / 8] = a[plen / 8] & (uint8_t)(0xff << (8 - plen % 8));
}

/* --- configuration ------------------------------------------------------------------------------ */

int c_v6_routing(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    s->dev->v6_routing = !neg;
    changed(s);
    lab_changed();
    return 0;
}

/* ipv6 address X/len [eui-64] | X link-local | autoconfig ; ipv6 enable ; no ipv6 address [X] */
int c_v6_address(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = targets(s, l);
    Device *d = s->dev;
    for (int k = 0; k < nl; k++) {
        Iface *f = &d->ifs[l[k]];
        if (!strcmp(v[1], "enable")) {
            f->v6_enable = !neg;
            continue;
        }
        if (n == 2) {               /* no ipv6 address: all of them */
            f->nv6 = 0;
            f->v6_ll_set = 0;
            f->v6_auto = 0;
            continue;
        }
        if (!strcmp(v[2], "autoconfig")) {
            f->v6_auto = !neg;
            continue;
        }
        if (n >= 4 && !strcmp(v[3], "link-local")) {
            uint8_t a[16];
            ip6_parse(v[2], a);
            if (neg) {
                if (f->v6_ll_set && !memcmp(f->v6_ll, a, 16))
                    f->v6_ll_set = 0;
                continue;
            }
            if (!is_ll(a)) {
                out(s, "% Invalid link-local address\n");
                return 0;
            }
            memcpy(f->v6_ll, a, 16);
            f->v6_ll_set = 1;
            continue;
        }
        uint8_t a[16];
        int plen;
        if (ip6_prefix_parse(v[2], a, &plen) < 0)
            return 0;
        int eui = n >= 4 && !strcmp(v[3], "eui-64");
        if (eui && plen > 64) {
            out(s, "% Prefix length must be 64 or less for an EUI-64 address\n");
            return 0;
        }
        uint8_t key[16];
        if (eui)
            prefix_of(a, plen, key);
        else
            memcpy(key, a, 16);
        int at = -1;
        for (int q = 0; q < f->nv6; q++)
            if (!memcmp(f->v6[q].a, key, 16) && f->v6[q].eui == eui)
                at = q;
        if (neg) {
            if (at >= 0)
                f->v6[at] = f->v6[--f->nv6];
            continue;
        }
        if (is_ll(a) || a[0] == 0xff) {
            out(s, "% Invalid address\n");
            return 0;
        }
        /* the same prefix on another interface */
        uint8_t px[16];
        prefix_of(a, plen, px);
        for (int i = 0; i < d->nif; i++) {
            if (i == l[k] || !d->ifs[i].exists)
                continue;
            for (int q = 0; q < d->ifs[i].nv6; q++) {
                uint8_t py[16];
                prefix_of(d->ifs[i].v6[q].a, d->ifs[i].v6[q].plen, py);
                if (d->ifs[i].v6[q].plen == plen && !memcmp(px, py, 16)) {
                    char ps[48];
                    ip6_str(px, ps, 1);
                    outf(s, "%% %s/%d is overlapping with %s/%d on %s\n", ps, plen, ps, plen, d->ifs[i].name);
                    return 0;
                }
            }
        }
        if (at >= 0) {
            f->v6[at].plen = plen;
            continue;
        }
        if (f->nv6 >= 4) {
            out(s, "% netsim keeps four IPv6 addresses per interface\n");
            return 0;
        }
        memcpy(f->v6[f->nv6].a, key, 16);
        f->v6[f->nv6].plen = plen;
        f->v6[f->nv6].eui = eui;
        f->nv6++;
    }
    changed(s);
    lab_changed();
    return 0;
}

/*
 * ipv6 route PREFIX/LEN NEXTHOP [AD]
 * ipv6 route PREFIX/LEN IF [NEXTHOP] [AD]
 */
int c_v6_route(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    Route6 r = { .ifidx = -1, .ad = 1 };
    if (ip6_prefix_parse(v[2], r.net, &r.plen) < 0)
        return 0;
    uint8_t px[16];
    prefix_of(r.net, r.plen, px);
    memcpy(r.net, px, 16);
    int i = 3;
    if (i < n && ip6_parse(v[i], r.nh) == 0) {
        r.has_nh = 1;
        i++;
    } else if (i < n) {
        r.ifidx = if_find(d, v[i]);
        if (r.ifidx < 0)
            return 0;
        i++;
        if (i < n && ip6_parse(v[i], r.nh) == 0) {
            r.has_nh = 1;
            i++;
        }
    }
    if (i < n)
        r.ad = atoi(v[i]);
    if (r.has_nh && r.ifidx < 0 && is_ll(r.nh)) {
        out(s, "% Interface has to be specified for a link-local nexthop\n");
        return 0;
    }
    int at = -1;
    for (int k = 0; k < d->nr6; k++) {
        Route6 *o = &d->r6[k];
        if (o->plen == r.plen && !memcmp(o->net, r.net, 16) && o->ifidx == r.ifidx && o->has_nh == r.has_nh &&
            (!r.has_nh || !memcmp(o->nh, r.nh, 16)))
            at = k;
    }
    if (neg) {
        if (at >= 0)
            d->r6[at] = d->r6[--d->nr6];
    } else if (at >= 0) {
        d->r6[at].ad = r.ad;
    } else if (d->nr6 < 32) {
        d->r6[d->nr6++] = r;
    } else {
        out(s, "% netsim keeps 32 IPv6 static routes\n");
        return 0;
    }
    changed(s);
    lab_changed();
    return 0;
}

/* --- the running-config ----------------------------------------------------------------------------- */

void v6_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    char a[48];
    if (f->v6_ll_set) {
        ip6_str(f->v6_ll, a, 1);
        buf_printf(b, " ipv6 address %s link-local\n", a);
    }
    if (f->v6_auto)
        buf_adds(b, " ipv6 address autoconfig\n");
    for (int k = 0; k < f->nv6; k++) {
        ip6_str(f->v6[k].a, a, 1);
        buf_printf(b, " ipv6 address %s/%d%s\n", a, f->v6[k].plen, f->v6[k].eui ? " eui-64" : "");
    }
    if (f->v6_enable)
        buf_adds(b, " ipv6 enable\n");
    if (f->ra_pref)
        buf_printf(b, " ipv6 nd router-preference %s\n", f->ra_pref > 0 ? "High" : "Low");
}

void v6_route_text(Buf *b, const Device *d)
{
    for (int k = 0; k < d->nr6; k++) {
        const Route6 *r = &d->r6[k];
        char a[48], h[48];
        ip6_str(r->net, a, 1);
        buf_printf(b, "ipv6 route %s/%d", a, r->plen);
        if (r->ifidx >= 0)
            buf_printf(b, " %s", d->ifs[r->ifidx].name);
        if (r->has_nh) {
            ip6_str(r->nh, h, 1);
            buf_printf(b, " %s", h);
        }
        if (r->ad != 1)
            buf_printf(b, " %d", r->ad);
        buf_adds(b, "\n");
    }
}

/* --- ping and traceroute --------------------------------------------------------------------------- */

int ping6_common(Session *s, const char *dst, int repeat)
{
    uint8_t a[16];
    if (ip6_parse(dst, a) < 0) {
        out(s, "% Unrecognized host or address, or protocol not running.\n\n");
        return 0;
    }
    char as[48];
    ip6_str(a, as, 1);
    Device *d = s->dev;
    int ifidx, has_nh;
    uint8_t nh[16];
    if (!v6_owns(d, a) && v6_lookup(d, a, &ifidx, nh, &has_nh) < 0) {
        out(s, "Type escape sequence to abort.\n");
        outf(s, "Sending %d, 100-byte ICMP Echos to %s, timeout is 2 seconds:\n", repeat, as);
        out(s, "% No valid route for destination\nSuccess rate is 0 percent (0/1)\n");
        return 0;
    }
    out(s, "Type escape sequence to abort.\n");
    outf(s, "Sending %d, 100-byte ICMP Echos to %s, timeout is 2 seconds:\n", repeat, as);
    int ok = 0;
    Buf marks = {0};
    for (int i = 0; i < repeat; i++) {
        PingResult r;
        net_ping6(d, a, &r);
        if (r.ok) {
            buf_adds(&marks, "!");
            ok++;
        } else if (r.unreachable)
            buf_adds(&marks, "U");
        else
            buf_adds(&marks, ".");
        if ((i + 1) % 70 == 0)
            buf_adds(&marks, "\n");
    }
    outf(s, "%s\n", marks.s ? marks.s : "");
    buf_free(&marks);
    if (ok)
        outf(s, "Success rate is %d percent (%d/%d), round-trip min/avg/max = 0/1/%d ms\n", ok * 100 / repeat, ok,
             repeat, 1 + rand() % 4);
    else
        outf(s, "Success rate is 0 percent (0/%d)\n", repeat);
    return 0;
}

int c_ping6(Session *s, char **v, int n, int neg)
{
    (void)neg;
    return ping6_common(s, v[n - 1], 5);
}

int c_trace6(Session *s, char **v, int n, int neg)
{
    (void)neg;
    uint8_t a[16];
    if (ip6_parse(v[n - 1], a) < 0) {
        out(s, "% Unrecognized host or address, or protocol not running.\n\n");
        return 0;
    }
    char as[48];
    ip6_str(a, as, 1);
    out(s, "Type escape sequence to abort.\n");
    outf(s, "Tracing the route to %s\n\n", as);
    PingResult r;
    uint8_t hops[30][16];
    net_trace6(s->dev, a, &r, hops);
    for (int h = 0; h < r.hops && h < 30; h++) {
        if (!r.probes[h]) {
            outf(s, "%3d  *  *  * \n", h + 1);
            continue;
        }
        char hs[48];
        ip6_str(hops[h], hs, 1);
        if (h == r.hops - 1 && r.unreachable)
            outf(s, "%3d %s !N  !N  !N \n", h + 1, hs);
        else
            outf(s, "%3d %s 0 msec 1 msec 0 msec\n", h + 1, hs);
    }
    return 0;
}

/* --- shows ---------------------------------------------------------------------------------------- */

static const char *if_st(const Device *d, int i)
{
    if (d->ifs[i].shutdown)
        return "administratively down";
    return if_link_up(d, i) ? "up" : "down";
}

int sh_v6_int_brief(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    for (int i = 0; i < d->nif; i++) {
        const Iface *f = &d->ifs[i];
        if (!f->exists || f->kind == IF_NIC)
            continue;
        char st[64];
        snprintf(st, sizeof st, "[%s/%s]", if_st(d, i), if_up(d, i) ? "up" : "down");
        outf(s, "%-23s%s\n", f->name, st);
        if (!v6_on(f)) {
            out(s, "    unassigned\n");
            continue;
        }
        uint8_t ll[16], ad[4][16];
        int pl[4];
        char a[48];
        v6_ll(d, i, ll);
        ip6_str(ll, a, 1);
        outf(s, "    %s\n", a);
        int na = v6_addrs(d, i, ad, pl, 4);
        for (int k = 0; k < na; k++) {
            ip6_str(ad[k], a, 1);
            outf(s, "    %s\n", a);
        }
    }
    return 0;
}

static void solicited(const uint8_t *a, uint8_t *g)
{
    static const uint8_t base[13] = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff };
    memcpy(g, base, 13);
    memcpy(g + 13, a + 13, 3);
}

static void show_v6_if(Session *s, int i)
{
    Device *d = s->dev;
    const Iface *f = &d->ifs[i];
    if (!f->exists || !v6_on(f))
        return;
    outf(s, "%s is %s, line protocol is %s\n", f->name, if_st(d, i), if_up(d, i) ? "up" : "down");
    uint8_t ll[16], ad[4][16];
    int pl[4];
    char a[48], p[48];
    v6_ll(d, i, ll);
    ip6_str(ll, a, 1);
    outf(s, "  IPv6 is %s, link-local address is %s \n", if_up(d, i) ? "enabled" : "tentative", a);
    out(s, "  No Virtual link-local address(es):\n");
    int na = v6_addrs(d, i, ad, pl, 4);
    if (na) {
        out(s, "  Global unicast address(es):\n");
        int slaac_from = f->nv6;
        for (int k = 0; k < na; k++) {
            uint8_t px[16];
            prefix_of(ad[k], pl[k], px);
            ip6_str(ad[k], a, 1);
            ip6_str(px, p, 1);
            int eui = k < f->nv6 && f->v6[k].eui;
            outf(s, "    %s, subnet is %s/%d %s\n", a, p, pl[k], eui ? "[EUI]" : k >= slaac_from ? "[EUI/CAL/PRE]" : "");
        }
    } else
        out(s, "  No global unicast address is configured\n");
    out(s, "  Joined group address(es):\n    FF02::1\n");
    if (d->v6_routing)
        out(s, "    FF02::2\n");
    uint8_t seen[5][16];
    int ns = 0;
    uint8_t g[16];
    solicited(ll, g);
    memcpy(seen[ns++], g, 16);
    for (int k = 0; k < na; k++) {
        solicited(ad[k], g);
        int dup = 0;
        for (int q = 0; q < ns; q++)
            dup |= !memcmp(seen[q], g, 16);
        if (!dup)
            memcpy(seen[ns++], g, 16);
    }
    for (int q = 0; q < ns; q++) {
        ip6_str(seen[q], a, 1);
        outf(s, "    %s\n", a);
    }
    out(s, "  MTU is 1500 bytes\n"
           "  ICMP error messages limited to one every 100 milliseconds\n"
           "  ICMP redirects are enabled\n"
           "  ICMP unreachables are sent\n"
           "  ND DAD is enabled, number of DAD attempts: 1\n"
           "  ND reachable time is 30000 milliseconds (using 30000)\n");
    if (d->v6_routing)
        out(s, "  ND advertised reachable time is 0 (unspecified)\n"
               "  ND advertised retransmit interval is 0 (unspecified)\n"
               "  ND router advertisements are sent every 200 seconds\n"
               "  ND router advertisements live for 1800 seconds\n"
               "  ND advertised default router preference is Medium\n");
    out(s, "  Hosts use stateless autoconfig for addresses.\n");
}

int sh_v6_int(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (n == 4) {
        int i = if_find(d, v[3]);
        if (i >= 0)
            show_v6_if(s, i);
        return 0;
    }
    for (int i = 0; i < d->nif; i++)
        show_v6_if(s, i);
    return 0;
}

typedef struct {
    Route6 r;
    char code;
} Row;

static int row_cmp(const void *x, const void *y)
{
    const Row *a = x, *b = y;
    int c = memcmp(a->r.net, b->r.net, 16);
    if (c)
        return c;
    return a->r.plen - b->r.plen;
}

int sh_v6_route(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    char only = 0;
    if (n == 4)
        only = !strcmp(v[3], "static") ? 'S' : !strcmp(v[3], "connected") ? 'C' : !strcmp(v[3], "local") ? 'L'
               : !strcmp(v[3], "ospf") ? 'O' : 0;
    Route6 t[96];
    char code[96];
    int nt = v6_rib(d, t, code, 95);
    Row rows[97];
    int nr = 0;
    for (int k = 0; k < nt; k++)
        rows[nr++] = (Row){ t[k], code[k] };
    if (d->type == DEV_ROUTER) {
        Row m = { { .plen = 8, .ifidx = -2 }, 'L' };
        m.r.net[0] = 0xff;
        rows[nr++] = m;
    }
    qsort(rows, (size_t)nr, sizeof *rows, row_cmp);
    int shown = 0;
    for (int k = 0; k < nr; k++)
        shown += !only || rows[k].code == only;
    outf(s, "IPv6 Routing Table - default - %d entries\n", shown);
    out(s, "Codes: C - Connected, L - Local, S - Static, U - Per-user Static route\n"
           "       B - BGP, R - RIP, H - NHRP, I1 - ISIS L1\n"
           "       I2 - ISIS L2, IA - ISIS interarea, IS - ISIS summary, D - EIGRP\n"
           "       EX - EIGRP external, ND - ND Default, NDp - ND Prefix, DCE - Destination\n"
           "       NDr - Redirect, O - OSPF Intra, OI - OSPF Inter, OE1 - OSPF ext 1\n"
           "       OE2 - OSPF ext 2, ON1 - OSPF NSSA ext 1, ON2 - OSPF NSSA ext 2\n"
           "       a - Application\n");
    for (int k = 0; k < nr; k++) {
        const Route6 *r = &rows[k].r;
        if (only && rows[k].code != only)
            continue;
        char a[48], h[48];
        ip6_str(r->net, a, 1);
        char cd[4] = { rows[k].code, rows[k].code == 'O' && r->inter ? 'I' : 0, 0 };
        outf(s, "%-4s%s/%d [%d/%d]\n", cd, a, r->plen, rows[k].code == 'S' || rows[k].code == 'O' ? r->ad : 0,
             rows[k].code == 'O' ? r->metric : 0);
        if (r->ifidx == -2)
            out(s, "     via Null0, receive\n");
        else if (rows[k].code == 'C')
            outf(s, "     via %s, directly connected\n", d->ifs[r->ifidx].name);
        else if (rows[k].code == 'L')
            outf(s, "     via %s, receive\n", d->ifs[r->ifidx].name);
        else {
            if (r->has_nh)
                ip6_str(r->nh, h, 1);
            if (r->ifidx >= 0 && r->has_nh)
                outf(s, "     via %s, %s\n", h, d->ifs[r->ifidx].name);
            else if (r->ifidx >= 0)
                outf(s, "     via %s, directly connected\n", d->ifs[r->ifidx].name);
            else
                outf(s, "     via %s\n", h);
        }
    }
    return 0;
}

int sh_v6_neighbors(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "IPv6 Address                              Age Link-layer Addr State Interface\n");
    time_t now = time(NULL);
    for (int k = 0; k < d->nnd; k++) {
        char a[48], m[16];
        ip6_str(d->nd[k].a, a, 1);
        const uint8_t *x = d->nd[k].mac;
        snprintf(m, sizeof m, "%02x%02x.%02x%02x.%02x%02x", x[0], x[1], x[2], x[3], x[4], x[5]);
        outf(s, "%-40s%5ld %-15s %-5s %s\n", a, (long)(now - d->nd[k].when) / 60, m, "REACH",
             d->ifs[d->nd[k].ifidx].shortname);
    }
    return 0;
}
