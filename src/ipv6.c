/*
 * IPv6: addresses as typed and as shown (RFC 4291 and RFC 5952), the
 * interface's link-local and global addresses (EUI-64, SLAAC from a
 * router's RAs), the routing table (connected, local, static) and lookups.
 * Forwarding itself is in net.c, beside IPv4's.
 */
#define _POSIX_C_SOURCE 200809L
#include "netsim.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- text --------------------------------------------------------------------------------------- */

int ip6_parse(const char *s, uint8_t a[16])
{
    uint16_t g[8] = { 0 };
    int n = 0, gap = -1;
    const char *p = s;
    if (!*p)
        return -1;
    if (p[0] == ':') {
        if (p[1] != ':')
            return -1;
        gap = 0;
        p += 2;
        if (!*p)
            goto done;
    }
    for (;;) {
        /* an embedded IPv4 address at the end */
        const char *dot = strchr(p, '.');
        const char *col = strchr(p, ':');
        if (dot && (!col || dot < col)) {
            uint32_t v4;
            if (n > 6 || ip_parse(p, &v4) < 0)
                return -1;
            g[n++] = (uint16_t)(v4 >> 16);
            g[n++] = (uint16_t)v4;
            break;
        }
        int k = 0;
        unsigned v = 0;
        while (isxdigit((unsigned char)p[k]) && k < 5) {
            v = v * 16 + (unsigned)(isdigit((unsigned char)p[k]) ? p[k] - '0' : tolower((unsigned char)p[k]) - 'a' + 10);
            k++;
        }
        if (k == 0 || k > 4 || n >= 8)
            return -1;
        g[n++] = (uint16_t)v;
        p += k;
        if (!*p)
            break;
        if (*p != ':')
            return -1;
        p++;
        if (*p == ':') {
            if (gap >= 0)
                return -1;
            gap = n;
            p++;
            if (!*p)
                break;
        }
    }
done:
    if (gap >= 0) {
        if (n > 7)
            return -1;
        int move = n - gap;
        memmove(g + 8 - move, g + gap, (size_t)move * sizeof *g);
        for (int k = gap; k < 8 - move; k++)
            g[k] = 0;
    } else if (n != 8)
        return -1;
    for (int k = 0; k < 8; k++) {
        a[2 * k] = (uint8_t)(g[k] >> 8);
        a[2 * k + 1] = (uint8_t)g[k];
    }
    return 0;
}

int ip6_prefix_parse(const char *s, uint8_t a[16], int *plen)
{
    const char *sl = strchr(s, '/');
    if (!sl)
        return -1;
    char buf[64];
    snprintf(buf, sizeof buf, "%.*s", (int)(sl - s), s);
    char *end;
    long l = strtol(sl + 1, &end, 10);
    if (!sl[1] || *end || l < 0 || l > 128)
        return -1;
    *plen = (int)l;
    return ip6_parse(buf, a);
}

/* RFC 5952: the longest run of two or more zero groups becomes ::; IOS in capitals */
void ip6_str(const uint8_t a[16], char *out, int upper)
{
    unsigned g[8];
    for (int k = 0; k < 8; k++)
        g[k] = (unsigned)a[2 * k] << 8 | a[2 * k + 1];
    int bs = -1, bl = 0;
    for (int k = 0; k < 8;) {
        if (g[k]) {
            k++;
            continue;
        }
        int s = k;
        while (k < 8 && !g[k])
            k++;
        if (k - s > bl && k - s >= 2) {
            bs = s;
            bl = k - s;
        }
    }
    char *o = out;
    for (int k = 0; k < 8; k++) {
        if (k == bs) {
            o += sprintf(o, "::");
            k += bl - 1;
            continue;
        }
        if (k && k != bs + bl)
            *o++ = ':';
        o += sprintf(o, upper ? "%X" : "%x", g[k]);
    }
    *o = '\0';
}

/* --- an interface's addresses ------------------------------------------------------------------- */

int v6_on(const Iface *f)
{
    return f->nv6 || f->v6_enable || f->v6_auto || f->v6_ll_set;
}

static void eui64(const uint8_t mac[6], uint8_t id[8])
{
    id[0] = mac[0] ^ 0x02;
    id[1] = mac[1];
    id[2] = mac[2];
    id[3] = 0xff;
    id[4] = 0xfe;
    id[5] = mac[3];
    id[6] = mac[4];
    id[7] = mac[5];
}

void v6_ll(const Device *d, int i, uint8_t out[16])
{
    const Iface *f = &d->ifs[i];
    if (f->v6_ll_set) {
        memcpy(out, f->v6_ll, 16);
        return;
    }
    memset(out, 0, 16);
    out[0] = 0xfe;
    out[1] = 0x80;
    /* a subinterface has its parent's MAC */
    eui64(f->kind == IF_SUB ? d->ifs[f->parent].mac : f->mac, out + 8);
}

static int prefix_eq(const uint8_t *a, const uint8_t *b, int plen)
{
    int bytes = plen / 8, bits = plen % 8;
    if (memcmp(a, b, (size_t)bytes))
        return 0;
    if (!bits)
        return 1;
    uint8_t m = (uint8_t)(0xff << (8 - bits));
    return (a[bytes] & m) == (b[bytes] & m);
}

static void prefix_of(const uint8_t *a, int plen, uint8_t *out)
{
    memset(out, 0, 16);
    memcpy(out, a, (size_t)(plen / 8));
    if (plen % 8)
        out[plen / 8] = a[plen / 8] & (uint8_t)(0xff << (8 - plen % 8));
}

/*
 * SLAAC: a router on the segment that forwards IPv6 advertises its /64
 * prefixes; the host takes the first, with its EUI-64 ID (netsim's PCs use
 * EUI-64, not Windows' random IDs, so the address can be worked out), and
 * the router's link-local address as its gateway.
 */
/* a switch between the host and the router drops the router's RAs where they come in */
static int ra_blocked(const Device *d, int i, int rdev, int rif)
{
    int sw[16], cp[16], sp[16], vl[16];
    int n = l2_hops((Device *)d, i, rdev, rif, sw, cp, sp, vl, 16);
    for (int k = 0; k < n; k++)
        if (sp[k] >= 0 && raguard_drops(&LAB.devs[sw[k]], sp[k]))
            return 1;
    return 0;
}

int v6_slaac(const Device *d, int i, uint8_t addr[16], uint8_t gw[16])
{
    const Iface *f = &d->ifs[i];
    if (d->type != DEV_PC && !f->v6_auto)
        return 0;
    if (!if_up(d, i))
        return 0;
    int pd[64], pi[64];
    int np = segment_peers((Device *)d, i, pd, pi, 64);
    int best = -2, got = 0;
    for (int k = 0; k < np; k++) {
        const Device *r = &LAB.devs[pd[k]];
        if (r->type != DEV_ROUTER || !r->v6_routing || !if_up(r, pi[k]))
            continue;
        const Iface *x = &r->ifs[pi[k]];
        if (x->ra_pref <= best)
            continue;           /* the host takes the most preferred router */
        if (ra_blocked(d, i, pd[k], pi[k]))
            continue;
        for (int a = 0; a < x->nv6; a++) {
            if (x->v6[a].plen != 64)
                continue;
            prefix_of(x->v6[a].a, 64, addr);
            eui64(f->mac, addr + 8);
            v6_ll(r, pi[k], gw);
            best = x->ra_pref;
            got = 1;
            break;
        }
    }
    return got;
}

int v6_addrs(const Device *d, int i, uint8_t out[][16], int *plen, int max)
{
    const Iface *f = &d->ifs[i];
    int n = 0;
    for (int k = 0; k < f->nv6 && n < max; k++) {
        memcpy(out[n], f->v6[k].a, 16);
        if (f->v6[k].eui)
            eui64(f->kind == IF_SUB ? d->ifs[f->parent].mac : f->mac, out[n] + 8);
        plen[n++] = f->v6[k].plen;
    }
    uint8_t a[16], gw[16];
    if (n < max && v6_slaac(d, i, a, gw)) {
        memcpy(out[n], a, 16);
        plen[n++] = 64;
    }
    return n;
}

static int if_v6_active(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    return f->exists && (d->type == DEV_PC || v6_on(f)) && if_up(d, i);
}

int v6_owns(const Device *d, const uint8_t a[16])
{
    for (int i = 0; i < d->nif; i++) {
        if (!if_v6_active(d, i))
            continue;
        uint8_t ll[16];
        v6_ll(d, i, ll);
        if (!memcmp(ll, a, 16))
            return 1;
        uint8_t ad[4][16];
        int pl[4];
        int n = v6_addrs(d, i, ad, pl, 4);
        for (int k = 0; k < n; k++)
            if (!memcmp(ad[k], a, 16))
                return 1;
    }
    return 0;
}

/* --- the routing table -------------------------------------------------------------------------- */

static int is_ll(const uint8_t *a)
{
    return a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
}

/* where a static route's next hop is: a connected prefix's interface, or the route's own */
static int static6_exit(const Device *d, const Route6 *r, const Route6 *t, int n, int depth)
{
    if (r->ifidx >= 0)
        return if_v6_active(d, r->ifidx) ? r->ifidx : -1;
    if (!r->has_nh || is_ll(r->nh) || depth > 4)
        return -1;
    int best = -1, bl = -1;
    for (int k = 0; k < n; k++)
        if (t[k].plen > bl && t[k].plen < 128 && prefix_eq(t[k].net, r->nh, t[k].plen)) {
            best = t[k].ifidx;
            bl = t[k].plen;
        }
    if (best >= 0)
        return best;
    for (int k = 0; k < d->nr6; k++) {
        const Route6 *o = &d->r6[k];
        if (o != r && o->plen < 128 && prefix_eq(o->net, r->nh, o->plen)) {
            int e = static6_exit(d, o, t, n, depth + 1);
            if (e >= 0)
                return e;
        }
    }
    return -1;
}

int v6_rib(const Device *d, Route6 *out, char *code, int max)
{
    int n = 0;
    for (int i = 0; i < d->nif; i++) {
        if (!if_v6_active(d, i))
            continue;
        uint8_t ad[4][16];
        int pl[4];
        int na = v6_addrs(d, i, ad, pl, 4);
        for (int k = 0; k < na && n + 2 <= max; k++) {
            Route6 c = { .plen = pl[k], .ifidx = i };
            prefix_of(ad[k], pl[k], c.net);
            int dup = 0;
            for (int q = 0; q < n; q++)
                if (code[q] == 'C' && out[q].plen == c.plen && !memcmp(out[q].net, c.net, 16))
                    dup = 1;
            if (!dup) {
                code[n] = 'C';
                out[n++] = c;
            }
            if (d->type == DEV_ROUTER && pl[k] < 128) {
                Route6 l = { .plen = 128, .ifidx = i };
                memcpy(l.net, ad[k], 16);
                code[n] = 'L';
                out[n++] = l;
            }
        }
    }
    int nconn = n;
    if (d->type == DEV_PC) {
        for (int i = 0; i < d->nif && n < max; i++) {
            if (!if_v6_active(d, i))
                continue;
            uint8_t a[16], gw[16];
            Route6 r = { .plen = 0, .ifidx = i, .has_nh = 1, .ad = 1 };
            if (d->pc_gw6_set)
                memcpy(r.nh, d->pc_gw6, 16);
            else if (v6_slaac(d, i, a, gw))
                memcpy(r.nh, gw, 16);
            else
                continue;
            code[n] = 'S';
            out[n++] = r;
            break;
        }
        return n;
    }
    for (int k = 0; k < d->nr6 && n < max; k++) {
        const Route6 *r = &d->r6[k];
        int e = static6_exit(d, r, out, nconn, 0);
        if (e < 0)
            continue;
        /* a better distance for the same prefix wins */
        int skip = 0;
        for (int q = nconn; q < n; q++)
            if (out[q].plen == r->plen && !memcmp(out[q].net, r->net, 16)) {
                if (out[q].ad < r->ad)
                    skip = 1;
                else if (out[q].ad > r->ad) {
                    out[q] = out[n - 1];
                    code[q] = code[n - 1];
                    n--;
                    q--;
                }
            }
        if (skip)
            continue;
        code[n] = 'S';
        out[n++] = *r;
    }
    /* OSPFv3: where no static route with a better distance has the prefix */
    Route6 o[64];
    int no = ospf6_routes((Device *)d, o, 64);
    for (int k = 0; k < no && n < max; k++) {
        int skip = 0;
        for (int q = nconn; q < n; q++)
            if (out[q].plen == o[k].plen && !memcmp(out[q].net, o[k].net, 16)) {
                if (out[q].ad <= o[k].ad)
                    skip = 1;
                else {
                    out[q] = out[n - 1];
                    code[q] = code[n - 1];
                    n--;
                    q--;
                }
            }
        if (skip)
            continue;
        code[n] = 'O';
        out[n++] = o[k];
    }
    return n;
}

int v6_lookup(Device *d, const uint8_t dst[16], int *ifidx, uint8_t nh[16], int *has_nh)
{
    Route6 t[96];
    char code[96];
    int n = v6_rib(d, t, code, 96);
    uint8_t want[16];
    memcpy(want, dst, 16);
    for (int depth = 0; depth < 6; depth++) {
        int b = -1;
        for (int k = 0; k < n; k++)
            if (prefix_eq(t[k].net, want, t[k].plen) && (b < 0 || t[k].plen > t[b].plen ||
                                                          (t[k].plen == t[b].plen && t[k].ad < t[b].ad)))
                b = k;
        if (b < 0)
            return -1;
        if ((code[b] != 'S' && code[b] != 'O') || !t[b].has_nh) {
            *ifidx = t[b].ifidx;
            *has_nh = depth > 0;
            if (depth > 0)
                memcpy(nh, want, 16);
            return 0;
        }
        if (t[b].ifidx >= 0) {
            *ifidx = t[b].ifidx;
            *has_nh = 1;
            memcpy(nh, t[b].nh, 16);
            return 0;
        }
        memcpy(want, t[b].nh, 16);
    }
    return -1;
}
