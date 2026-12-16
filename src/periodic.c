/*
 * What the protocols' timers send, for a capture: spanning tree's BPDUs
 * (every 2 seconds), HSRP's hellos (3), VRRP's advertisements (1), OSPF's
 * and OSPFv3's hellos (the interface's hello time, 10), LLDP (30), CDP (60)
 * and IPv6 router advertisements (200). Nothing runs on a clock: when a
 * capture is read, the frames due since it was last read are made from
 * the protocols' state now, each at the time its timer would have fired.
 *
 * BPDUs, CDP and LLDP stay on their link (a switch does not pass them on);
 * the rest are multicasts that cross the VLAN, to every port they reach.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put16(uint8_t *b, unsigned v)
{
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

static void put32(uint8_t *b, uint32_t v)
{
    put16(b, v >> 16);
    put16(b + 2, v & 0xffff);
}

static unsigned csum(const uint8_t *b, int n)
{
    uint32_t s = 0;
    for (int i = 0; i + 1 < n; i += 2)
        s += (uint32_t)b[i] << 8 | b[i + 1];
    if (n & 1)
        s += (uint32_t)b[n - 1] << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return ~s & 0xffff;
}

static const uint8_t *port_mac(const Device *d, int i)
{
    return if_mac(d, i);
}

/* an Ethernet II frame with an IPv4 header (TOS, TTL as given) around a payload */
static int ip4(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, uint32_t src, uint32_t dst, int tos, int ttl,
               int proto, const uint8_t *pl, int plen)
{
    memcpy(b, dmac, 6);
    memcpy(b + 6, smac, 6);
    put16(b + 12, 0x0800);
    uint8_t *h = b + 14;
    h[0] = 0x45;
    h[1] = (uint8_t)tos;
    put16(h + 2, (unsigned)(20 + plen));
    put16(h + 4, (unsigned)cap_new_id());
    put16(h + 6, 0);
    h[8] = (uint8_t)ttl;
    h[9] = (uint8_t)proto;
    put16(h + 10, 0);
    put32(h + 12, src);
    put32(h + 16, dst);
    put16(h + 10, csum(h, 20));
    memcpy(h + 20, pl, (size_t)plen);
    return 34 + plen;
}

static void mcast4(uint8_t *m, uint32_t group)
{
    m[0] = 0x01, m[1] = 0x00, m[2] = 0x5e;
    m[3] = (uint8_t)(group >> 16 & 0x7f), m[4] = (uint8_t)(group >> 8), m[5] = (uint8_t)group;
}

/* --- spanning tree ------------------------------------------------------------------------------------ */

static int bpdu_body(uint8_t *p, const BpduInfo *b)
{
    int n = 0;
    p[n++] = 0, p[n++] = 0;                         /* protocol: spanning tree */
    p[n++] = b->rapid ? 2 : 0;                      /* version: RSTP, or STP */
    p[n++] = b->rapid ? 2 : 0;                      /* type: RST, or configuration */
    p[n++] = b->rapid ? 0x3c : 0;                   /* RST: designated, learning, forwarding */
    for (int k = 0; k < 8; k++)
        p[n++] = (uint8_t)(b->root >> (8 * (7 - k)));
    put32(p + n, (uint32_t)b->cost);
    n += 4;
    for (int k = 0; k < 8; k++)
        p[n++] = (uint8_t)(b->bridge >> (8 * (7 - k)));
    put16(p + n, (unsigned)b->port);
    n += 2;
    put16(p + n, (unsigned)(b->age * 256));         /* message age, in 1/256 s */
    put16(p + n + 2, 20 * 256);                     /* max age */
    put16(p + n + 4, 2 * 256);                      /* hello time */
    put16(p + n + 6, 15 * 256);                     /* forward delay */
    n += 8;
    if (b->rapid)
        p[n++] = 0;                                 /* version 1 length */
    return n;
}

/* IEEE's BPDU (802.3, LLC 42 42 03 to 01:80:c2:00:00:00), or Cisco's PVST+ one (SNAP to 01:00:0c:cc:cc:cd) */
static int bpdu_frame(uint8_t *f, const uint8_t *smac, const BpduInfo *b, int pvst, int vlan)
{
    static const uint8_t ieee[6] = { 0x01, 0x80, 0xc2, 0, 0, 0 }, sstp[6] = { 0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd };
    memcpy(f, pvst ? sstp : ieee, 6);
    memcpy(f + 6, smac, 6);
    int n = 14;
    if (pvst) {
        f[n++] = 0xaa, f[n++] = 0xaa, f[n++] = 0x03, f[n++] = 0x00, f[n++] = 0x00, f[n++] = 0x0c;
        f[n++] = 0x01, f[n++] = 0x0b;
    } else
        f[n++] = 0x42, f[n++] = 0x42, f[n++] = 0x03;
    n += bpdu_body(f + n, b);
    if (pvst && !b->rapid)
        f[n++] = 0;                                 /* Cisco pads a configuration BPDU to 36 bytes */
    if (pvst) {                                     /* the originating VLAN */
        put16(f + n, 0);
        put16(f + n + 2, 2);
        put16(f + n + 4, (unsigned)vlan);
        n += 6;
    }
    put16(f + 12, (unsigned)(n - 14));              /* 802.3: a length, not a type */
    return n;
}

/* --- CDP and LLDP ------------------------------------------------------------------------------------ */

static int tlv(uint8_t *p, int type, const void *v, int len)
{
    put16(p, (unsigned)type);
    put16(p + 2, (unsigned)(4 + len));
    memcpy(p + 4, v, (size_t)len);
    return 4 + len;
}

static uint32_t mgmt_ip(const Device *d, int i)
{
    if (d->ifs[i].ip_set)
        return d->ifs[i].ip;
    for (int k = 0; k < d->nif; k++)
        if (d->ifs[k].ip_set && d->ifs[k].kind != IF_NIC)
            return d->ifs[k].ip;
    return 0;
}

static int cdp_frame(uint8_t *f, const Device *d, int i)
{
    static const uint8_t dst[6] = { 0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc };
    const Iface *x = &d->ifs[i];
    memcpy(f, dst, 6);
    memcpy(f + 6, port_mac(d, i), 6);
    int n = 14;
    f[n++] = 0xaa, f[n++] = 0xaa, f[n++] = 0x03, f[n++] = 0x00, f[n++] = 0x00, f[n++] = 0x0c;
    f[n++] = 0x20, f[n++] = 0x00;
    uint8_t *c = f + n;
    int m = 0;
    c[m++] = 2;                                     /* version */
    c[m++] = 180;                                   /* hold time */
    m += 2;                                         /* checksum, below */
    m += tlv(c + m, 0x0001, d->hostname, (int)strlen(d->hostname));
    uint32_t ip = mgmt_ip(d, i);
    if (ip) {
        uint8_t a[13] = { 0, 0, 0, 1, 1, 1, 0xcc, 0, 4 };
        put32(a + 9, ip);
        m += tlv(c + m, 0x0002, a, 13);
    }
    m += tlv(c + m, 0x0003, x->name, (int)strlen(x->name));
    uint8_t cap[4] = { 0, 0, 0, d->type == DEV_ROUTER ? 0x2d : 0x28 };
    m += tlv(c + m, 0x0004, cap, 4);
    const char *sw = d->type == DEV_ROUTER
        ? "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M8 (netsim)"
        : "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E8 (netsim)";
    m += tlv(c + m, 0x0005, sw, (int)strlen(sw));
    const char *pf = d->type == DEV_ROUTER ? "cisco CISCO2911/K9" : "cisco WS-C2960-24TT-L";
    m += tlv(c + m, 0x0006, pf, (int)strlen(pf));
    if (d->type == DEV_SWITCH) {
        uint8_t nv[2];
        put16(nv, (unsigned)(sw_oper_mode(d, i) == SW_TRUNK ? x->native_vlan : x->access_vlan));
        m += tlv(c + m, 0x000a, nv, 2);
    }
    uint8_t dup = eff_duplex_full(d, i) ? 1 : 0;
    m += tlv(c + m, 0x000b, &dup, 1);
    put16(c + 2, 0);
    {   /* Cisco's CDP checksum: an odd last byte counts as a sign-extended 16-bit word, not padded */
        uint32_t s = 0;
        for (int k = 0; k + 1 < m; k += 2)
            s += (uint32_t)c[k] << 8 | c[k + 1];
        if (m & 1)
            s += c[m - 1] & 0x80 ? 0xff00u | c[m - 1] : c[m - 1];
        while (s >> 16)
            s = (s & 0xffff) + (s >> 16);
        put16(c + 2, ~s & 0xffff);
    }
    n += m;
    put16(f + 12, (unsigned)(n - 14));
    return n;
}

static int lldp_tlv(uint8_t *p, int type, const void *v, int len)
{
    put16(p, (unsigned)(type << 9 | len));
    memcpy(p + 2, v, (size_t)len);
    return 2 + len;
}

static int lldp_frame(uint8_t *f, const Device *d, int i)
{
    static const uint8_t dst[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e };
    const Iface *x = &d->ifs[i];
    memcpy(f, dst, 6);
    memcpy(f + 6, port_mac(d, i), 6);
    put16(f + 12, 0x88cc);
    int n = 14;
    uint8_t v[80];
    v[0] = 4;                                       /* chassis ID: a MAC address */
    memcpy(v + 1, port_mac(d, 0), 6);
    n += lldp_tlv(f + n, 1, v, 7);
    v[0] = 5;                                       /* port ID: the interface's name */
    size_t pl = strlen(x->shortname);
    memcpy(v + 1, x->shortname, pl);
    n += lldp_tlv(f + n, 2, v, 1 + (int)pl);
    put16(v, 120);
    n += lldp_tlv(f + n, 3, v, 2);                  /* time to live */
    n += lldp_tlv(f + n, 4, x->name, (int)strlen(x->name));
    n += lldp_tlv(f + n, 5, d->hostname, (int)strlen(d->hostname));
    unsigned caps = d->type == DEV_ROUTER ? 0x0014 : 0x0004, on = d->type == DEV_ROUTER ? 0x0010 : 0x0004;
    put16(v, caps);
    put16(v + 2, on);
    n += lldp_tlv(f + n, 7, v, 4);                  /* bridge, router */
    n += lldp_tlv(f + n, 0, v, 0);                  /* end */
    return n;
}

/* --- hellos that cross the VLAN ----------------------------------------------------------------------- */

static int ospf_frame(uint8_t *f, const Device *d, int i, const HelloInfo *h)
{
    uint8_t p[200], dmac[6];
    int n = 24;
    put32(p + n, h->mask);
    put16(p + n + 4, (unsigned)h->hello);
    p[n + 6] = 0x02;                                /* options: E */
    p[n + 7] = (uint8_t)h->prio;
    put32(p + n + 8, (uint32_t)h->dead);
    put32(p + n + 12, h->dr);
    put32(p + n + 16, h->bdr);
    n += 20;
    for (int k = 0; k < h->nn; k++, n += 4)
        put32(p + n, h->nbr[k]);
    p[0] = 2, p[1] = 1;                             /* OSPFv2, hello */
    put16(p + 2, (unsigned)n);
    put32(p + 4, h->rid);
    put32(p + 8, h->area);
    put16(p + 12, 0);
    put16(p + 14, 0);                               /* no authentication */
    memset(p + 16, 0, 8);
    put16(p + 12, csum(p, n));
    mcast4(dmac, 0xe0000005);
    return ip4(f, dmac, port_mac(d, i), d->ifs[i].ip, 0xe0000005, 0xc0, 1, 89, p, n);
}

static int ospf6_frame(uint8_t *f, const Device *d, int i, const HelloInfo *h)
{
    static const uint8_t dmac[6] = { 0x33, 0x33, 0, 0, 0, 5 };
    static const uint8_t all[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 };
    uint8_t p[200], ll[16];
    int n = 16;
    put32(p + n, (uint32_t)h->ifid);
    put32(p + n + 4, (uint32_t)h->prio << 24 | 0x13);  /* options: V6, E, R */
    put16(p + n + 8, (unsigned)h->hello);
    put16(p + n + 10, (unsigned)h->dead);
    put32(p + n + 12, h->dr);
    put32(p + n + 16, h->bdr);
    n += 20;
    for (int k = 0; k < h->nn; k++, n += 4)
        put32(p + n, h->nbr[k]);
    p[0] = 3, p[1] = 1;
    put16(p + 2, (unsigned)n);
    put32(p + 4, h->rid);
    put32(p + 8, h->area);
    put16(p + 12, 0);
    p[14] = 0, p[15] = 0;
    v6_ll(d, i, ll);
    return cap_ip6_frame(f, dmac, port_mac(d, i), ll, all, 1, 89, p, n, 0xe0);
}

static int hsrp_frame(uint8_t *f, const Device *d, int i, const GroupHello *h)
{
    uint8_t p[64], dmac[6];
    int n;
    uint32_t group = h->ver == 2 ? 0xe0000066 : 0xe0000002;
    if (h->ver == 2) {                              /* a group state TLV, then the authentication text */
        memset(p, 0, sizeof p);
        p[0] = 1, p[1] = 40;
        p[2] = 2, p[3] = 0, p[4] = (uint8_t)(h->state == 16 ? 6 : 5), p[5] = 4;
        put16(p + 6, (unsigned)h->num);
        memcpy(p + 8, port_mac(d, i), 6);
        put32(p + 14, (uint32_t)h->prio);
        put32(p + 18, 3000);
        put32(p + 22, 10000);
        put32(p + 26, h->vip);
        p[42] = 3, p[43] = 8;
        memcpy(p + 44, "cisco\0\0\0", 8);
        n = 52;
    } else {
        p[0] = 0, p[1] = 0, p[2] = (uint8_t)h->state, p[3] = 3, p[4] = 10;
        p[5] = (uint8_t)h->prio, p[6] = (uint8_t)h->num, p[7] = 0;
        memcpy(p + 8, "cisco\0\0\0", 8);
        put32(p + 16, h->vip);
        n = 20;
    }
    uint8_t u[80];
    put16(u, 1985);
    put16(u + 2, 1985);
    put16(u + 4, (unsigned)(8 + n));
    put16(u + 6, 0);
    memcpy(u + 8, p, (size_t)n);
    uint8_t ph[12];             /* the UDP checksum's pseudo-header */
    put32(ph, d->ifs[i].ip);
    put32(ph + 4, group);
    ph[8] = 0, ph[9] = 17;
    put16(ph + 10, (unsigned)(8 + n));
    uint8_t all[92];
    memcpy(all, ph, 12);
    memcpy(all + 12, u, (size_t)(8 + n));
    put16(u + 6, csum(all, 12 + 8 + n));
    mcast4(dmac, group);
    return ip4(f, dmac, h->mac, d->ifs[i].ip, group, 0xc0, 1, 17, u, 8 + n);
}

static int vrrp_frame(uint8_t *f, const Device *d, int i, const GroupHello *h)
{
    uint8_t p[20], dmac[6];
    p[0] = 0x21, p[1] = (uint8_t)h->num, p[2] = (uint8_t)h->prio, p[3] = 1;
    p[4] = 0, p[5] = 1;
    put16(p + 6, 0);
    put32(p + 8, h->vip);
    memset(p + 12, 0, 8);
    put16(p + 6, csum(p, 20));
    mcast4(dmac, 0xe0000012);
    return ip4(f, dmac, h->mac, d->ifs[i].ip, 0xe0000012, 0xc0, 255, 112, p, 20);
}

static int ra_frame(uint8_t *f, const Device *d, int i)
{
    static const uint8_t dmac[6] = { 0x33, 0x33, 0, 0, 0, 1 };
    static const uint8_t all[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    uint8_t p[200], ll[16];
    memset(p, 0, sizeof p);
    const Iface *x = &d->ifs[i];
    p[0] = 134;
    p[4] = 64;                                      /* hop limit for hosts */
    p[5] = (uint8_t)(x->ra_pref > 0 ? 0x08 : x->ra_pref < 0 ? 0x18 : 0);
    put16(p + 6, 1800);
    int n = 16;
    p[n] = 1, p[n + 1] = 1;                         /* source link-layer address */
    memcpy(p + n + 2, port_mac(d, i), 6);
    n += 8;
    p[n] = 5, p[n + 1] = 1;                         /* MTU */
    put32(p + n + 4, 1500);
    n += 8;
    uint8_t a[4][16];
    int pl[4], na = v6_addrs(d, i, a, pl, 4);
    for (int k = 0; k < na && n + 32 <= (int)sizeof p; k++) {
        p[n] = 3, p[n + 1] = 4, p[n + 2] = (uint8_t)pl[k], p[n + 3] = 0xc0;    /* on-link, autonomous */
        put32(p + n + 4, 2592000);
        put32(p + n + 8, 604800);
        memcpy(p + n + 16, a[k], 16);
        for (int bit = pl[k]; bit < 128; bit++)
            p[n + 16 + bit / 8] &= (uint8_t)~(0x80 >> (bit % 8));
        n += 32;
    }
    v6_ll(d, i, ll);
    return cap_ip6_frame(f, dmac, port_mac(d, i), ll, all, 255, 58, p, n, 0xe0);
}

/* --- when they are due --------------------------------------------------------------------------------- */

typedef struct {
    int dev, port;          /* the capture's port */
    double from, to;
    CapEmit emit;
    void *ctx;
} Win;

/* each instance of a timer of period T in the window: the first one early, so a new capture soon sees one */
static void due(const Win *w, double period, unsigned seed, const CapPt *pt, const uint8_t *fr, int len)
{
    double first = 0.05 + (double)(seed % 997) / 997.0 * (period < 2 ? period : 2.0);
    double k0 = ceil((w->from - first) / period);
    if (k0 < 0)
        k0 = 0;
    for (double t = first + k0 * period; t <= w->to; t += period)
        if (t > w->from)
            w->emit(w->ctx, t, pt, fr, len);
}

/* the capture's port, if it is among pts: where the frame crosses it */
static const CapPt *seen(const Win *w, const CapPt *pts, int n)
{
    for (int k = 0; k < n; k++)
        if (pts[k].dev == w->dev && pts[k].port == w->port)
            return &pts[k];
    return NULL;
}

/* what one end of a link sends to the other on its own: BPDUs, CDP, LLDP */
static void link_frames(const Win *w, Device *d, int i, int toward_capture_out)
{
    if (!if_link_up(d, i))
        return;
    int di = dev_index(d);
    CapPt pt = { w->dev, w->port, toward_capture_out, 0 };
    uint8_t f[600];
    if (d->type == DEV_SWITCH) {
        int trunk = sw_oper_mode(d, i) == SW_TRUNK;
        for (int v = 1; v <= MAX_VLAN; v++) {
            BpduInfo b;
            if (!vlan_exists(d, v) || (v >= 1002 && v <= 1005) || !stp_bpdu(d, i, v, &b))
                continue;
            unsigned seed = (unsigned)(di * 131 + i * 17 + v);
            if (!trunk || v == 1) {                 /* IEEE's, untagged */
                pt.tag = 0;
                due(w, 2, seed, &pt, f, bpdu_frame(f, port_mac(d, i), &b, 0, v));
            }
            if (trunk) {                            /* PVST+'s, tagged unless native */
                pt.tag = v == d->ifs[i].native_vlan ? 0 : v;
                due(w, 2, seed, &pt, f, bpdu_frame(f, port_mac(d, i), &b, 1, v));
            }
        }
        pt.tag = 0;
    }
    if (d->type != DEV_PC && d->ifs[i].kind == IF_PHYS) {
        if (d->cdp && !d->ifs[i].cdp_off)
            due(w, 60, (unsigned)(di * 7 + i * 3 + 1), &pt, f, cdp_frame(f, d, i));
        if (d->lldp)
            due(w, 30, (unsigned)(di * 11 + i * 5 + 2), &pt, f, lldp_frame(f, d, i));
    }
}

/* a router interface's multicasts: OSPF, OSPFv3, HSRP, VRRP, router advertisements */
static void router_frames(const Win *w, Device *d, int i)
{
    const Iface *x = &d->ifs[i];
    if (!x->exists || !if_up(d, i) || x->kind == IF_LOOP)
        return;
    HelloInfo h4, h6;
    GroupHello hs[2], vr[2];
    int o4 = ospf_hello(d, i, &h4), o6 = ospf6_hello(d, i, &h6);
    int nh = 0, nv = 0;
    for (int g = 0; g < 2; g++) {
        nh += hsrp_hello(d, i, g, &hs[nh]);
        nv += vrrp_advert(d, i, g, &vr[nv]);
    }
    int ra = d->v6_routing && v6_on(x);
    if (!o4 && !o6 && !nh && !nv && !ra)
        return;
    CapPt pts[256];
    int np = net_flood_pts(d, i, 0, pts, 256);
    const CapPt *at = seen(w, pts, np);
    int di = dev_index(d);
    uint8_t f[600];
    if (at) {
        if (o4)
            due(w, h4.hello, (unsigned)(di * 13 + i), at, f, ospf_frame(f, d, i, &h4));
        if (o6)
            due(w, h6.hello, (unsigned)(di * 19 + i + 4), at, f, ospf6_frame(f, d, i, &h6));
        for (int g = 0; g < nh; g++)
            due(w, 3, (unsigned)(di * 23 + i + g * 7), at, f, hsrp_frame(f, d, i, &hs[g]));
        for (int g = 0; g < nv; g++)
            due(w, 1, (unsigned)(di * 29 + i + g * 7), at, f, vrrp_frame(f, d, i, &vr[g]));
    }
    if (ra) {                   /* RA guard may stop it short of the capture */
        np = net_flood_pts(d, i, 1, pts, 256);
        at = seen(w, pts, np);
        if (at)
            due(w, 200, (unsigned)(di * 37 + i), at, f, ra_frame(f, d, i));
    }
}

void cap_periodic(int dev, int port, double from, double to, CapEmit emit, void *ctx)
{
    if (dev < 0 || dev >= LAB.ndev || port < 0 || to <= from)
        return;
    Win w = { dev, port, from, to, emit, ctx };
    Device *d = &LAB.devs[dev];
    link_frames(&w, d, port, 1);
    const Iface *x = &d->ifs[port];
    if (x->peer_dev >= 0 && x->peer_dev < LAB.ndev)
        link_frames(&w, &LAB.devs[x->peer_dev], x->peer_if, 0);
    for (int k = 0; k < LAB.ndev; k++) {
        Device *r = &LAB.devs[k];
        if (r->type != DEV_ROUTER)
            continue;
        for (int i = 0; i < r->nif; i++)
            router_frames(&w, r, i);
    }
}
