/*
 * DHCP: a router's server (pools, excluded addresses, bindings), relays
 * (ip helper-address), and clients: PCs and router interfaces (ip address
 * dhcp). The exchange is not played packet by packet: a request finds the
 * server its broadcast would reach, directly or through a relay, if access
 * lists and routing let it through both ways.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

void dhcp_free_all(Device *d)
{
    free(d->pools);
    free(d->excl);
    free(d->binds);
    d->pools = NULL;
    d->excl = NULL;
    d->binds = NULL;
    d->npools = d->nexcl = d->nbinds = 0;
    d->dhcp_service_off = 0;
    d->dhcp_gw = 0;
}

static DhcpPool *pool_find(Device *d, const char *name)
{
    for (int k = 0; k < d->npools; k++)
        if (!strcmp(d->pools[k].name, name))
            return &d->pools[k];
    return NULL;
}

/* the pool on d that serves a subnet holding `addr` */
static DhcpPool *pool_for(Device *d, uint32_t addr)
{
    for (int k = 0; k < d->npools; k++)
        if (d->pools[k].mask && (addr & d->pools[k].mask) == d->pools[k].net)
            return &d->pools[k];
    return NULL;
}

static int excluded(const Device *d, uint32_t a)
{
    for (int k = 0; k < d->nexcl; k++)
        if (a >= d->excl[k].lo && a <= d->excl[k].hi)
            return 1;
    return 0;
}

/* someone has it already (the server pings before it offers) */
static int in_use(uint32_t a)
{
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nif; k++)
            if (LAB.devs[i].ifs[k].ip_set && LAB.devs[i].ifs[k].ip == a)
                return 1;
    return 0;
}

static uint32_t allocate(Device *srv, DhcpPool *p, const uint8_t *mac, int ifidx)
{
    for (int k = 0; k < srv->nbinds; k++)
        if (!memcmp(srv->binds[k].mac, mac, 6) && (srv->binds[k].ip & p->mask) == p->net) {
            srv->binds[k].when = time(NULL);
            return srv->binds[k].ip;
        }
    for (uint32_t a = p->net + 1; a < (p->net | ~p->mask); a++) {
        if (excluded(srv, a) || in_use(a))
            continue;
        int taken = 0;
        for (int k = 0; k < srv->nbinds; k++)
            taken |= srv->binds[k].ip == a;
        if (taken)
            continue;
        srv->binds = xrealloc(srv->binds, (size_t)(srv->nbinds + 1) * sizeof *srv->binds);
        DhcpBind *b = &srv->binds[srv->nbinds++];
        b->ip = a;
        memcpy(b->mac, mac, 6);
        b->ifidx = ifidx;
        b->when = time(NULL);
        snprintf(b->pool, sizeof b->pool, "%s", p->name);
        lab_changed();
        return a;
    }
    return 0;
}

/* a DHCP message between a client and the router on its segment, for a capture */
static void dora_l2(Device *d, int i, Device *r, int j, int type, uint32_t xid, uint32_t yiaddr, uint32_t giaddr,
                    uint32_t srvid, const DhcpPool *p)
{
    static const uint8_t bc[6] = { 255, 255, 255, 255, 255, 255 };
    uint8_t msg[400], fr[600];
    const uint8_t *cmac = if_mac(d, i);
    int from_client = type == 1 || type == 3;
    int ml = cap_dhcp_msg(msg, type, xid, cmac, 0, from_client ? 0 : yiaddr, from_client ? 0 : giaddr, srvid,
                          p ? p->mask : 0, p && p->ngw ? p->gw[0] : 0, p && p->ndns ? p->dns[0] : 0,
                          type == 3 ? yiaddr : 0);
    int len;
    if (from_client || !r) {
        len = cap_udp_frame(fr, bc, cmac, 0, 0xffffffffu, d->os == OS_WINDOWS ? 128 : 64, 68, 67, msg, ml);
        net_cap_l2(d, i, NULL, 0, 0, fr, len);
    } else {
        len = cap_udp_frame(fr, cmac, if_mac(r, j), r->ifs[j].ip, yiaddr, 255, 67, 68, msg, ml);
        net_cap_l2(d, i, r, j, 1, fr, len);
    }
}

/* the relay's leg: the client's message to the server, and the answer back */
static void dora_relay(Device *r, uint32_t to, int type, uint32_t xid, const uint8_t *cmac, uint32_t yiaddr,
                       uint32_t giaddr, uint32_t srvid, const DhcpPool *p)
{
    uint8_t q[400], a[400];
    int ql = cap_dhcp_msg(q, type, xid, cmac, 0, 0, giaddr, type == 3 ? srvid : 0, 0, 0, 0, type == 3 ? yiaddr : 0);
    int al = cap_dhcp_msg(a, type == 1 ? 2 : 5, xid, cmac, 0, yiaddr, giaddr, srvid, p->mask,
                          p->ngw ? p->gw[0] : 0, p->ndns ? p->dns[0] : 0, 0);
    net_udp_exchange(r, to, 67, 67, q, ql, a, al);
}

/* A server that answers d's Discover through the router (or relay) r on its
 * port j: its pool, the address it offers (bound to d's MAC) and the path's
 * switches. 0, or -1 if none does (no pool, no helper that reaches one, an
 * access list, DHCP snooping on the way). */
typedef struct {
    Device *r, *srv;
    int j, srv_if;
    DhcpPool *p;
    uint32_t a, giaddr, sip;
    int nh, sw[16], cp[16], sp[16], vl[16];
} Offer;

static int offer_from(Device *d, int i, int rdev, int j, Offer *o)
{
    memset(o, 0, sizeof *o);
    Device *r = &LAB.devs[rdev];
    if (r->type != DEV_ROUTER || !r->ifs[j].ip_set || !if_up(r, j))
        return -1;
    /* the broadcast comes in: an inbound list can stop it */
    Packet disc = { 0, 0xffffffffu, P_UDP, 68, 67, 0, 0 };
    if (!acl_check(r, j, 0, &disc))
        return -1;
    uint32_t giaddr = r->ifs[j].ip;
    Device *srv = NULL;
    int srv_if = j;
    if (!r->dhcp_service_off && pool_for(r, giaddr)) {
        srv = r;
    } else {
        for (int h = 0; h < 4 && r->ifs[j].helper[h][0] && !srv; h++) {
            uint32_t hip;
            if (ip_parse(r->ifs[j].helper[h], &hip) < 0)
                continue;
            Device *s = NULL;
            for (int x = 0; x < LAB.ndev && !s; x++)
                for (int y = 0; y < LAB.devs[x].nif; y++)
                    if (LAB.devs[x].ifs[y].ip_set && LAB.devs[x].ifs[y].ip == hip && if_up(&LAB.devs[x], y)) {
                        s = &LAB.devs[x];
                        srv_if = y;
                    }
            if (!s || s->type != DEV_ROUTER || s->dhcp_service_off || !pool_for(s, giaddr))
                continue;
            /* relayed by unicast from the relay to the server, and back to the relay */
            PingResult pr;
            cap_hold++;     /* can the relay reach it: the relayed messages come below */
            int st = net_connect(r, hip, P_UDP, 67, &pr);
            cap_hold--;
            if (st != 0)
                continue;
            srv = s;
        }
    }
    if (!srv)
        return -1;
    /* DHCP snooping on the way: option 82 the router refuses, offers from untrusted ports */
    o->nh = l2_hops(d, i, rdev, j, o->sw, o->cp, o->sp, o->vl, 16);
    int blocked = 0;
    for (int h = 0; h < o->nh && !blocked; h++) {
        Device *x = &LAB.devs[o->sw[h]];
        if (!snoop_on(x, o->vl[h]))
            continue;
        if (!x->snoop_opt82_off)
            blocked = 1;    /* a relay or server sees option 82 with giaddr 0: dropped */
    }
    for (int h = o->nh - 1; h >= 0 && !blocked; h--) {
        Device *x = &LAB.devs[o->sw[h]];
        if (!snoop_on(x, o->vl[h]) || o->sp[h] < 0 || x->ifs[o->sp[h]].snoop_trust)
            continue;
        const uint8_t *m = r->ifs[j].kind == IF_SUB ? r->ifs[r->ifs[j].parent].mac : r->ifs[j].mac;
        dev_log_later(x, 200, "%%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on "
                      "untrusted port, message type: DHCPOFFER, MAC sa: %02x%02x.%02x%02x.%02x%02x",
                      m[0], m[1], m[2], m[3], m[4], m[5]);
        blocked = 1;
    }
    if (blocked)
        return -1;
    DhcpPool *p = pool_for(srv, giaddr);
    uint32_t a = allocate(srv, p, d->ifs[i].mac, srv_if);
    if (!a)
        return -1;
    o->r = r;
    o->srv = srv;
    o->j = j;
    o->srv_if = srv_if;
    o->p = p;
    o->a = a;
    o->giaddr = srv == r ? 0 : giaddr;     /* the relay's address: none when the router is the server */
    o->sip = srv == r ? giaddr : srv->ifs[srv_if].ip;
    return 0;
}

/* the Offer as a capture sees it: relayed (the server's leg) and on d's wire */
static void offer_frames(Device *d, int i, uint32_t xid, const Offer *o)
{
    if (o->srv != o->r)
        dora_relay(o->r, o->sip, 1, xid, if_mac(d, i), o->a, o->giaddr, o->sip, o->p);
    dora_l2(d, i, o->r, o->j, 2, xid, o->a, o->giaddr, o->sip, o->p);
}

int dhcp_request(Device *d, int i, uint32_t *ip, uint32_t *mask, uint32_t *gw, uint32_t *dns, uint32_t *server)
{
    if (!if_up(d, i))
        return -1;
    static uint32_t xseed = 0x5f3a91c2;
    xseed = xseed * 1664525u + 1013904223u;
    uint32_t xid = xseed;
    int capturing = cap_on();
    if (capturing)          /* the Discover goes out whatever answers it */
        dora_l2(d, i, NULL, 0, 1, xid, 0, 0, 0, NULL);
    int pd[64], pi[64];
    int n = segment_peers(d, i, pd, pi, 64);
    Offer w;
    int k = 0;
    for (; k < n; k++)
        if (offer_from(d, i, pd[k], pi[k], &w) == 0)
            break;
    if (k == n)
        return -1;
    for (int h = 0; h < w.nh; h++) {    /* snooping's bindings: the address the client takes */
        Device *x = &LAB.devs[w.sw[h]];
        if (!snoop_on(x, w.vl[h]))
            continue;
        int at = -1;
        for (int q = 0; q < x->nsbind; q++)
            if (!memcmp(x->sbind[q].mac, d->ifs[i].mac, 6) && x->sbind[q].vlan == w.vl[h])
                at = q;
        if (at < 0 && x->nsbind < 32)
            at = x->nsbind++;
        if (at >= 0) {
            memcpy(x->sbind[at].mac, d->ifs[i].mac, 6);
            x->sbind[at].ip = w.a;
            x->sbind[at].vlan = w.vl[h];
            x->sbind[at].ifidx = w.cp[h];
            x->sbind[at].when = time(NULL);
        }
    }
    *ip = w.a;
    *mask = w.p->mask;
    *gw = w.p->ngw ? w.p->gw[0] : 0;
    *dns = w.p->ndns ? w.p->dns[0] : 0;
    *server = w.sip;
    if (capturing) {
        offer_frames(d, i, xid, &w);
        for (int k2 = k + 1; k2 < n; k2++) {    /* every other server offers too: the client takes the first */
            Offer o;
            if (offer_from(d, i, pd[k2], pi[k2], &o) == 0)
                offer_frames(d, i, xid, &o);
        }
        dora_l2(d, i, NULL, 0, 3, xid, w.a, 0, w.sip, NULL);
        if (w.srv != w.r)
            dora_relay(w.r, w.sip, 3, xid, if_mac(d, i), w.a, w.giaddr, w.sip, w.p);
        dora_l2(d, i, w.r, w.j, 5, xid, w.a, w.giaddr, w.sip, w.p);
    }
    return 0;
}

void dhcp_lab_start(void)
{
    for (int k = 0; k < LAB.ndev; k++) {
        Device *d = &LAB.devs[k];
        if (d->type != DEV_PC || !d->dhcp)
            continue;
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
    }
}

/* a router interface with "ip address dhcp" */
void dhcp_router_if(Device *d, int i)
{
    Iface *f = &d->ifs[i];
    if (!f->ip_dhcp || f->ip_set)
        return;
    uint32_t ip, mask, gw, dns, srv;
    if (dhcp_request(d, i, &ip, &mask, &gw, &dns, &srv) < 0)
        return;
    f->ip = ip;
    f->mask = mask;
    f->ip_set = 3;
    d->dhcp_gw = gw;
    char a[16], m[16];
    ip_str(ip, a);
    ip_str(mask, m);
    dev_log_later(d, 2000, "%%DHCP-6-ADDRESS_ASSIGN: Interface %s assigned DHCP address %s, mask %s, hostname %s",
                  f->name, a, m, d->hostname);
}

/* --- configuration ------------------------------------------------------------------------------- */

int c_dhcp_excluded(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    DhcpExcl e;
    ip_parse(v[3], &e.lo);
    e.hi = e.lo;
    if (n > 4)
        ip_parse(v[4], &e.hi);
    if (e.hi < e.lo) {
        out(s, "% Invalid range\n");
        return 0;
    }
    for (int k = 0; k < d->nexcl; k++)
        if (d->excl[k].lo == e.lo && d->excl[k].hi == e.hi) {
            if (neg)
                d->excl[k] = d->excl[--d->nexcl];
            changed(s);
            return 0;
        }
    if (neg)
        return 0;
    d->excl = xrealloc(d->excl, (size_t)(d->nexcl + 1) * sizeof *d->excl);
    d->excl[d->nexcl++] = e;
    changed(s);
    return 0;
}

int c_dhcp_pool(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    DhcpPool *p = pool_find(d, v[3]);
    if (neg) {
        if (p)
            *p = d->pools[--d->npools];
        changed(s);
        return 0;
    }
    if (!p) {
        d->pools = xrealloc(d->pools, (size_t)(d->npools + 1) * sizeof *d->pools);
        p = &d->pools[d->npools++];
        memset(p, 0, sizeof *p);
        snprintf(p->name, sizeof p->name, "%s", v[3]);
        p->lease_days = 1;
    }
    snprintf(s->cur_pool, sizeof s->cur_pool, "%s", v[3]);
    s->mode = M_DHCP;
    changed(s);
    return 0;
}

static DhcpPool *cur_pool(Session *s)
{
    return pool_find(s->dev, s->cur_pool);
}

int c_dhcp_network(Session *s, char **v, int n, int neg)
{
    DhcpPool *p = cur_pool(s);
    if (!p)
        return 0;
    if (neg) {
        p->net = p->mask = 0;
        changed(s);
        return 0;
    }
    uint32_t net, mask;
    ip_parse(v[1], &net);
    if (v[2][0] == '/')
        mask = len_mask(atoi(v[2] + 1));
    else if (n > 2 && ip_parse(v[2], &mask) == 0)
        ;
    else
        mask = len_mask(atoi(v[2]));
    if (!mask_valid(mask)) {
        caret_word(s, 2);
        return 0;
    }
    if (net & ~mask) {
        out(s, "% Invalid network number\n");   /* (IOS: host bits must be zero) */
        return 0;
    }
    p->net = net;
    p->mask = mask;
    changed(s);
    return 0;
}

static int addr_list(Session *s, char **v, int n, int neg, uint32_t *list, int *count)
{
    if (neg) {
        *count = 0;
        changed(s);
        return 0;
    }
    *count = 0;
    for (int k = 1; k < n && *count < 4; k++) {
        uint32_t a;
        if (ip_parse(v[k], &a) < 0) {
            caret_word(s, k);
            return 0;
        }
        list[(*count)++] = a;
    }
    changed(s);
    return 0;
}

int c_dhcp_router(Session *s, char **v, int n, int neg)
{
    DhcpPool *p = cur_pool(s);
    return p ? addr_list(s, v, n, neg, p->gw, &p->ngw) : 0;
}

int c_dhcp_dns(Session *s, char **v, int n, int neg)
{
    DhcpPool *p = cur_pool(s);
    return p ? addr_list(s, v, n, neg, p->dns, &p->ndns) : 0;
}

int c_dhcp_domain(Session *s, char **v, int n, int neg)
{
    (void)n;
    DhcpPool *p = cur_pool(s);
    if (p)
        snprintf(p->domain, sizeof p->domain, "%s", neg ? "" : v[1]);
    changed(s);
    return 0;
}

int c_dhcp_lease(Session *s, char **v, int n, int neg)
{
    DhcpPool *p = cur_pool(s);
    if (!p)
        return 0;
    p->lease_days = neg ? 1 : !strcmp(v[1], "infinite") ? -1 : atoi(v[1]);
    p->lease_hours = !neg && n > 2 ? atoi(v[2]) : 0;
    changed(s);
    return 0;
}

int c_helper(Session *s, char **v, int n, int neg)
{
    (void)n;
    Iface *f = &s->dev->ifs[s->cur_if];
    if (neg) {
        memset(f->helper, 0, sizeof f->helper);
    } else {
        int k = 0;
        while (k < 4 && f->helper[k][0] && strcmp(f->helper[k], v[2]))
            k++;
        if (k < 4)
            snprintf(f->helper[k], sizeof f->helper[k], "%s", v[2]);
    }
    changed(s);
    return 0;
}

int c_service_dhcp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    s->dev->dhcp_service_off = neg;
    changed(s);
    return 0;
}

int c_clear_dhcp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    s->dev->nbinds = 0;
    return 0;
}

void dhcp_config_text(Buf *b, const Device *d)
{
    if (d->dhcp_service_off)
        buf_adds(b, "no service dhcp\n");
    for (int k = 0; k < d->nexcl; k++) {
        char lo[16], hi[16];
        ip_str(d->excl[k].lo, lo);
        ip_str(d->excl[k].hi, hi);
        if (d->excl[k].lo == d->excl[k].hi)
            buf_printf(b, "ip dhcp excluded-address %s\n", lo);
        else
            buf_printf(b, "ip dhcp excluded-address %s %s\n", lo, hi);
    }
    if (d->nexcl)
        buf_adds(b, "!\n");
    for (int k = 0; k < d->npools; k++) {
        const DhcpPool *p = &d->pools[k];
        buf_printf(b, "ip dhcp pool %s\n", p->name);
        if (p->mask) {
            char a[16], m[16];
            ip_str(p->net, a);
            ip_str(p->mask, m);
            buf_printf(b, " network %s %s\n", a, m);
        }
        if (p->ngw) {
            buf_adds(b, " default-router");
            for (int i = 0; i < p->ngw; i++) {
                char a[16];
                ip_str(p->gw[i], a);
                buf_printf(b, " %s", a);
            }
            buf_adds(b, " \n");
        }
        if (p->ndns) {
            buf_adds(b, " dns-server");
            for (int i = 0; i < p->ndns; i++) {
                char a[16];
                ip_str(p->dns[i], a);
                buf_printf(b, " %s", a);
            }
            buf_adds(b, " \n");
        }
        if (p->domain[0])
            buf_printf(b, " domain-name %s\n", p->domain);
        if (p->lease_days == -1)
            buf_adds(b, " lease infinite\n");
        else if (p->lease_days != 1 || p->lease_hours)
            buf_printf(b, " lease %d%s\n", p->lease_days, "");
    }
    if (d->npools)
        buf_adds(b, "!\n");
}

/* --- show ---------------------------------------------------------------------------------------------- */

static void client_id(const uint8_t *m, char *b)
{
    /* 01 (Ethernet) and the MAC, in IOS's dotted groups */
    sprintf(b, "01%02x.%02x%02x.%02x%02x.%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

int sh_dhcp_binding(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "Bindings from all pools not associated with VRF:\n"
           "IP address          Client-ID/              Lease expiration        Type       State      Interface\n"
           "                    Hardware address/\n"
           "                    User name\n");
    for (int k = 0; k < d->nbinds; k++) {
        DhcpBind *b = &d->binds[k];
        char ip[16], cid[32], exp[40];
        ip_str(b->ip, ip);
        client_id(b->mac, cid);
        DhcpPool *p = pool_find(d, b->pool);
        time_t e = b->when + (p && p->lease_days > 0 ? p->lease_days * 86400 + p->lease_hours * 3600 : 86400);
        struct tm tm;
        localtime_r(&e, &tm);
        if (p && p->lease_days == -1)
            snprintf(exp, sizeof exp, "Infinite");
        else
            strftime(exp, sizeof exp, "%b %d %Y %I:%M %p", &tm);
        outf(s, "%-19s %-23s %-23s %-10s %-10s %s\n", ip, cid, exp, "Automatic", "Active",
             b->ifidx >= 0 && b->ifidx < d->nif ? d->ifs[b->ifidx].name : "Unknown");
    }
    return 0;
}

int sh_dhcp_pool(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    for (int k = 0; k < d->npools; k++) {
        DhcpPool *p = &d->pools[k];
        if (n == 5 && strcmp(p->name, v[4]))
            continue;
        int leased = 0;
        for (int q = 0; q < d->nbinds; q++)
            leased += !strcmp(d->binds[q].pool, p->name);
        long total = p->mask ? (long)(~p->mask) - 1 : 0;
        outf(s, "\nPool %s :\n Utilization mark (high/low)    : 100 / 0\n Subnet size (first/next)       : 0 / 0 \n", p->name);
        outf(s, " Total addresses                : %ld\n Leased addresses               : %d\n", total, leased);
        out(s, " Excluded addresses             : 0\n Pending event                  : none\n");
        if (p->mask) {
            char a[16], b[16], c[16], g[16] = "";
            ip_str(p->net + 1, a);
            ip_str((p->net | ~p->mask) - 1, b);
            ip_str(p->net + 1, c);
            if (p->ngw)
                ip_str(p->gw[0], g);
            out(s, " 1 subnet is currently in the pool :\n Current index        IP address range                    Leased/Excluded/Total\n");
            outf(s, " %-20s %-15s - %-15s  %d / 0 / %ld\n", c, a, b, leased, total);
        }
    }
    return 0;
}

/* --- PCs: ipconfig /renew, /release ----------------------------------------------------------------- */

void pc_dhcp_renew(Session *s)
{
    Device *d = s->dev;
    if (!d->dhcp) {
        out(s, "\nWindows IP Configuration\n\nThe operation failed as no adapter is in the state permissible for this operation.\n");
        return;
    }
    uint32_t ip, mask, gw, dns, srv;
    if (!if_link_up(d, 0)) {
        out(s, "\nWindows IP Configuration\n\nNo operation can be performed on Ethernet0 while it has its media disconnected.\n");
        return;
    }
    if (dhcp_request(d, 0, &ip, &mask, &gw, &dns, &srv) < 0) {
        out(s, "\nWindows IP Configuration\n\nAn error occurred while renewing interface Ethernet0 : unable to contact "
               "your DHCP server. Request has timed out.\n");
        return;
    }
    d->ifs[0].ip = ip;
    d->ifs[0].mask = mask;
    d->ifs[0].ip_set = 1;
    d->default_gw = gw;
    d->dhcp_server = srv;
    d->dhcp_dns = dns;
    d->lease_got = time(NULL);
    d->narp = 0;
    lab_changed();
    char a[16], m[16], g[16] = "";
    ip_str(ip, a);
    ip_str(mask, m);
    if (gw)
        ip_str(gw, g);
    outf(s, "\nWindows IP Configuration\n\n\nEthernet adapter Ethernet0:\n\n"
            "   Connection-specific DNS Suffix  . : \n"
            "   IPv4 Address. . . . . . . . . . . : %s\n"
            "   Subnet Mask . . . . . . . . . . . : %s\n"
            "   Default Gateway . . . . . . . . . : %s\n", a, m, g);
}

void pc_dhcp_release(Session *s)
{
    Device *d = s->dev;
    if (!d->dhcp) {
        out(s, "\nWindows IP Configuration\n\nThe operation failed as no adapter is in the state permissible for this operation.\n");
        return;
    }
    /* the server forgets it too */
    for (int i = 0; i < LAB.ndev; i++) {
        Device *r = &LAB.devs[i];
        for (int k = 0; k < r->nbinds; k++)
            if (!memcmp(r->binds[k].mac, d->ifs[0].mac, 6)) {
                r->binds[k] = r->binds[--r->nbinds];
                k--;
            }
    }
    d->ifs[0].ip = d->ifs[0].mask = 0;
    d->ifs[0].ip_set = 0;
    d->default_gw = 0;
    d->dhcp_server = 0;
    lab_changed();
    out(s, "\nWindows IP Configuration\n\n\nEthernet adapter Ethernet0:\n\n"
           "   Connection-specific DNS Suffix  . : \n   Default Gateway . . . . . . . . . : \n");
}
