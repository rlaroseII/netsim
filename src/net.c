/*
 * The network: whether a port is up, what a switch port negotiates, where
 * a frame goes (VLANs, trunks, native VLANs), ARP and proxy ARP, MAC
 * learning, routing tables, ping and traceroute.
 *
 * A frame is not simulated bit by bit: a broadcast from an interface is
 * followed through the switches to every interface that would receive it,
 * and a unicast takes the same way to the one that answers. Switch loops
 * do not loop: each switch is visited once per VLAN, as if spanning tree
 * had blocked the rest.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "netsim.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

int net_quiet;

/* --- link state -------------------------------------------------------------------------- */

static int vlan_has_port(const Device *d, int v);

int if_link_up(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (!f->exists || f->shutdown || f->errdis[0])
        return 0;
    if (f->kind == IF_PO)
        return ec_po_up(d, i);
    switch (f->kind) {
    case IF_PHYS:
    case IF_NIC: {
        if (f->peer_dev < 0)
            return 0;
        const Device *p = &LAB.devs[f->peer_dev];
        const Iface *q = &p->ifs[f->peer_if];
        /* two fixed, different speeds: no link (one side on auto senses the other's) */
        if (f->speed[0] && q->speed[0] && strcmp(f->speed, "auto") && strcmp(q->speed, "auto") &&
            strcmp(f->speed, q->speed))
            return 0;
        return !q->shutdown && !q->errdis[0];
    }
    case IF_SUB:
        return if_link_up(d, f->parent);
    case IF_SVI:
        return 1;
    default:
        return 1;
    }
}

/* the duplex a port runs at: as set, or negotiated (a fixed peer leaves auto at half) */
int eff_duplex_full(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->duplex[0] && strcmp(f->duplex, "auto"))
        return !strcmp(f->duplex, "full");
    if (f->kind != IF_PHYS || f->peer_dev < 0)
        return 1;
    const Iface *q = &LAB.devs[f->peer_dev].ifs[f->peer_if];
    if (q->duplex[0] && strcmp(q->duplex, "auto"))
        return 0;
    return 1;
}

int duplex_mismatch(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->kind != IF_PHYS || f->peer_dev < 0 || !if_link_up(d, i))
        return 0;
    return eff_duplex_full(d, i) != eff_duplex_full(&LAB.devs[f->peer_dev], f->peer_if);
}

int if_up(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (!if_link_up(d, i))
        return 0;
    if (f->kind == IF_SVI) {
        int v = atoi(f->name + 4);
        return vlan_exists(d, v) && vlan_has_port(d, v);
    }
    return 1;
}

int vlan_exists(const Device *d, int v)
{
    return v >= 1 && v <= MAX_VLAN && d->vlan_name[v] != NULL;
}

void vlan_create(Device *d, int v)
{
    if (d->vlan_name[v])
        return;
    char n[16];
    snprintf(n, sizeof n, "VLAN%04d", v);
    d->vlan_name[v] = xstrdup(n);
}

/* What a switch port is doing: SW_ACCESS or SW_TRUNK (DTP decided). */
int sw_oper_mode(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->sw_mode == SW_ACCESS || f->sw_mode == SW_TRUNK)
        return f->sw_mode;
    if (f->peer_dev < 0 || !if_link_up(d, i))
        return SW_ACCESS;
    const Device *p = &LAB.devs[f->peer_dev];
    if (p->type != DEV_SWITCH)
        return SW_ACCESS;
    const Iface *q = &p->ifs[f->peer_if];
    int pm = q->sw_mode, pn = q->nonegotiate;
    if (f->sw_mode == SW_DYN_DESIRABLE)
        return (pm == SW_TRUNK && !pn) || pm == SW_DYN_DESIRABLE || pm == SW_DYN_AUTO ? SW_TRUNK : SW_ACCESS;
    return pm == SW_DYN_DESIRABLE || (pm == SW_TRUNK && !pn) ? SW_TRUNK : SW_ACCESS;
}

/* a port that would carry frames for VLAN v */
static int port_in_vlan(const Device *d, int i, int v)
{
    const Iface *f = &d->ifs[i];
    if (f->kind != IF_PHYS || !if_link_up(d, i))
        return 0;
    if (sw_oper_mode(d, i) == SW_TRUNK)
        return f->allowed[v];
    return f->access_vlan == v;
}

int port_in_vlan_pub(const Device *d, int i, int v)
{
    return port_in_vlan(d, i, v);
}

static int vlan_has_port(const Device *d, int v)
{
    for (int i = 0; i < d->nif; i++)
        if (port_in_vlan(d, i, v))
            return 1;
    return 0;
}

/* --- frames --------------------------------------------------------------------------------- */

typedef struct {
    int dev, port;          /* where it arrived (port: -1 for a switch's own SVI) */
    int vlan;               /* switches: the VLAN it is in */
    int parent;             /* the node it came from */
    int endpoint;           /* an L3 interface that received it (index), else -1 */
} Node;

typedef struct {
    Node *n;
    int nn, cap;
    const uint8_t *smac;    /* the sender's MAC (port security) */
} Flood;

static void fl_push(Flood *f, Node x)
{
    if (f->nn == f->cap) {
        f->cap = f->cap ? f->cap * 2 : 32;
        f->n = xrealloc(f->n, (size_t)f->cap * sizeof *f->n);
    }
    f->n[f->nn++] = x;
}

static int visited(Flood *f, int dev, int vlan)
{
    for (int i = 0; i < f->nn; i++)
        if (f->n[i].dev == dev && f->n[i].vlan == vlan && f->n[i].endpoint == -1 && LAB.devs[dev].type == DEV_SWITCH)
            return 1;
    return 0;
}

/* a frame arrives on port of dev with an 802.1Q tag (0: none) */
static void arrive(Flood *f, int dev, int port, int tag, int parent)
{
    Device *d = &LAB.devs[dev];
    if (!if_link_up(d, port))
        return;
    Iface *p = &d->ifs[port];
    if (d->type == DEV_PC) {
        if (!tag)
            fl_push(f, (Node){ dev, port, 0, parent, port });
        return;
    }
    if (d->type == DEV_ROUTER) {
        if (!tag && (p->ip_set || v6_on(p)))
            fl_push(f, (Node){ dev, port, 0, parent, port });
        for (int i = 0; i < d->nif; i++) {
            Iface *s = &d->ifs[i];
            if (s->exists && s->kind == IF_SUB && s->parent == port && !s->shutdown &&
                (tag ? s->encap_vlan == tag && !s->encap_native : s->encap_native))
                fl_push(f, (Node){ dev, port, tag, parent, i });
        }
        return;
    }
    int v;
    if (sw_oper_mode(d, port) == SW_TRUNK) {
        v = tag ? tag : p->native_vlan;
        if (!p->allowed[v])
            return;
    } else {
        if (tag && tag != p->access_vlan)
            return;
        v = p->access_vlan;
    }
    if (!vlan_exists(d, v) || visited(f, dev, v))
        return;
    if (!stp_forwarding(d, port, v) || (f->smac && !psec_allow(d, port, f->smac, v)))
        return;
    int me = f->nn;
    fl_push(f, (Node){ dev, port, v, parent, -1 });
    /* the switch's own interface in that VLAN */
    for (int i = 0; i < d->nif; i++) {
        Iface *s = &d->ifs[i];
        if (s->exists && s->kind == IF_SVI && atoi(s->name + 4) == v && if_up(d, i))
            fl_push(f, (Node){ dev, -1, v, me, i });
    }
    for (int i = 0; i < d->nif; i++) {
        if (i == port || !port_in_vlan(d, i, v) || !stp_forwarding(d, i, v) || !ec_carrier(d, i))
            continue;
        if (d->ifs[port].chan && d->ifs[i].chan == d->ifs[port].chan)
            continue;   /* not back into its own bundle */
        Iface *o = &d->ifs[i];
        int t = sw_oper_mode(d, i) == SW_TRUNK && v != o->native_vlan ? v : 0;
        int child = f->nn;
        (void)child;
        /* remember which port it left by: a node of its own */
        fl_push(f, (Node){ dev, i, v, me, -2 });
        arrive(f, o->peer_dev, o->peer_if, t, f->nn - 1);
    }
}

/* a broadcast storm in a VLAN it crosses: the frame is lost in it, nobody answers */
static void drown(Flood *f)
{
    for (int k = 0; k < f->nn; k++)
        if (f->n[k].endpoint == -1 && LAB.devs[f->n[k].dev].type == DEV_SWITCH && stp_storm(f->n[k].vlan)) {
            f->nn = 1;
            return;
        }
}

/* everything a broadcast from interface i of d reaches */
static void flood(Device *d, int i, Flood *f)
{
    memset(f, 0, sizeof *f);
    f->smac = d->ifs[i].mac;
    int di = dev_index(d);
    Iface *x = &d->ifs[i];
    fl_push(f, (Node){ di, i, 0, -1, -3 });
    if (x->kind == IF_SVI) {
        int v = atoi(x->name + 4);
        int me = f->nn;
        fl_push(f, (Node){ di, -1, v, 0, -1 });
        for (int k = 0; k < d->nif; k++) {
            if (!port_in_vlan(d, k, v) || !stp_forwarding(d, k, v) || !ec_carrier(d, k))
                continue;
            Iface *o = &d->ifs[k];
            int t = sw_oper_mode(d, k) == SW_TRUNK && v != o->native_vlan ? v : 0;
            fl_push(f, (Node){ di, k, v, me, -2 });
            arrive(f, o->peer_dev, o->peer_if, t, f->nn - 1);
        }
        drown(f);
        return;
    }
    int port = x->kind == IF_SUB ? x->parent : i;
    int tag = x->kind == IF_SUB && !x->encap_native ? x->encap_vlan : 0;
    if (x->kind == IF_SUB && !x->encap_vlan)
        return;
    if (x->kind == IF_LOOP || !if_up(d, i))
        return;
    Iface *p = &d->ifs[port];
    if (p->peer_dev < 0)
        return;
    arrive(f, p->peer_dev, p->peer_if, tag, 0);
    drown(f);
}

int segment_peers(Device *d, int i, int *pdev, int *pif, int max)
{
    Flood f;
    flood(d, i, &f);
    int n = 0;
    for (int k = 0; k < f.nn && n < max; k++) {
        Node *x = &f.n[k];
        if (x->endpoint < 0 || &LAB.devs[x->dev] == d)
            continue;
        int dup = 0;
        for (int q = 0; q < n; q++)
            if (pdev[q] == x->dev && pif[q] == x->endpoint)
                dup = 1;
        if (!dup) {
            pdev[n] = x->dev;
            pif[n] = x->endpoint;
            n++;
        }
    }
    free(f.n);
    return n;
}

/* --- MAC learning ----------------------------------------------------------------------------- */

static void mac_learn(Device *sw, const uint8_t *mac, int vlan, int port)
{
    for (int i = 0; i < sw->nmacs; i++)
        if (!memcmp(sw->macs[i].mac, mac, 6) && sw->macs[i].vlan == vlan) {
            sw->macs[i].ifidx = port;
            sw->macs[i].when = time(NULL);
            return;
        }
    sw->macs = xrealloc(sw->macs, (size_t)(sw->nmacs + 1) * sizeof *sw->macs);
    MacEntry *e = &sw->macs[sw->nmacs++];
    memcpy(e->mac, mac, 6);
    e->vlan = vlan;
    e->ifidx = port;
    e->when = time(NULL);
}

static void arp_learn(Device *d, uint32_t ip, const uint8_t *mac, int ifidx)
{
    for (int i = 0; i < d->narp; i++)
        if (d->arp[i].ip == ip) {
            memcpy(d->arp[i].mac, mac, 6);
            d->arp[i].ifidx = ifidx;
            d->arp[i].when = time(NULL);
            return;
        }
    d->arp = xrealloc(d->arp, (size_t)(d->narp + 1) * sizeof *d->arp);
    ArpEntry *e = &d->arp[d->narp++];
    e->ip = ip;
    memcpy(e->mac, mac, 6);
    e->ifidx = ifidx;
    e->when = time(NULL);
}

static int arp_has(const Device *d, uint32_t ip)
{
    for (int i = 0; i < d->narp; i++)
        if (d->arp[i].ip == ip)
            return 1;
    return 0;
}

/* --- routing ------------------------------------------------------------------------------------- */

typedef Route Rt;

/* the best route to dst in a table: longest prefix */
static const Rt *best(const Rt *t, int n, uint32_t dst)
{
    const Rt *b = NULL;
    for (int i = 0; i < n; i++)
        if ((dst & t[i].mask) == t[i].net && (!b || t[i].mask > b->mask || (t[i].mask == b->mask && t[i].ad < b->ad)))
            b = &t[i];
    return b;
}

/* where a static route leads, if it can be used: its exit interface */
static int static_exit(const Device *d, const StaticRoute *r, const Rt *conn, int nconn, int depth)
{
    if (r->ifidx >= 0)
        return if_up(d, r->ifidx) ? r->ifidx : -1;
    if (depth > 4)
        return -1;
    const Rt *c = best(conn, nconn, r->nexthop);
    if (c)
        return c->ifidx;
    /* recursive: through another static route */
    for (int i = 0; i < d->nroutes; i++) {
        const StaticRoute *o = &d->routes[i];
        if (o != r && (r->nexthop & o->mask) == o->net && o->mask < 0xffffffffu) {
            int e = static_exit(d, o, conn, nconn, depth + 1);
            if (e >= 0)
                return e;
        }
    }
    return -1;
}

/* put r in the table unless a better distance has its prefix; it pushes out worse ones */
static int rib_add(Rt *out, int n, int max, const Rt *r)
{
    for (int k = 0; k < n; k++)
        if (out[k].net == r->net && out[k].mask == r->mask) {
            if (out[k].ad < r->ad || (out[k].ad == r->ad && out[k].code != r->code))
                return n;
            if (out[k].ad == r->ad && out[k].code == 'S' && r->code == 'S')
                break;      /* two statics: both */
            out[k] = out[--n];
            k--;
        }
    if (n < max)
        out[n++] = *r;
    return n;
}

static int rib_x(const Device *d, Rt *out, int max, int with_ospf)
{
    int n = 0;
    for (int i = 0; i < d->nif && n + 2 <= max; i++) {
        const Iface *f = &d->ifs[i];
        if (!f->exists || !f->ip_set || !if_up(d, i))
            continue;
        out[n++] = (Rt){ .net = f->ip & f->mask, .mask = f->mask, .ifidx = i, .code = 'C' };
        if (d->type == DEV_ROUTER)
            out[n++] = (Rt){ .net = f->ip, .mask = 0xffffffffu, .ifidx = i, .code = 'L' };
    }
    int nconn = n;
    if (d->type != DEV_ROUTER)
        return n;
    for (int i = 0; i < d->nroutes && n < max; i++) {
        const StaticRoute *r = &d->routes[i];
        if (static_exit(d, r, out, nconn, 0) < 0)
            continue;
        Rt x = { .net = r->net, .mask = r->mask, .nh = r->nexthop, .ifidx = r->ifidx >= 0 ? r->ifidx : -1,
                 .ad = r->ad, .code = 'S', .cand = r->mask == 0 };
        n = rib_add(out, n, max, &x);
    }
    if (d->dhcp_gw) {
        /* the default route DHCP gave a router */
        for (int i = 0; i < d->nif; i++)
            if (d->ifs[i].exists && d->ifs[i].ip_set == 3 && if_up(d, i) &&
                (d->dhcp_gw & d->ifs[i].mask) == (d->ifs[i].ip & d->ifs[i].mask)) {
                Rt x = { .net = 0, .mask = 0, .nh = d->dhcp_gw, .ifidx = -1, .ad = 254, .code = 'S', .cand = 1 };
                n = rib_add(out, n, max, &x);
                break;
            }
    }
    if (with_ospf && d->ospf.pid) {
        Rt o[128];
        int no = ospf_routes(d, o, 128);
        for (int i = 0; i < no; i++)
            n = rib_add(out, n, max, &o[i]);
    }
    return n;
}

static int rib(const Device *d, Rt *out, int max)
{
    return rib_x(d, out, max, 1);
}

int static_default(const Device *d)
{
    Rt t[256];
    int n = rib_x(d, t, 256, 0);
    for (int i = 0; i < n; i++)
        if (t[i].code == 'S' && t[i].mask == 0)
            return 1;
    return 0;
}

int net_rib(const Device *d, Route *out, int max)
{
    return rib(d, out, max);
}

/*
 * Where to send a packet for dst: the exit interface and the next hop (0:
 * dst itself is on the link). Returns 0, or -1 for no route.
 */
int route_lookup(Device *d, uint32_t dst, int *ifidx, uint32_t *nexthop, int *code)
{
    Rt t[256];
    int n = rib(d, t, 256);
    if (d->type != DEV_ROUTER) {
        /* hosts and a 2960: the connected subnet, else the default gateway */
        const Rt *c = best(t, n, dst);
        if (c) {
            *ifidx = c->ifidx;
            *nexthop = 0;
            *code = 'C';
            return 0;
        }
        if (!d->default_gw)
            return -1;
        c = best(t, n, d->default_gw);
        if (!c)
            return -1;
        *ifidx = c->ifidx;
        *nexthop = d->default_gw;
        *code = 'S';
        return 0;
    }
    uint32_t want = dst;
    for (int depth = 0; depth < 6; depth++) {
        const Rt *r = best(t, n, want);
        if (!r)
            return -1;
        if (depth == 0)
            *code = r->code;
        if (r->code == 'O') {
            *ifidx = r->ifidx;
            *nexthop = r->nh;
            return 0;
        }
        if (r->code != 'S') {
            *ifidx = r->ifidx;
            *nexthop = want == dst ? 0 : want;
            return 0;
        }
        if (!r->nh) {           /* out an interface: ARP for the destination */
            *ifidx = r->ifidx;
            *nexthop = want == dst ? 0 : want;
            return 0;
        }
        if (r->ifidx >= 0) {
            *ifidx = r->ifidx;
            *nexthop = r->nh;
            return 0;
        }
        want = r->nh;
        /* the next hop itself is reached by a connected route */
        const Rt *c = NULL;
        for (int i = 0; i < n; i++)
            if (t[i].code == 'C' && (want & t[i].mask) == t[i].net)
                c = &t[i];
        if (c) {
            *ifidx = c->ifidx;
            *nexthop = want;
            return 0;
        }
    }
    return -1;
}

/* --- ARP -------------------------------------------------------------------------------------------- */

static Buf path;
static int g_lossy;
static unsigned g_loss_ctr;
static int g_routers;        /* routers a packet went through */
static int g_src_fail;

static void path_add(const char *dev, const char *ifn)
{
    if (path.len)
        buf_adds(&path, ">");
    buf_printf(&path, "%s %s", dev, ifn);
}

/* the switches a frame crossed from the sender to node k, in order */
static void path_through(Flood *f, int k)
{
    int chain[256], n = 0;
    for (int x = k; x > 0 && n < 256; x = f->n[x].parent)
        chain[n++] = x;
    for (int i = n - 1; i >= 0; i--) {
        Node *nd = &f->n[chain[i]];
        if (nd->port >= 0)
            path_add(LAB.devs[nd->dev].name, LAB.devs[nd->dev].ifs[nd->port].shortname);
    }
}

/* --- what a capture sees ----------------------------------------------------------------------------- */

const uint8_t *if_mac(const Device *d, int i)
{
    return d->ifs[i].kind == IF_SUB ? d->ifs[d->ifs[i].parent].mac : d->ifs[i].mac;
}

/* the 802.1Q tag a frame in VLAN v carries on port i of switch d */
static int sw_tag(const Device *d, int i, int v)
{
    return sw_oper_mode(d, i) == SW_TRUNK && v != d->ifs[i].native_vlan ? v : 0;
}

/* the port node k of a flood stands for, as a capture sees it; 0 if none */
static int flood_pt(const Flood *f, int k, CapPt *pt)
{
    const Node *n = &f->n[k];
    const Device *d = &LAB.devs[n->dev];
    if (n->endpoint == -3) {                /* the sender */
        const Iface *x = &d->ifs[n->port];
        if (x->kind == IF_SUB) {
            *pt = (CapPt){ n->dev, x->parent, 1, x->encap_native ? 0 : x->encap_vlan };
            return 1;
        }
        if (x->kind != IF_PHYS && x->kind != IF_NIC)
            return 0;
        *pt = (CapPt){ n->dev, n->port, 1, 0 };
        return 1;
    }
    if (n->port < 0)
        return 0;                           /* a switch's own SVI: no wire */
    if (n->endpoint == -2 || n->endpoint == -1) {
        *pt = (CapPt){ n->dev, n->port, n->endpoint == -2, sw_tag(d, n->port, n->vlan) };
        return 1;
    }
    *pt = (CapPt){ n->dev, n->port, 0, d->type == DEV_ROUTER ? n->vlan : 0 };
    return 1;
}

static CapPt g_hop[96];     /* the ports the last frame arp_resolve sent crossed, in order */
static int g_nhop;

static void hop_chain(const Flood *f, int hit)
{
    int chain[96], n = 0;
    for (int x = hit; x >= 0 && n < 96; x = x ? f->n[x].parent : -1)
        chain[n++] = x;
    g_nhop = 0;
    for (int i = n - 1; i >= 0; i--)
        if (flood_pt(f, chain[i], &g_hop[g_nhop]))
            g_nhop++;
}

/* the same ports the other way */
static int hop_back(CapPt *out)
{
    for (int i = 0; i < g_nhop; i++) {
        out[i] = g_hop[g_nhop - 1 - i];
        out[i].out = !out[i].out;
    }
    return g_nhop;
}

static void flood_record(const Flood *f, const uint8_t *fr, int len)
{
    CapPt *pts = xmalloc((size_t)(f->nn ? f->nn : 1) * sizeof *pts);
    int n = 0;
    for (int k = 0; k < f->nn; k++)
        if (flood_pt(f, k, &pts[n]))
            n++;
    cap_record(pts, n, fr, len);
    free(pts);
}

/* the ports a multicast from d's interface i crosses (ra: one that RA guard stops goes no further) */
int net_flood_pts(Device *d, int i, int ra, CapPt *pts, int max)
{
    Flood f;
    flood(d, i, &f);
    char *stop = xmalloc((size_t)(f.nn ? f.nn : 1));
    int n = 0;
    for (int k = 0; k < f.nn; k++) {
        const Node *x = &f.n[k];
        int par = k ? x->parent : -1;
        stop[k] = par >= 0 && stop[par];
        if (stop[k])
            continue;
        if (n < max && flood_pt(&f, k, &pts[n]))
            n++;
        if (ra && x->endpoint == -1 && x->port >= 0 && raguard_drops(&LAB.devs[x->dev], x->port))
            stop[k] = 1;    /* it arrives here, and is dropped */
    }
    free(stop);
    free(f.n);
    return n;
}

void net_cap_l2(Device *d, int i, Device *to, int ti, int toward_d, const uint8_t *frame, int len)
{
    if (!cap_on())
        return;
    Flood f;
    flood(d, i, &f);
    if (!to) {
        flood_record(&f, frame, len);
        free(f.n);
        return;
    }
    int hit = -1, td = dev_index(to);
    for (int k = 0; k < f.nn && hit < 0; k++)
        if (f.n[k].dev == td && f.n[k].endpoint == ti)
            hit = k;
    if (hit >= 0) {
        hop_chain(&f, hit);
        CapPt back[96];
        if (toward_d)
            cap_record(back, hop_back(back), frame, len);
        else
            cap_record(g_hop, g_nhop, frame, len);
    }
    free(f.n);
}

/* --- DHCP snooping and dynamic ARP inspection ------------------------------------------------------ */

static int in_list(const int *l, int n, int v)
{
    for (int k = 0; k < n; k++)
        if (l[k] == v)
            return 1;
    return 0;
}

int snoop_on(const Device *sw, int vlan)
{
    return sw->type == DEV_SWITCH && sw->snoop && in_list(sw->snoop_vlans, sw->nsnoop_vlans, vlan);
}

static int bound(const Device *sw, const uint8_t *mac, uint32_t ip, int vlan)
{
    for (int k = 0; k < sw->nsbind; k++)
        if (!memcmp(sw->sbind[k].mac, mac, 6) && sw->sbind[k].ip == ip && sw->sbind[k].vlan == vlan)
            return 1;
    return 0;
}

/* an ARP coming in on port of sw: 1 let through */
static int dai_ok(Device *sw, int port, int vlan, const uint8_t *mac, uint32_t ip, const uint8_t *tmac,
                  uint32_t tip, int req)
{
    if (sw->type != DEV_SWITCH || !in_list(sw->dai_vlans, sw->ndai_vlans, vlan) || sw->ifs[port].dai_trust)
        return 1;
    if (bound(sw, mac, ip, vlan)) {
        sw->dai_fwd++;
        return 1;
    }
    sw->dai_drop++;
    char ms[16], ts[16], a[16], b[16], tb[64];
    snprintf(ms, sizeof ms, "%02x%02x.%02x%02x.%02x%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    if (tmac)
        snprintf(ts, sizeof ts, "%02x%02x.%02x%02x.%02x%02x", tmac[0], tmac[1], tmac[2], tmac[3], tmac[4], tmac[5]);
    else
        snprintf(ts, sizeof ts, "0000.0000.0000");
    ip_str(ip, a);
    ip_str(tip, b);
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(tb, sizeof tb, "%H:%M:%S UTC %a %b %e %Y", &tm);
    dev_log_later(sw, 200, "%%SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (%s) on %s, vlan %d.([%s/%s/%s/%s/%s])",
                  req ? "Req" : "Res", sw->ifs[port].shortname, vlan, ms, a, ts, b, tb);
    return 0;
}

/*
 * The switches between interface i of d and (rdev, rif): for each, the
 * port toward d, the port toward the other end, and the VLAN. Returns how
 * many, or -1 if they are not on one segment.
 */
int l2_hops(Device *d, int i, int rdev, int rif, int *sw, int *cport, int *sport, int *vlan, int max)
{
    Flood f;
    flood(d, i, &f);
    int hit = -1;
    for (int k = 0; k < f.nn && hit < 0; k++)
        if (f.n[k].endpoint == rif && f.n[k].dev == rdev)
            hit = k;
    if (hit < 0) {
        free(f.n);
        return -1;
    }
    int n = 0;
    int out_port = -1;
    for (int x = hit; x > 0; x = f.n[x].parent) {
        Node *nd = &f.n[x];
        if (nd->endpoint == -2)
            out_port = nd->port;
        else if (nd->endpoint == -1 && nd->port >= 0 && n < max) {
            sw[n] = nd->dev;
            cport[n] = nd->port;
            sport[n] = out_port;
            vlan[n] = nd->vlan;
            n++;
        }
    }
    free(f.n);
    return n;
}

/*
 * Who answers an ARP for target, sent from interface i of d: the device and
 * interface. Learns along the way. Returns 0, or -1 if nobody answers.
 */
static int arp_resolve(Device *d, int i, uint32_t target, int *rdev, int *rif, int *answered_by_proxy)
{
    Flood f;
    int fresh = cap_on() && !arp_has(d, target);    /* a capture sees the request and the reply */
    flood(d, i, &f);
    if (fresh) {
        uint8_t fr[64];
        flood_record(&f, fr, cap_arp_frame(fr, 1, if_mac(d, i), d->ifs[i].ip, NULL, target));
    }
    int hit = -1, virt = 0;
    uint8_t vmac[6];
    *answered_by_proxy = 0;
    for (int k = 0; k < f.nn; k++) {
        Node *n = &f.n[k];
        if (n->endpoint < 0)
            continue;
        Device *e = &LAB.devs[n->dev];
        Iface *x = &e->ifs[n->endpoint];
        if (x->ip_set && x->ip == target && if_up(e, n->endpoint) && e != d) {
            hit = k;
            break;
        }
        if (e != d && (((x->hsrp[0].used || x->hsrp[1].used) && hsrp_owner(e, n->endpoint, target, vmac)) ||
                       (vrrp_used(x) && vrrp_owner(e, n->endpoint, target, vmac)))) {
            hit = k;
            virt = 1;
            break;
        }
    }
    if (hit < 0) {
        /* proxy ARP: a router on the segment with a route there, out another interface */
        for (int k = 0; k < f.nn && hit < 0; k++) {
            Node *n = &f.n[k];
            if (n->endpoint < 0)
                continue;
            Device *e = &LAB.devs[n->dev];
            if (e->type != DEV_ROUTER || e == d || !e->ifs[n->endpoint].ip_set || !if_up(e, n->endpoint))
                continue;
            int ofi, code;
            uint32_t nh;
            Iface *x = &e->ifs[n->endpoint];
            if ((target & x->mask) == (x->ip & x->mask))
                continue;
            if (route_lookup(e, target, &ofi, &nh, &code) == 0 && ofi != n->endpoint) {
                hit = k;
                *answered_by_proxy = 1;
            }
        }
    }
    if (hit < 0) {
        free(f.n);
        return -1;
    }
    Node *h = &f.n[hit];
    Device *e = &LAB.devs[h->dev];
    /* dynamic ARP inspection: the request where it comes into each switch, the reply too */
    {
        const uint8_t *rmac = virt ? vmac : e->ifs[h->endpoint].mac;
        const uint8_t *qmac = d->ifs[i].kind == IF_SUB ? d->ifs[d->ifs[i].parent].mac : d->ifs[i].mac;
        uint32_t qip = d->ifs[i].ip;
        for (int x = hit; x > 0; x = f.n[x].parent) {
            Node *n = &f.n[x];
            Device *sw = &LAB.devs[n->dev];
            if (sw->type != DEV_SWITCH || !sw->ndai_vlans)
                continue;
            if ((n->endpoint == -1 && n->port >= 0 && !dai_ok(sw, n->port, n->vlan, qmac, qip, NULL, target, 1)) ||
                (n->endpoint == -2 && !dai_ok(sw, n->port, n->vlan, rmac, target, qmac, qip, 0))) {
                free(f.n);
                return -1;
            }
        }
    }
    /* the broadcast taught every switch where d is */
    const uint8_t *smac = d->ifs[i].mac;
    for (int k = 0; k < f.nn; k++) {
        Node *n = &f.n[k];
        if (n->endpoint == -1 && n->port >= 0 && LAB.devs[n->dev].type == DEV_SWITCH)
            mac_learn(&LAB.devs[n->dev], smac, n->vlan, n->port);
    }
    /* the reply, the switches on the way back (port security sees it come in) */
    const uint8_t *emac = virt ? vmac : e->ifs[h->endpoint].mac;
    for (int x = hit; x > 0; x = f.n[x].parent) {
        Node *n = &f.n[x];
        if (n->endpoint == -2 && !psec_allow(&LAB.devs[n->dev], n->port, emac, n->vlan)) {
            free(f.n);
            return -1;
        }
    }
    for (int x = hit; x > 0; x = f.n[x].parent) {
        Node *n = &f.n[x];
        if (n->endpoint == -2)
            mac_learn(&LAB.devs[n->dev], emac, n->vlan, n->port);
    }
    path_through(&f, hit);
    if (cap_on()) {
        hop_chain(&f, hit);
        if (fresh) {
            uint8_t fr[64];
            CapPt back[96];
            int len = cap_arp_frame(fr, 2, emac, target, if_mac(d, i), d->ifs[i].ip);
            cap_record(back, hop_back(back), fr, len);
        }
    }
    *rdev = h->dev;
    *rif = h->endpoint;
    /* a duplex mismatch on the way loses frames (late collisions, CRC errors) */
    g_lossy = duplex_mismatch(d, d->ifs[i].kind == IF_SUB ? d->ifs[i].parent : i);
    for (int x = hit; x > 0 && !g_lossy; x = f.n[x].parent)
        if (f.n[x].endpoint == -2)
            g_lossy = duplex_mismatch(&LAB.devs[f.n[x].dev], f.n[x].port);
    /* both ends remember */
    arp_learn(d, target, emac, i);
    if (d->ifs[i].ip_set)
        arp_learn(e, d->ifs[i].ip, smac, h->endpoint);
    free(f.n);
    return 0;
}

/* --- forwarding --------------------------------------------------------------------------------------- */

enum { FW_DELIVERED, FW_DROPPED, FW_UNREACH, FW_TTL, FW_REFUSED };

/* filters and NAT (acl.c, nat.c): a packet in, out, translated */
int acl_check(Device *d, int ifidx, int out, const Packet *p);   /* 1 permit */
void nat_outside_in(Device *d, int in_if, Packet *p);
int nat_inside_out(Device *d, int in_if, int out_if, Packet *p);

static int owns(const Device *d, uint32_t ip)
{
    for (int i = 0; i < d->nif; i++) {
        const Iface *f = &d->ifs[i];
        if (f->exists && f->ip_set && f->ip == ip && if_up(d, i))
            return 1;
        if (f->exists && f->hsrp[0].used | f->hsrp[1].used && hsrp_owner(d, i, ip, NULL))
            return 1;
        if (f->exists && vrrp_used(f) && vrrp_owner(d, i, ip, NULL))
            return 1;
    }
    return 0;
}

static int g_admin;         /* the unreachable was an access list's */
static int g_ttl_off;       /* the sender's TTL less forward()'s 255 */
static int g_wire_in;       /* the TTL the packet last arrived with */

static int start_ttl(const Device *d)
{
    return d->type != DEV_PC ? 255 : d->os == OS_WINDOWS ? 128 : 64;
}

static const uint8_t *arp_mac(const Device *d, uint32_t ip)
{
    static const uint8_t none[6];
    for (int k = 0; k < d->narp; k++)
        if (d->arp[k].ip == ip)
            return d->arp[k].mac;
    return none;
}

/*
 * A packet is at d (arrived on in_if, or -1 at its source). Follows it,
 * changing it as NAT does. *who: the device that answered (delivered: the
 * destination; unreach and ttl: the router that said so), *who_ip: the
 * address it answered from.
 */
static int forward(Device *d, int in_if, Packet *p, int ttl, int *arp_miss, Device **who, uint32_t *who_ip,
                   int hops)
{
    if (in_if < 0) {
        g_ttl_off = ttl == 255 ? start_ttl(d) - 255 : 0;
        if (cap_on())
            cap_new_id();
    } else
        g_wire_in = ttl + g_ttl_off;
    if (in_if >= 0 && d->type == DEV_ROUTER) {
        if (!acl_check(d, in_if, 0, p)) {
            *who = d;
            *who_ip = d->ifs[in_if].ip;
            g_admin = 1;
            return FW_UNREACH;
        }
        nat_outside_in(d, in_if, p);
    }
    if (owns(d, p->dst)) {
        *who = d;
        *who_ip = p->dst;
        if (p->proto != P_ICMP && !p->ack && !dev_listens(d, p->proto, p->dport))
            return FW_REFUSED;
        return FW_DELIVERED;
    }
    if (in_if >= 0) {
        if (d->type != DEV_ROUTER)
            return FW_DROPPED;
        if (--ttl + g_ttl_off <= 0) {       /* the TTL on the wire runs out: a loop, or too far */
            *who = d;
            *who_ip = d->ifs[in_if].ip;
            return FW_TTL;
        }
    }
    if (hops > 256)                         /* (the TTL ends a loop first) */
        return FW_DROPPED;
    int ifidx, code;
    uint32_t nh;
    if (in_if >= 0)
        g_routers++;
    if (route_lookup(d, p->dst, &ifidx, &nh, &code) < 0) {
        if (in_if < 0)
            return FW_DROPPED;
        *who = d;
        *who_ip = d->ifs[in_if].ip;
        return FW_UNREACH;
    }
    if (in_if >= 0 && d->type == DEV_ROUTER) {
        if (!nat_inside_out(d, in_if, ifidx, p))
            return FW_DROPPED;      /* no address left to translate to */
        if (!acl_check(d, ifidx, 1, p)) {
            *who = d;
            *who_ip = d->ifs[in_if].ip;
            g_admin = 1;
            return FW_UNREACH;
        }
    }
    uint32_t target = nh ? nh : p->dst;
    int first = d->type != DEV_PC && !arp_has(d, target);
    int rd, ri, proxy;
    path_add(d->name, d->ifs[ifidx].shortname);
    if (arp_resolve(d, ifidx, target, &rd, &ri, &proxy) < 0) {
        if (in_if < 0)
            g_src_fail = 1;
        return FW_DROPPED;
    }
    if (g_lossy && ++g_loss_ctr % 4 == 0)
        return FW_DROPPED;
    if (first) {
        /* IOS drops the packet that had to wait for ARP */
        if (arp_miss)
            *arp_miss = 1;
        return FW_DROPPED;
    }
    if (cap_on()) {
        uint8_t fr[1600];
        int len = cap_ip_frame(fr, arp_mac(d, target), if_mac(d, ifidx), p, ttl + g_ttl_off);
        cap_record(g_hop, g_nhop, fr, len);
    }
    Device *e = &LAB.devs[rd];
    return forward(e, ri, p, ttl, arp_miss, who, who_ip, hops + 1);
}

/* the address d sends from, toward dst */
static uint32_t source_for(Device *d, uint32_t dst)
{
    int ifidx, code;
    uint32_t nh;
    if (route_lookup(d, dst, &ifidx, &nh, &code) < 0)
        return 0;
    return d->ifs[ifidx].ip;
}

static int echo_id = 1;

/* the answer to a packet that reached `who` (as `at`, after any NAT): back to its sender */
static int answer(Device *who, const Packet *at, Device *src, uint32_t src_ip, int proto)
{
    Packet back = { at->dst, at->src, proto, at->dport, at->sport, 0, 1 };
    if (proto == P_ICMP && at->proto == P_ICMP)
        back.sport = back.dport = at->sport;
    if (proto == P_ICMP)
        back.itype = at->proto == P_ICMP ? 0 : 3;
    Device *b;
    uint32_t bip;
    buf_free(&path);
    g_routers = 0;
    int rst = forward(who, -1, &back, 255, NULL, &b, &bip, 0);
    return rst == FW_DELIVERED && b == src && back.dst == src_ip;
}

/* an error (unreachable, time exceeded) from `who` back to the sender: ICMP type and code */
static int g_silent;                        /* error_back sent nothing: no ip unreachables */

static int error_back(Device *who, uint32_t who_ip, const Packet *orig, Device *src, int type, int code)
{
    g_silent = 0;
    if (type == 3 && who)                   /* no ip unreachables on the port it came in by: silence */
        for (int i = 0; i < who->nif; i++)
            if (who->ifs[i].unreach_off && who->ifs[i].ip == who_ip && who_ip) {
                g_silent = 1;
                return 0;
            }
    Packet back = { who_ip, orig->src, P_ICMP, orig->sport, orig->sport, type, 0 };
    capx.inner = *orig;
    capx.inner_ttl = type == 11 ? 1 : g_wire_in;
    capx.icmp_code = code;
    Device *b;
    uint32_t bip;
    buf_free(&path);
    int rst = forward(who, -1, &back, 255, NULL, &b, &bip, 0);
    return rst == FW_DELIVERED && b == src;
}

void net_ping(Device *src, uint32_t dst, uint32_t src_ip, PingResult *r)
{
    memset(r, 0, sizeof *r);
    buf_free(&path);
    if (!src_ip)
        src_ip = source_for(src, dst);
    Device *who;
    uint32_t who_ip;
    int miss = 0;
    if (owns(src, dst)) {
        r->ok = 1;
        return;
    }
    if (!src_ip)
        return;
    g_src_fail = 0;
    g_admin = 0;
    Packet p = { src_ip, dst, P_ICMP, echo_id, echo_id, 8, 0 };
    echo_id = echo_id % 65000 + 1;
    static int seq;
    capx.echo_os = src->type == DEV_PC ? src->os : -1;
    capx.echo_seq = net_echo_seq ? net_echo_seq : ++seq & 0xffff;     /* Linux and macOS count each run */
    net_echo_seq = 0;
    Packet orig = p;
    int st = forward(src, -1, &p, 255, &miss, &who, &who_ip, 0);
    r->src_arp_fail = g_src_fail;
    r->arp_miss = miss;
    snprintf(r->path, sizeof r->path, "%s", path.s ? path.s : "");
    free(LAB.last_path);
    LAB.last_path = xstrdup(r->path);
    if (st == FW_DELIVERED) {
        r->ok = answer(who, &p, src, src_ip, P_ICMP);
        r->hops = 1;
        r->ttl = (who->type != DEV_PC ? 255 : who->os == OS_WINDOWS ? 128 : 64) - g_routers;
    } else if (st == FW_UNREACH) {
        r->unreachable = error_back(who, who_ip, &orig, src, 3, g_admin ? 13 : 1);
        r->admin = g_admin;
        r->hop_ip[0] = who_ip;
        r->from = who_ip;
    } else if (st == FW_TTL) {              /* a loop, or too far: time exceeded comes back */
        r->ttl_exceeded = error_back(who, who_ip, &orig, src, 11, 0);
        r->from = who_ip;
    }
    cap_tick(src->type == DEV_PC ? 1.0 : 0.002);    /* a PC pings once a second; IOS sends them back to back */
    buf_free(&path);
}

TcpConn net_last_conn;
int net_echo_seq;

static void tcp_seg(int flags, uint32_t seq, uint32_t ack, const void *data, int len)
{
    capx.tcp_flags = flags;
    capx.tcp_seq = seq;
    capx.tcp_ack = ack;
    capx.tcp_data = data;
    capx.tcp_len = len;
}

int net_connect(Device *src, uint32_t dst, int proto, int port, PingResult *r)
{
    memset(r, 0, sizeof *r);
    buf_free(&path);
    uint32_t src_ip = source_for(src, dst);
    if (owns(src, dst))
        return dev_listens(src, proto, port) ? 0 : 1;
    if (!src_ip)
        return 3;
    static int eph = 49152;
    static uint32_t isn = 0x3c1f9a07;
    eph = eph >= 65000 ? 49152 : eph + 1;
    isn = isn * 1103515245u + 12345u;
    uint32_t isn_c = isn, isn_s = isn * 2654435761u;
    int rc = 3;
    /* a connection tries a few times, as TCP does: ARP has time to finish
     * (each cold hop drops one try, there and back) */
    int tries = proto == P_UDP ? 4 : 7;  /* (a resolver gives up sooner than TCP's SYNs) */
    for (int attempt = 0; attempt < tries; attempt++) {
        if (attempt && !cap_hold)       /* each try waits longer: 1 s, 2, 4... (a capture sees it) */
            cap_tick((double)(1 << (attempt - 1 < 4 ? attempt - 1 : 4)));
        Packet p = { src_ip, dst, proto, eph, port, 0, 0 };
        Packet orig = p;
        Device *who;
        uint32_t who_ip;
        int miss = 0;
        g_admin = 0;
        buf_free(&path);
        tcp_seg(TH_SYN, isn_c, 0, NULL, 0);
        int st = forward(src, -1, &p, 255, &miss, &who, &who_ip, 0);
        if (miss)
            continue;
        if (st == FW_DELIVERED) {
            uint32_t reached = p.dst;   /* after any NAT on the way */
            tcp_seg(TH_SYN | TH_ACK, isn_s, isn_c + 1, NULL, 0);
            int ok = answer(who, &p, src, src_ip, proto);
            buf_free(&path);
            r->from = reached;
            if (ok) {
                net_last_conn = (TcpConn){ src, src_ip, dst, eph, port, isn_c, isn_s, isn_c + 1, isn_s + 1, who, p, 1 };
                if (proto == P_TCP && cap_on()) {   /* the handshake's third segment */
                    Packet a = { src_ip, dst, P_TCP, eph, port, 0, 1 };
                    Device *w2;
                    uint32_t w2ip;
                    tcp_seg(TH_ACK, isn_c + 1, isn_s + 1, NULL, 0);
                    forward(src, -1, &a, 255, NULL, &w2, &w2ip, 0);
                    buf_free(&path);
                }
                rc = 0;
                break;
            }
            continue;
        }
        if (st == FW_REFUSED) {
            int ok;
            if (proto == P_UDP)     /* no one on that port: ICMP says so */
                ok = error_back(who, p.dst, &p, src, 3, 3);
            else {
                tcp_seg(TH_RST | TH_ACK, 0, isn_c + 1, NULL, 0);
                ok = answer(who, &p, src, src_ip, proto);
            }
            buf_free(&path);
            rc = ok ? 1 : 3;
            break;
        }
        if (st == FW_UNREACH) {
            r->unreachable = error_back(who, who_ip, &orig, src, 3, g_admin ? 13 : 1);
            if (g_silent) {                 /* dropped without a word: TCP tries again */
                buf_free(&path);
                continue;
            }
            r->admin = g_admin;
            r->from = who_ip;
            buf_free(&path);
            rc = r->unreachable ? 2 : 3;
            break;
        }
    }
    tcp_seg(0, 0, 0, NULL, 0);
    buf_free(&path);
    return rc;
}

/* a segment of an open connection, for a capture to see: from the client, or back from the server */
void net_tcp_send(TcpConn *c, int from_server, int flags, const void *data, int len)
{
    if (!c->open || !cap_on())
        return;
    Device *w;
    uint32_t wip;
    int fin = flags & TH_FIN ? 1 : 0;
    if (!from_server) {
        Packet p = { c->src_ip, c->dst, P_TCP, c->sport, c->dport, 0, 1 };
        tcp_seg(flags, c->c_nxt, c->s_nxt, data, len);
        forward(c->src, -1, &p, 255, NULL, &w, &wip, 0);
        c->c_nxt += (uint32_t)(len + fin);
    } else {
        Packet p = { c->at.dst, c->at.src, P_TCP, c->at.dport, c->at.sport, 0, 1 };
        tcp_seg(flags, c->s_nxt, c->c_nxt, data, len);
        forward(c->who, -1, &p, 255, NULL, &w, &wip, 0);
        c->s_nxt += (uint32_t)(len + fin);
    }
    tcp_seg(0, 0, 0, NULL, 0);
    buf_free(&path);
}

void net_tcp_close(TcpConn *c)
{
    net_tcp_send(c, 0, TH_FIN | TH_ACK, NULL, 0);
    net_tcp_send(c, 1, TH_FIN | TH_ACK, NULL, 0);
    net_tcp_send(c, 0, TH_ACK, NULL, 0);
    c->open = 0;
}

/* a UDP request (and its answer, if rep) with these payloads: what a capture sees of DHCP's relay */
int net_udp_exchange(Device *src, uint32_t dst, int sport, int dport, const uint8_t *req, int rlen,
                     const uint8_t *rep, int plen)
{
    uint32_t src_ip = source_for(src, dst);
    if (!src_ip)
        return -1;
    CapCtx keep = capx;
    capx.req = req, capx.req_len = rlen, capx.rep = rep, capx.rep_len = plen;
    Packet p = { src_ip, dst, P_UDP, sport, dport, 0, 0 };
    Device *who;
    uint32_t wip;
    buf_free(&path);
    int st = forward(src, -1, &p, 255, NULL, &who, &wip, 0);
    if ((st == FW_DELIVERED || st == FW_REFUSED) && rep)
        answer(who, &p, src, src_ip, P_UDP);
    buf_free(&path);
    capx = keep;
    return st == FW_DELIVERED || st == FW_REFUSED ? 0 : -1;
}

void net_trace(Device *src, uint32_t dst, PingResult *r)
{
    memset(r, 0, sizeof *r);
    uint32_t src_ip = source_for(src, dst);
    if (!src_ip)
        return;
    /* IOS, Linux and macOS trace with UDP to high ports; Windows with ICMP echoes */
    int udp = src->type != DEV_PC || src->os != OS_WINDOWS;
    for (int ttl = 1; ttl <= 30; ttl++) {
        int reached = 0, unreach = 0;
        r->hops = ttl;
        for (int probe = 0; probe < 3; probe++) {
            buf_free(&path);
            Device *who;
            uint32_t who_ip;
            Packet p = { src_ip, dst, udp ? P_UDP : P_ICMP, udp ? 49152 + ttl * 3 + probe : 1,
                         33434 + ttl * 3 + probe, udp ? 0 : 8, 0 };     /* Windows: one echo id */
            capx.echo_os = src->type == DEV_PC ? src->os : -1;
            capx.echo_seq = (capx.echo_seq + 1) & 0xffff;
            Packet orig = p;
            g_admin = 0;
            int st = forward(src, -1, &p, ttl, NULL, &who, &who_ip, 0);
            if (st == FW_DROPPED)
                continue;
            int back;
            if (st == FW_DELIVERED && !udp)
                back = answer(who, &p, src, src_ip, P_ICMP);
            else
                back = error_back(who, st == FW_REFUSED || st == FW_DELIVERED ? p.dst : who_ip, &orig, src,
                                  st == FW_TTL ? 11 : 3, st == FW_TTL ? 0 : st == FW_UNREACH ? (g_admin ? 13 : 1) : 3);
            if (!back)
                continue;
            r->probes[ttl - 1] |= (unsigned char)(1 << probe);
            r->hop_ip[ttl - 1] = st == FW_REFUSED || st == FW_DELIVERED ? orig.dst : who_ip;
            reached |= st == FW_DELIVERED || st == FW_REFUSED;
            unreach |= st == FW_UNREACH;
        }
        if (reached) {
            r->ok = 1;
            break;
        }
        if (unreach) {
            r->unreachable = 1;
            break;
        }
    }
    buf_free(&path);
}

/* --- IPv6 --------------------------------------------------------------------------------------- */

static void nd_learn(Device *d, const uint8_t a[16], const uint8_t *mac, int ifidx)
{
    for (int i = 0; i < d->nnd; i++)
        if (!memcmp(d->nd[i].a, a, 16)) {
            memcpy(d->nd[i].mac, mac, 6);
            d->nd[i].ifidx = ifidx;
            d->nd[i].when = time(NULL);
            return;
        }
    d->nd = xrealloc(d->nd, (size_t)(d->nnd + 1) * sizeof *d->nd);
    Nd6 *e = &d->nd[d->nnd++];
    memcpy(e->a, a, 16);
    memcpy(e->mac, mac, 6);
    e->ifidx = ifidx;
    e->when = time(NULL);
}

static int if_owns6(const Device *e, int i, const uint8_t a[16])
{
    if (!(e->type == DEV_PC || v6_on(&e->ifs[i])) || !if_up(e, i))
        return 0;
    uint8_t ll[16];
    v6_ll(e, i, ll);
    if (!memcmp(ll, a, 16))
        return 1;
    uint8_t ad[4][16];
    int pl[4];
    int n = v6_addrs(e, i, ad, pl, 4);
    for (int k = 0; k < n; k++)
        if (!memcmp(ad[k], a, 16))
            return 1;
    return 0;
}

/* neighbor discovery: who on interface i's segment has target (a solicitation, an advertisement) */
static int nd_has(const Device *d, const uint8_t a[16])
{
    for (int k = 0; k < d->nnd; k++)
        if (!memcmp(d->nd[k].a, a, 16))
            return 1;
    return 0;
}

/* a Neighbor Solicitation (to the target's solicited-node group) or Advertisement, as bytes */
static int nd_frame(uint8_t *fr, int adv, const uint8_t *smac, const uint8_t src[16], const uint8_t *dmac,
                    const uint8_t dst[16], const uint8_t target[16], int router)
{
    uint8_t p[32], sn[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff }, mm[6] = { 0x33, 0x33, 0xff };
    memset(p, 0, sizeof p);
    p[0] = adv ? 136 : 135;
    if (adv)
        p[4] = (uint8_t)((router ? 0x80 : 0) | 0x60);     /* (router,) solicited, override */
    memcpy(p + 8, target, 16);
    p[24] = adv ? 2 : 1;            /* target or source link-layer address */
    p[25] = 1;
    memcpy(p + 26, smac, 6);
    if (!adv) {
        memcpy(sn + 13, target + 13, 3);
        memcpy(mm + 3, target + 13, 3);
        dst = sn;
        dmac = mm;
    }
    return cap_ip6_frame(fr, dmac, smac, src, dst, 255, 58, p, 32, 0);
}

static int nd_resolve(Device *d, int i, const uint8_t target[16], int *rdev, int *rif)
{
    Flood f;
    int fresh = cap_on() && !nd_has(d, target);
    uint8_t myll[16];
    v6_ll(d, i, myll);
    flood(d, i, &f);
    if (fresh) {
        uint8_t fr[200];
        flood_record(&f, fr, nd_frame(fr, 0, if_mac(d, i), myll, NULL, NULL, target, 0));
    }
    int hit = -1;
    for (int k = 0; k < f.nn && hit < 0; k++) {
        Node *n = &f.n[k];
        if (n->endpoint < 0 || &LAB.devs[n->dev] == d)
            continue;
        if (if_owns6(&LAB.devs[n->dev], n->endpoint, target))
            hit = k;
    }
    if (hit < 0) {
        free(f.n);
        return -1;
    }
    Node *h = &f.n[hit];
    Device *e = &LAB.devs[h->dev];
    const uint8_t *smac = d->ifs[i].kind == IF_SUB ? d->ifs[d->ifs[i].parent].mac : d->ifs[i].mac;
    const uint8_t *emac = e->ifs[h->endpoint].mac;
    for (int k = 0; k < f.nn; k++) {
        Node *n = &f.n[k];
        if (n->endpoint == -1 && n->port >= 0 && LAB.devs[n->dev].type == DEV_SWITCH)
            mac_learn(&LAB.devs[n->dev], smac, n->vlan, n->port);
    }
    for (int x = hit; x > 0; x = f.n[x].parent) {
        Node *n = &f.n[x];
        if (n->endpoint == -2) {
            if (!psec_allow(&LAB.devs[n->dev], n->port, emac, n->vlan)) {
                free(f.n);
                return -1;
            }
            mac_learn(&LAB.devs[n->dev], emac, n->vlan, n->port);
        }
    }
    path_through(&f, hit);
    if (cap_on()) {
        hop_chain(&f, hit);
        if (fresh) {
            uint8_t fr[200];
            CapPt back[96];
            int len = nd_frame(fr, 1, emac, target, if_mac(d, i), myll, target, e->type == DEV_ROUTER);
            cap_record(back, hop_back(back), fr, len);
        }
    }
    *rdev = h->dev;
    *rif = h->endpoint;
    nd_learn(d, target, emac, i);
    uint8_t ll[16];
    v6_ll(d, i, ll);
    nd_learn(e, ll, smac, h->endpoint);
    free(f.n);
    return 0;
}

static int g6_code;
static int g6_off;          /* the sender's hop limit less forward6()'s 64 */

static const uint8_t *nd_mac(const Device *d, const uint8_t a[16])
{
    static const uint8_t none[6];
    for (int k = 0; k < d->nnd; k++)
        if (!memcmp(d->nd[k].a, a, 16))
            return d->nd[k].mac;
    return none;
}

/*
 * An IPv6 packet from src6 to dst at d (in on in_if, or -1 at its source).
 * *who: who delivered or refused it; who6: the address an error came from.
 */
static int forward6(Device *d, int in_if, const uint8_t dst[16], int hlim, Device **who, uint8_t who6[16],
                    int hops)
{
    if (in_if < 0)
        g6_off = hlim == 64 && d->type == DEV_PC && d->os == OS_WINDOWS ? 64 : 0;
    if (v6_owns(d, dst)) {
        *who = d;
        memcpy(who6, dst, 16);
        return FW_DELIVERED;
    }
    if (in_if >= 0) {
        if (d->type != DEV_ROUTER || !d->v6_routing)
            return FW_DROPPED;      /* a host, or a router not forwarding IPv6 */
        if (--hlim <= 0) {
            *who = d;
            v6_ll(d, in_if, who6);
            uint8_t ad[4][16];
            int pl[4];
            if (v6_addrs(d, in_if, ad, pl, 4))
                memcpy(who6, ad[0], 16);
            return FW_TTL;
        }
        g_routers++;
    }
    if (hops > 30)
        return FW_DROPPED;
    int ifidx, has_nh;
    uint8_t nh[16];
    if (v6_lookup(d, dst, &ifidx, nh, &has_nh) < 0) {
        if (in_if < 0)
            return FW_DROPPED;
        *who = d;
        uint8_t ad[4][16];
        int pl[4];
        v6_ll(d, in_if, who6);
        if (v6_addrs(d, in_if, ad, pl, 4))
            memcpy(who6, ad[0], 16);
        g6_code = 0;
        return FW_UNREACH;
    }
    path_add(d->name, d->ifs[ifidx].shortname);
    int rd, ri;
    if (nd_resolve(d, ifidx, has_nh ? nh : dst, &rd, &ri) < 0) {
        if (in_if < 0) {
            g_src_fail = 1;
            return FW_DROPPED;
        }
        /* nobody answered the solicitation: address unreachable */
        *who = d;
        uint8_t ad[4][16];
        int pl[4];
        v6_ll(d, in_if, who6);
        if (v6_addrs(d, in_if, ad, pl, 4))
            memcpy(who6, ad[0], 16);
        g6_code = 3;
        return FW_UNREACH;
    }
    if (cap_on()) {
        uint8_t fr[300];
        int len = cap_v6_packet(fr, nd_mac(d, has_nh ? nh : dst), if_mac(d, ifidx), dst, hlim + g6_off);
        cap_record(g_hop, g_nhop, fr, len);
    }
    return forward6(&LAB.devs[rd], ri, dst, hlim, who, who6, hops + 1);
}

/* the source address d uses toward dst: a global address of the way out (its link-local for one) */
static int source6(Device *d, const uint8_t dst[16], uint8_t src[16])
{
    int ifidx, has_nh;
    uint8_t nh[16];
    if (v6_lookup(d, dst, &ifidx, nh, &has_nh) < 0)
        return -1;
    uint8_t ad[4][16];
    int pl[4];
    if (v6_addrs(d, ifidx, ad, pl, 4) && !(dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80))
        memcpy(src, ad[0], 16);
    else
        v6_ll(d, ifidx, src);
    return 0;
}

void net_ping6(Device *src, const uint8_t dst[16], PingResult *r)
{
    memset(r, 0, sizeof *r);
    buf_free(&path);
    if (v6_owns(src, dst)) {
        r->ok = 1;
        return;
    }
    uint8_t me[16];
    if (source6(src, dst, me) < 0)
        return;
    g_src_fail = 0;
    g_routers = 0;
    g6_code = 0;
    Device *who;
    uint8_t w6[16];
    static int seq6;
    memset(&cap6, 0, sizeof cap6);
    memcpy(cap6.src, me, 16);
    cap6.type = 128;
    cap6.id = src->type == DEV_PC ? (src->os == OS_WINDOWS ? 1 : 0x2f41) : 0x1d;
    cap6.seq = net_echo_seq ? net_echo_seq & 0xffff : ++seq6 & 0xffff;
    net_echo_seq = 0;
    cap6.os = src->type == DEV_PC ? src->os : -1;
    int st = forward6(src, -1, dst, 64, &who, w6, 0);
    r->src_arp_fail = g_src_fail;
    snprintf(r->path, sizeof r->path, "%s", path.s ? path.s : "");
    free(LAB.last_path);
    LAB.last_path = xstrdup(r->path);
    if (st == FW_DELIVERED) {
        int routers = g_routers;
        buf_free(&path);
        Device *b;
        uint8_t b6[16];
        memcpy(cap6.src, dst, 16);
        cap6.type = 129;
        r->ok = forward6(who, -1, me, 64, &b, b6, 0) == FW_DELIVERED && b == src;
        r->ttl = (who->type == DEV_PC && who->os == OS_WINDOWS ? 128 : 64) - routers;
    } else if (st == FW_UNREACH) {
        buf_free(&path);
        Device *b;
        uint8_t b6[16];
        memcpy(cap6.isrc, me, 16);
        memcpy(cap6.idst, dst, 16);
        cap6.itype = 128;
        cap6.ihl = 64;
        memcpy(cap6.src, w6, 16);
        cap6.type = 1;
        cap6.code = g6_code;
        r->unreachable = forward6(who, -1, me, 64, &b, b6, 0) == FW_DELIVERED && b == src;
        memcpy(r->from6, w6, 16);
        r->code6 = g6_code;
    }
    cap_tick(src->type == DEV_PC ? 1.0 : 0.002);
    buf_free(&path);
}

void net_trace6(Device *src, const uint8_t dst[16], PingResult *r, uint8_t hops[][16])
{
    memset(r, 0, sizeof *r);
    uint8_t me[16];
    if (source6(src, dst, me) < 0)
        return;
    for (int hl = 1; hl <= 30; hl++) {
        r->hops = hl;
        buf_free(&path);
        Device *who;
        uint8_t w6[16];
        g6_code = 0;
        int icmp = src->type == DEV_PC && src->os == OS_WINDOWS;     /* Windows probes with echoes */
        memset(&cap6, 0, sizeof cap6);
        memcpy(cap6.src, me, 16);
        cap6.type = icmp ? 128 : 0;
        cap6.id = 1;
        cap6.seq = hl;
        cap6.os = icmp ? OS_WINDOWS : -1;
        cap6.sport = 49152 + hl;
        cap6.dport = 33434 + hl;
        int st = forward6(src, -1, dst, hl, &who, w6, 0);
        if (st == FW_DROPPED)
            continue;
        Device *b;
        uint8_t b6[16];
        buf_free(&path);
        memcpy(cap6.isrc, me, 16);
        memcpy(cap6.idst, dst, 16);
        cap6.itype = icmp ? 128 : 0;
        cap6.isport = cap6.sport;
        cap6.idport = cap6.dport;
        cap6.ihl = 1;
        memcpy(cap6.src, st == FW_DELIVERED ? dst : w6, 16);
        cap6.type = st == FW_TTL ? 3 : st == FW_DELIVERED ? (icmp ? 129 : 1) : 1;
        cap6.code = st == FW_TTL ? 0 : st == FW_DELIVERED ? (icmp ? 0 : 4) : g6_code;
        if (forward6(who, -1, me, 64, &b, b6, 0) != FW_DELIVERED || b != src)
            continue;
        r->probes[hl - 1] = 7;
        memcpy(hops[hl - 1], st == FW_DELIVERED ? dst : w6, 16);
        if (st == FW_DELIVERED) {
            r->ok = 1;
            break;
        }
        if (st == FW_UNREACH) {
            r->unreachable = 1;
            r->code6 = g6_code;
            break;
        }
    }
    buf_free(&path);
}

/* --- CDP --------------------------------------------------------------------------------------------- */

int cdp_neighbor(const Device *d, int i, const Device **nd, int *nif)
{
    const Iface *f = &d->ifs[i];
    if (!d->cdp || f->cdp_off || f->kind != IF_PHYS || !if_up(d, i) || f->peer_dev < 0)
        return 0;
    const Device *p = &LAB.devs[f->peer_dev];
    if (p->type == DEV_PC || !p->cdp || p->ifs[f->peer_if].cdp_off)
        return 0;
    *nd = p;
    *nif = f->peer_if;
    return 1;
}

/* --- what changed: the log messages IOS prints --------------------------------------------------------- */

enum { S_EXISTS = 1, S_LINK = 2, S_PROTO = 4, S_SHUT = 8, S_NATIVE_MM = 16, S_DUPLEX_MM = 32 };

static unsigned char state_of(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    unsigned char st = 0;
    if (!f->exists)
        return 0;
    st |= S_EXISTS;
    if (if_link_up(d, i))
        st |= S_LINK;
    if (if_up(d, i))
        st |= S_PROTO;
    if (f->shutdown)
        st |= S_SHUT;
    if (duplex_mismatch(d, i))
        st |= S_DUPLEX_MM;
    if (d->type == DEV_SWITCH && f->kind == IF_PHYS && f->peer_dev >= 0 && (st & S_PROTO) &&
        sw_oper_mode(d, i) == SW_TRUNK) {
        const Device *p = &LAB.devs[f->peer_dev];
        if (p->type == DEV_SWITCH && sw_oper_mode(p, f->peer_if) == SW_TRUNK &&
            p->ifs[f->peer_if].native_vlan != f->native_vlan)
            st |= S_NATIVE_MM;
    }
    return st;
}

void if_snapshot(unsigned char *st)
{
    for (int d = 0; d < LAB.ndev; d++)
        for (int i = 0; i < MAX_IF; i++)
            st[d * MAX_IF + i] = i < LAB.devs[d].nif ? state_of(&LAB.devs[d], i) : 0;
}

void if_report(const unsigned char *before)
{
    if (net_quiet)
        return;
    for (int di = 0; di < LAB.ndev; di++) {
        Device *d = &LAB.devs[di];
        if (d->type == DEV_PC)
            continue;
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            unsigned char a = before[di * MAX_IF + i], b = state_of(d, i);
            if (a == b || f->kind == IF_SUB)
                continue;
            const char *n = f->name;
            int linkchg = (a & S_LINK) != (b & S_LINK) || ((a & S_SHUT) != (b & S_SHUT));
            if (!(a & S_EXISTS) && (b & S_EXISTS)) {
                /* created: a loopback, a VLAN interface */
                if (b & S_LINK)
                    dev_log_later(d, 300, "%%LINK-3-UPDOWN: Interface %s, changed state to up", n);
                if (b & S_PROTO)
                    dev_log_later(d, 1300, "%%LINEPROTO-5-UPDOWN: Line protocol on Interface %s, changed state to up", n);
                continue;
            }
            if (!(b & S_EXISTS))
                continue;
            if (linkchg) {
                if ((b & S_SHUT) && !(a & S_SHUT))
                    dev_log_later(d, 300, "%%LINK-5-CHANGED: Interface %s, changed state to administratively down", n);
                else if (b & S_LINK)
                    dev_log_later(d, 800, "%%LINK-3-UPDOWN: Interface %s, changed state to up", n);
                else if (!(a & S_SHUT) || d->type == DEV_ROUTER)
                    dev_log_later(d, 800, "%%LINK-3-UPDOWN: Interface %s, changed state to down", n);
            }
            if ((a & S_PROTO) != (b & S_PROTO))
                dev_log_later(d, (b & S_SHUT) ? 1300 : 1800,
                              "%%LINEPROTO-5-UPDOWN: Line protocol on Interface %s, changed state to %s", n,
                              (b & S_PROTO) ? "up" : "down");
            if ((b & S_DUPLEX_MM) && !(a & S_DUPLEX_MM))
                f->duplex_since = time(NULL);
            else if (!(b & S_DUPLEX_MM))
                f->duplex_since = 0;
            if ((b & S_DUPLEX_MM) && !(a & S_DUPLEX_MM) && d->cdp && !f->cdp_off) {
                Device *p = &LAB.devs[f->peer_dev];
                Iface *q = &p->ifs[f->peer_if];
                if (p->type != DEV_PC && p->cdp && !q->cdp_off) {
                    int full = eff_duplex_full(d, i);
                    dev_log_later(d, 3000,
                                  "%%CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on %s (not %s duplex), with %s %s (%s duplex).",
                                  n, full ? "half" : "full", p->hostname, q->name, full ? "half" : "full");
                }
            }
            if ((b & S_NATIVE_MM) && !(a & S_NATIVE_MM)) {
                Device *p = &LAB.devs[f->peer_dev];
                Iface *q = &p->ifs[f->peer_if];
                dev_log_later(d, 2500,
                              "%%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on %s (%d), with %s %s (%d).",
                              n, f->native_vlan, p->hostname, q->name, q->native_vlan);
            }
        }
    }
}

