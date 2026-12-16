/*
 * OSPFv2, as the CCNA needs it: one process per router, networks and
 * interfaces in areas, the router ID, passive interfaces, costs, DR/BDR on
 * broadcast segments, point-to-point links, default-information originate.
 *
 * Nothing is flooded: netsim sees the whole lab, so it works out who would
 * be neighbors (same segment, area, subnet, timers, network type, distinct
 * router IDs), elects DR and BDR, and runs SPF over routers and transit
 * networks the way the LSDB would let each router do it. Elections do not
 * remember who was first (real DRs are not preempted).
 */
#define _POSIX_C_SOURCE 200809L
#include "netsim.h"

#include <stdlib.h>
#include <string.h>

/* --- what runs where ------------------------------------------------------------------ */

int ospf_enabled_if(const Device *d, int i, long *area)
{
    const Iface *f = &d->ifs[i];
    if (!d->ospf.pid || !f->exists || !f->ip_set || f->kind == IF_NIC)
        return 0;
    if (f->ospf_area >= 0 && f->ospf_pid == d->ospf.pid) {
        *area = f->ospf_area;
        return 1;
    }
    /* network statements: the most specific one that matches */
    int best = -1, bits = 33;
    for (int k = 0; k < d->ospf.nnets; k++) {
        const OspfNet *n = &d->ospf.nets[k];
        if ((f->ip & ~n->wild) == (n->net & ~n->wild)) {
            int w = 0;
            for (uint32_t x = n->wild; x; x >>= 1)
                w += (int)(x & 1);
            if (w < bits) {
                bits = w;
                best = k;
            }
        }
    }
    if (best < 0)
        return 0;
    *area = d->ospf.nets[best].area;
    return 1;
}

static int passive(const Device *d, int i)
{
    return d->ospf.passive_default ? !d->ospf.passive[i] : d->ospf.passive[i];
}

int ospf_if_cost(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->ospf_cost)
        return f->ospf_cost;
    if (f->kind == IF_LOOP)
        return 1;
    int par = f->kind == IF_SUB ? f->parent : i;
    long bw = !strncmp(d->ifs[par].name, "Gig", 3) ? 1000000 : 100000;     /* kb/s */
    if (d->ifs[par].speed[0])
        bw = atol(d->ifs[par].speed) * 1000;
    long ref = (d->ospf.ref_bw ? d->ospf.ref_bw : 100) * 1000;
    long c = ref / bw;
    return c < 1 ? 1 : c > 65535 ? 65535 : (int)c;
}

uint32_t ospf_rid(Device *d)
{
    if (!d->ospf.pid)
        return 0;
    if (d->ospf.rid)
        return d->ospf.rid;
    uint32_t r = d->ospf.rid_cfg;
    if (!r) {
        /* the highest loopback address, else the highest address on an up interface */
        for (int pass = 0; pass < 2 && !r; pass++)
            for (int i = 0; i < d->nif; i++) {
                const Iface *f = &d->ifs[i];
                if (!f->exists || !f->ip_set || !if_up(d, i))
                    continue;
                if ((pass == 0) != (f->kind == IF_LOOP))
                    continue;
                if (f->ip > r)
                    r = f->ip;
            }
    }
    if (r) {
        d->ospf.rid = r;
        d->ospf.started = time(NULL);
    }
    return r;
}

/*
 * DR and BDR are not preempted: once elected they keep the job while
 * they stay on the segment, whatever priority or router ID comes along.
 * held[] remembers who has it (by device and interface).
 */
typedef struct {
    int dev, ifidx, role;
} Held;
static Held *held;
static int nheld;

static void release(int dev)
{
    for (int k = 0; k < nheld; k++)
        if (held[k].dev == dev)
            held[k--] = held[--nheld];
}

void ospf_clear(Device *d)
{
    release(dev_index(d));
    d->ospf.rid = 0;
    ospf_rid(d);
}

/* --- the interfaces OSPF uses, and who sees whom ------------------------------------------ */

typedef struct {
    int dev, ifidx;
    uint32_t rid;
    long area;
    int prio, p2p, hello, dead;
    int role;               /* 0 DROTHER, 1 DR, 2 BDR, 3 point-to-point */
    uint32_t dr, dr_ip, bdr, bdr_ip;
    int nn;
    int nbr[16];            /* indexes into the table: its neighbors (2WAY or better) */
} OI;

static OI *T;
static int NT;

static int dead_of(const Iface *f)
{
    return f->ospf_dead_set ? f->ospf_dead : 4 * (f->ospf_hello ? f->ospf_hello : 10);
}

static int find_oi(int dev, int ifidx)
{
    for (int k = 0; k < NT; k++)
        if (T[k].dev == dev && T[k].ifidx == ifidx)
            return k;
    return -1;
}

static void build(void)
{
    free(T);
    T = NULL;
    NT = 0;
    for (int di = 0; di < LAB.ndev; di++) {
        Device *d = &LAB.devs[di];
        if (d->type != DEV_ROUTER || !d->ospf.pid)
            continue;
        uint32_t rid = ospf_rid(d);
        if (!rid)
            continue;
        for (int i = 0; i < d->nif; i++) {
            long area;
            if (!ospf_enabled_if(d, i, &area) || !if_up(d, i) || passive(d, i) || d->ifs[i].kind == IF_LOOP)
                continue;
            const Iface *f = &d->ifs[i];
            T = xrealloc(T, (size_t)(NT + 1) * sizeof *T);
            OI *o = &T[NT++];
            memset(o, 0, sizeof *o);
            o->dev = di;
            o->ifidx = i;
            o->rid = rid;
            o->area = area;
            o->prio = f->ospf_prio;
            o->p2p = f->ospf_p2p;
            o->hello = f->ospf_hello ? f->ospf_hello : 10;
            o->dead = dead_of(f);
        }
    }
    /* neighbors: on the same segment, and agreeing on everything a hello carries */
    for (int a = 0; a < NT; a++) {
        OI *x = &T[a];
        Device *d = &LAB.devs[x->dev];
        int pd[64], pi[64];
        int np = segment_peers(d, x->ifidx, pd, pi, 64);
        for (int k = 0; k < np && x->nn < 16; k++) {
            int b = find_oi(pd[k], pi[k]);
            if (b < 0)
                continue;
            OI *y = &T[b];
            const Iface *fx = &d->ifs[x->ifidx], *fy = &LAB.devs[y->dev].ifs[y->ifidx];
            /* (a network type mismatch still makes neighbors: hellos do not carry the
             * type. It breaks the routes, not the adjacency.) */
            if (y->area != x->area || y->hello != x->hello || y->dead != x->dead || y->rid == x->rid)
                continue;
            if ((!x->p2p || !y->p2p) && (fx->mask != fy->mask || (fx->ip & fx->mask) != (fy->ip & fy->mask)))
                continue;
            x->nbr[x->nn++] = b;
        }
    }
    /* DR and BDR, as each interface sees its segment */
    Held *old = held;
    int nold = nheld;
    held = NULL;
    nheld = 0;
    for (int a = 0; a < NT; a++) {
        OI *x = &T[a];
        if (x->p2p) {
            x->role = 3;
            continue;
        }
        int cand[17], nc = 0;
        if (x->prio > 0)
            cand[nc++] = a;
        for (int k = 0; k < x->nn; k++)
            if (T[x->nbr[k]].prio > 0)
                cand[nc++] = x->nbr[k];
        /* who holds the jobs from before (still here, still eligible) */
        int hdr = -1, hbdr = -1;
        /* (two segments that meet, each with its DR: the better one stays DR) */
        for (int k = 0; k < nc; k++)
            for (int h = 0; h < nold; h++)
                if (old[h].dev == T[cand[k]].dev && old[h].ifidx == T[cand[k]].ifidx) {
                    int *slot = old[h].role == 1 ? &hdr : &hbdr;
                    OI *c = &T[cand[k]];
                    if (*slot < 0 || c->prio > T[*slot].prio || (c->prio == T[*slot].prio && c->rid > T[*slot].rid))
                        *slot = cand[k];
                }
        if (hbdr == hdr)
            hbdr = -1;
        /* the DR stays; without one the BDR takes over; without either, the best */
        int dr = hdr >= 0 ? hdr : hbdr, bdr = hdr >= 0 ? hbdr : -1;
        if (dr < 0)
            for (int k = 0; k < nc; k++) {
                OI *c = &T[cand[k]];
                if (dr < 0 || c->prio > T[dr].prio || (c->prio == T[dr].prio && c->rid > T[dr].rid))
                    dr = cand[k];
            }
        if (bdr < 0)
            for (int k = 0; k < nc; k++) {
                if (cand[k] == dr)
                    continue;
                OI *c = &T[cand[k]];
                if (bdr < 0 || c->prio > T[bdr].prio || (c->prio == T[bdr].prio && c->rid > T[bdr].rid))
                    bdr = cand[k];
            }
        /* alone on its segment: DR of nothing until someone comes */
        if (!x->nn) {
            x->role = x->prio > 0 ? 1 : 0;
            if (x->prio > 0) {
                x->dr = x->rid;
                x->dr_ip = LAB.devs[x->dev].ifs[x->ifidx].ip;
            }
        } else {
            x->role = dr == a ? 1 : bdr == a ? 2 : 0;
            if (dr >= 0) {
                x->dr = T[dr].rid;
                x->dr_ip = LAB.devs[T[dr].dev].ifs[T[dr].ifidx].ip;
            }
            if (bdr >= 0) {
                x->bdr = T[bdr].rid;
                x->bdr_ip = LAB.devs[T[bdr].dev].ifs[T[bdr].ifidx].ip;
            }
        }
        if (x->role == 1 || x->role == 2) {
            held = xrealloc(held, (size_t)(nheld + 1) * sizeof *held);
            held[nheld++] = (Held){ x->dev, x->ifidx, x->role };
        }
    }
    free(old);
}

/* the state x has with its neighbor y: 1 FULL, 0 2WAY */
static int full(const OI *x, const OI *y)
{
    if (x->p2p)
        return 1;
    if (!x->dr)
        return 0;
    return x->role == 1 || x->role == 2 || y->role == 1 || y->role == 2;
}

int ospf_neighbors(OspfNbr *out, int max)
{
    build();
    int n = 0;
    for (int a = 0; a < NT; a++)
        for (int k = 0; k < T[a].nn && n < max; k++) {
            OI *x = &T[a], *y = &T[T[a].nbr[k]];
            out[n++] = (OspfNbr){ x->dev, x->ifidx, y->dev, y->ifidx, y->rid, full(x, y), y->role };
        }
    return n;
}

int ospf_role(const Device *d, int i, uint32_t *dr, uint32_t *dr_ip, uint32_t *bdr, uint32_t *bdr_ip)
{
    build();
    int k = find_oi(dev_index(d), i);
    if (k < 0)
        return -1;
    *dr = T[k].dr;
    *dr_ip = T[k].dr_ip;
    *bdr = T[k].bdr;
    *bdr_ip = T[k].bdr_ip;
    return T[k].role;
}

/* --- SPF ---------------------------------------------------------------------------------------------- */

/*
 * Nodes: one per router, one per transit network (a broadcast segment
 * with a DR and two routers on it, named by the DR's interface). A route's
 * first hops are carried along (equal costs: up to four).
 */
typedef struct {
    int is_net;
    int dev;                /* router: its device; network: the DR's device */
    int ifidx;              /* network: the DR's interface */
    long dist;
    int done;
    int nhop;
    uint32_t nh[4];
    int nif[4];
} Node;

static int node_of(Node *n, int nn, int is_net, int dev, int ifidx)
{
    for (int k = 0; k < nn; k++)
        if (n[k].is_net == is_net && n[k].dev == dev && (!is_net || n[k].ifidx == ifidx))
            return k;
    return -1;
}

static void add_hop(Node *n, uint32_t nh, int ifidx)
{
    for (int k = 0; k < n->nhop; k++)
        if (n->nh[k] == nh && n->nif[k] == ifidx)
            return;
    if (n->nhop < 4) {
        n->nh[n->nhop] = nh;
        n->nif[n->nhop] = ifidx;
        n->nhop++;
    }
}

/* the transit network an interface is on (the index of its DR's interface), or -1 */
static int transit(int a)
{
    OI *x = &T[a];
    if (x->p2p || !x->dr)
        return -1;
    int any_full = 0;
    for (int k = 0; k < x->nn; k++)
        if (full(x, &T[x->nbr[k]]))
            any_full = 1;
    if (!any_full)
        return -1;
    if (x->role == 1)
        return a;
    for (int k = 0; k < x->nn; k++)
        if (T[x->nbr[k]].role == 1)
            return x->nbr[k];
    return -1;
}

static void relax(Node *nodes, int from, int to, long cost, uint32_t nh, int ifidx, int src)
{
    Node *f = &nodes[from], *t = &nodes[to];
    long nd = f->dist + cost;
    if (t->done)
        return;
    if (t->dist < 0 || nd < t->dist) {
        t->dist = nd;
        t->nhop = 0;
    } else if (nd != t->dist)
        return;
    if (from == src) {
        add_hop(t, nh, ifidx);
    } else {
        for (int k = 0; k < f->nhop; k++)
            add_hop(t, f->nh[k], f->nif[k]);
    }
}

typedef struct {
    uint32_t net, mask;
    long dist;
    int nhop;
    uint32_t nh[4];
    int nif[4];
    int ia, e2;
} Found;

static void found_add(Found *fs, int *nf, int max, uint32_t net, uint32_t mask, long dist, const Node *via,
                      uint32_t nh0, int if0, int ia, int e2)
{
    for (int k = 0; k < *nf; k++) {
        Found *f = &fs[k];
        if (f->net != net || f->mask != mask)
            continue;
        if (dist > f->dist)
            return;
        if (dist < f->dist) {
            f->dist = dist;
            f->nhop = 0;
        }
        if (via)
            for (int h = 0; h < via->nhop && f->nhop < 4; h++) {
                int dup = 0;
                for (int q = 0; q < f->nhop; q++)
                    if (f->nh[q] == via->nh[h])
                        dup = 1;
                if (!dup) {
                    f->nh[f->nhop] = via->nh[h];
                    f->nif[f->nhop++] = via->nif[h];
                }
            }
        f->ia &= ia;
        return;
    }
    if (*nf >= max)
        return;
    Found *f = &fs[(*nf)++];
    memset(f, 0, sizeof *f);
    f->net = net;
    f->mask = mask;
    f->dist = dist;
    f->ia = ia;
    f->e2 = e2;
    if (via)
        for (int h = 0; h < via->nhop; h++) {
            f->nh[f->nhop] = via->nh[h];
            f->nif[f->nhop++] = via->nif[h];
        }
    else {
        f->nh[0] = nh0;
        f->nif[0] = if0;
        f->nhop = 1;
    }
}

/* the areas a router has interfaces in */
static int in_area(const Device *d, long area)
{
    for (int i = 0; i < d->nif; i++) {
        long a;
        if (ospf_enabled_if(d, i, &a) && a == area && if_up(d, i))
            return 1;
    }
    return 0;
}

typedef struct {
    int dev;
    uint32_t net, mask;
    time_t since;
} Seen;

static Seen *seen;
static int nseen;
time_t ospf_topo_time;      /* the last time adjacencies changed (or the lab loaded) */

void ospf_forget(void)
{
    nheld = 0;
    nseen = 0;
    ospf_topo_time = time(NULL);
}

/* when a route first appeared (its age in show ip route) */
static time_t route_since(int dev, uint32_t net, uint32_t mask, int *mark)
{
    for (int k = 0; k < nseen; k++)
        if (seen[k].dev == dev && seen[k].net == net && seen[k].mask == mask) {
            mark[k] = 1;
            return seen[k].since;
        }
    seen = xrealloc(seen, (size_t)(nseen + 1) * sizeof *seen);
    seen[nseen] = (Seen){ dev, net, mask, ospf_topo_time ? ospf_topo_time : time(NULL) };
    return seen[nseen++].since;
}

int ospf_routes(const Device *dd, Route *out, int max)
{
    Device *d = (Device *)dd;
    if (!d->ospf.pid || !ospf_rid(d))
        return 0;
    build();
    int me = dev_index(d);
    int old = nseen;
    /* nodes: routers with OSPF, and transit networks */
    int cap = LAB.ndev + NT + 1, nn = 0;
    Node *nodes = xcalloc((size_t)cap, sizeof *nodes);
    for (int di = 0; di < LAB.ndev; di++)
        if (LAB.devs[di].type == DEV_ROUTER && LAB.devs[di].ospf.pid && LAB.devs[di].ospf.rid)
            nodes[nn++] = (Node){ 0, di, -1, -1, 0, 0, { 0 }, { 0 } };
    for (int a = 0; a < NT; a++)
        if (transit(a) == a)
            nodes[nn++] = (Node){ 1, T[a].dev, T[a].ifidx, -1, 0, 0, { 0 }, { 0 } };
    int src = node_of(nodes, nn, 0, me, -1);
    if (src < 0) {
        free(nodes);
        return 0;
    }
    nodes[src].dist = 0;
    for (;;) {
        int u = -1;
        for (int k = 0; k < nn; k++)
            /* (at equal distance, networks first: their edges cost 0, and a router
             * they lead to may still gain an equal path) */
            if (!nodes[k].done && nodes[k].dist >= 0 &&
                (u < 0 || nodes[k].dist < nodes[u].dist ||
                 (nodes[k].dist == nodes[u].dist && nodes[k].is_net && !nodes[u].is_net)))
                u = k;
        if (u < 0)
            break;
        nodes[u].done = 1;
        if (!nodes[u].is_net) {
            /* a router: to its p2p neighbors and its transit networks */
            for (int a = 0; a < NT; a++) {
                if (T[a].dev != nodes[u].dev)
                    continue;
                OI *x = &T[a];
                long c = ospf_if_cost(&LAB.devs[x->dev], x->ifidx);
                if (x->p2p) {
                    for (int k = 0; k < x->nn; k++) {
                        OI *y = &T[x->nbr[k]];
                        if (!y->p2p)
                            continue;   /* a type mismatch: the LSAs do not match up */
                        int v = node_of(nodes, nn, 0, y->dev, -1);
                        if (v >= 0)
                            relax(nodes, u, v, c, LAB.devs[y->dev].ifs[y->ifidx].ip, x->ifidx, src);
                    }
                    continue;
                }
                int t = transit(a);
                if (t < 0)
                    continue;
                int v = node_of(nodes, nn, 1, T[t].dev, T[t].ifidx);
                if (v >= 0)
                    relax(nodes, u, v, c, 0, x->ifidx, src);
            }
        } else {
            /* a network: to every router FULL on it, at no cost */
            int dr = find_oi(nodes[u].dev, nodes[u].ifidx);
            int members[17], nm = 0;
            members[nm++] = dr;
            for (int k = 0; k < T[dr].nn; k++)
                members[nm++] = T[dr].nbr[k];
            for (int k = 0; k < nm; k++) {
                OI *y = &T[members[k]];
                if (y->p2p)
                    continue;
                int v = node_of(nodes, nn, 0, y->dev, -1);
                if (v < 0)
                    continue;
                uint32_t nh = LAB.devs[y->dev].ifs[y->ifidx].ip;
                if (u != src && nodes[u].nhop && nodes[u].nh[0] == 0) {
                    /* first hop is this network: the next hop is the router on it */
                    Node *t = &nodes[v];
                    long nd = nodes[u].dist;
                    if (t->done)
                        continue;
                    if (t->dist < 0 || nd < t->dist) {
                        t->dist = nd;
                        t->nhop = 0;
                    } else if (nd != t->dist)
                        continue;
                    for (int h = 0; h < nodes[u].nhop; h++)
                        add_hop(t, nh, nodes[u].nif[h]);
                } else {
                    relax(nodes, u, v, 0, 0, 0, src);
                }
            }
        }
    }
    /* prefixes: each router's OSPF interfaces (and a default, if it originates one) */
    Found fs[128];
    int nf = 0;
    for (int k = 0; k < nn; k++) {
        if (nodes[k].is_net || nodes[k].dist < 0 || k == src)
            continue;
        Device *r = &LAB.devs[nodes[k].dev];
        for (int i = 0; i < r->nif; i++) {
            long area;
            if (!ospf_enabled_if(r, i, &area) || !if_up(r, i))
                continue;
            const Iface *f = &r->ifs[i];
            uint32_t mask = f->kind == IF_LOOP && !f->ospf_p2p ? 0xffffffffu : f->mask;
            uint32_t net = f->ip & mask;
            found_add(fs, &nf, 128, net, mask, nodes[k].dist + ospf_if_cost(r, i), &nodes[k], 0, 0,
                      !in_area(d, area), 0);
        }
        if (r->ospf.def_orig && (r->ospf.def_orig_always || static_default(r)))
            found_add(fs, &nf, 128, 0, 0, 1, &nodes[k], 0, 0, 0, 1);
    }
    int *mark = xcalloc((size_t)(nseen + nf + 1), sizeof *mark);
    int n = 0;
    for (int k = 0; k < nf && n < max; k++) {
        Found *f = &fs[k];
        if (!f->nhop || f->nh[0] == 0)
            continue;
        /* its own connected subnets are not O routes */
        int mine = 0;
        for (int i = 0; i < d->nif; i++)
            if (d->ifs[i].exists && d->ifs[i].ip_set && if_up(d, i) &&
                (d->ifs[i].ip & d->ifs[i].mask) == f->net && d->ifs[i].mask == f->mask)
                mine = 1;
        if (mine)
            continue;
        Route *r = &out[n++];
        memset(r, 0, sizeof *r);
        r->net = f->net;
        r->mask = f->mask;
        r->nh = f->nh[0];
        r->ifidx = f->nif[0];
        r->ad = 110;
        r->metric = f->e2 ? 1 : (int)f->dist;
        r->code = 'O';
        r->ia = f->ia && !f->e2;
        r->e2 = f->e2;
        r->cand = f->mask == 0;
        r->nalt = f->nhop - 1;
        for (int h = 1; h < f->nhop; h++) {
            r->alt_nh[h - 1] = f->nh[h];
            r->alt_if[h - 1] = f->nif[h];
        }
        r->since = route_since(me, r->net, r->mask, mark);
    }
    /* routes that went away start again from zero when they come back */
    int w = 0;
    for (int k = 0; k < nseen; k++)
        if (seen[k].dev != me || mark[k] || k >= old)
            seen[w++] = seen[k];
    nseen = w;
    free(mark);
    free(nodes);
    return n;
}

/* the hello interface i sends, if it sends one (enabled, not passive, up) */
int ospf_hello(Device *d, int i, HelloInfo *h)
{
    long area;
    const Iface *f = &d->ifs[i];
    if (!ospf_enabled_if(d, i, &area) || passive(d, i) || !if_up(d, i) || f->kind == IF_LOOP || !ospf_rid(d))
        return 0;
    memset(h, 0, sizeof *h);
    h->rid = ospf_rid(d);
    h->area = (uint32_t)area;
    h->mask = f->mask;
    h->hello = f->ospf_hello ? f->ospf_hello : 10;
    h->dead = f->ospf_dead ? f->ospf_dead : 4 * h->hello;
    h->prio = f->ospf_prio;
    h->p2p = f->ospf_p2p;
    uint32_t dr, bdr;
    int r = ospf_role(d, i, &dr, &h->dr, &bdr, &h->bdr);
    if (r < 0 || h->p2p)
        h->dr = h->bdr = 0;
    OspfNbr nb[128];
    int n = ospf_neighbors(nb, 128), di = dev_index(d);
    for (int k = 0; k < n && h->nn < 16; k++)
        if (nb[k].dev == di && nb[k].ifidx == i)
            h->nbr[h->nn++] = nb[k].nrid;
    return 1;
}
