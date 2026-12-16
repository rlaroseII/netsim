/*
 * OSPFv3 for IPv6, as the CCNA needs it: one process per router, turned
 * on per interface (ipv6 ospf PID area A), a 32-bit router ID (router-id,
 * else the highest IPv4 address), passive interfaces, costs, priorities
 * and DR/BDR on shared segments. Neighbors talk over link-local addresses,
 * so a route's next hop is the neighbor's FE80:: address.
 *
 * As for OSPFv2, nothing is flooded: netsim sees the whole lab, works out
 * who would be neighbors (same segment and area, both with a router ID,
 * not passive, distinct IDs), keeps DR and BDR as IOS does (an elected DR
 * is not preempted), and finds each router's shortest paths. Loopbacks
 * are advertised as /128 host routes, as OSPFv3 does.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>

/* --- where it runs ------------------------------------------------------------------- */

static int passive6(const Device *d, int i)
{
    return d->ospf6.passive_default ? !d->ospf6.passive[i] : d->ospf6.passive[i];
}

/* 1: OSPFv3 runs on d's interface i (with its area) */
int ospf6_on_if(const Device *d, int i, long *area)
{
    const Iface *f = &d->ifs[i];
    if (d->type != DEV_ROUTER || !d->ospf6.pid || !d->v6_routing || !f->exists || f->ospf6_area < 0 ||
        f->ospf6_pid != d->ospf6.pid || !v6_on(f))
        return 0;
    if (area)
        *area = f->ospf6_area;
    return 1;
}

int ospf6_cost(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->ospf6_cost)
        return f->ospf6_cost;
    if (f->kind == IF_LOOP)
        return 1;
    int par = f->kind == IF_SUB ? f->parent : i;
    long bw = !strncmp(d->ifs[par].name, "Gig", 3) ? 1000000 : 100000;     /* kb/s */
    if (d->ifs[par].speed[0])
        bw = atol(d->ifs[par].speed) * 1000;
    long c = 100000 / bw;
    return c < 1 ? 1 : (int)c;
}

uint32_t ospf6_rid(Device *d)
{
    if (!d->ospf6.pid)
        return 0;
    if (d->ospf6.rid)
        return d->ospf6.rid;
    uint32_t r = d->ospf6.rid_cfg;
    for (int pass = 0; pass < 2 && !r; pass++)  /* (an IPv4 address: loopbacks first) */
        for (int i = 0; i < d->nif; i++) {
            const Iface *f = &d->ifs[i];
            if (!f->exists || !f->ip_set || !if_up(d, i) || (pass == 0) != (f->kind == IF_LOOP))
                continue;
            if (f->ip > r)
                r = f->ip;
        }
    d->ospf6.rid = r;
    return r;
}

/* an interface that sends hellos and could have neighbors */
static int speaks(Device *d, int i, long *area)
{
    return ospf6_on_if(d, i, area) && !passive6(d, i) && if_up(d, i) && ospf6_rid(d) &&
           d->ifs[i].kind != IF_LOOP;
}

/* --- neighbors, DR and BDR ------------------------------------------------------------- */

typedef struct {
    int dev, ifidx;
} End;

/* the routers that are neighbors on d's interface i: their ends */
static int peers(Device *d, int i, End *e, int max)
{
    long a, b;
    if (!speaks(d, i, &a))
        return 0;
    int pd[64], pi[64], n = 0;
    int np = segment_peers(d, i, pd, pi, 64);
    for (int k = 0; k < np && n < max; k++) {
        Device *o = &LAB.devs[pd[k]];
        if (o == d || !speaks(o, pi[k], &b) || a != b || ospf6_rid(o) == ospf6_rid(d))
            continue;
        e[n++] = (End){ pd[k], pi[k] };
    }
    return n;
}

typedef struct {
    int dev, ifidx, role;   /* role: 1 DR, 2 BDR */
} Held;
static Held held[128];
static int nheld;

static int held_role(int dev, int ifidx)
{
    for (int k = 0; k < nheld; k++)
        if (held[k].dev == dev && held[k].ifidx == ifidx)
            return held[k].role;
    return 0;
}

static int prio6(const Device *d, int i)
{
    return d->ifs[i].ospf6_prio_set ? d->ifs[i].ospf6_prio : 1;
}

static int beats(const End *a, const End *b)
{
    Device *da = &LAB.devs[a->dev], *db = &LAB.devs[b->dev];
    int pa = prio6(da, a->ifidx), pb = prio6(db, b->ifidx);
    return pa != pb ? pa > pb : ospf6_rid(da) > ospf6_rid(db);
}

/* DR and BDR of the segment d's interface i is on: indexes into all[] (-1: none) */
static void elect(Device *d, int i, End *all, int *n, int *dr, int *bdr)
{
    *n = 0;
    *dr = *bdr = -1;
    if (!speaks(d, i, NULL))
        return;
    all[(*n)++] = (End){ dev_index(d), i };
    *n += peers(d, i, all + 1, 15);
    for (int k = 0; k < *n; k++) {
        int r = held_role(all[k].dev, all[k].ifidx);
        if (r == 1)
            *dr = k;
        else if (r == 2)
            *bdr = k;
    }
    if (*dr < 0 && *bdr >= 0) {         /* the BDR takes over a DR that left */
        *dr = *bdr;
        *bdr = -1;
    }
    if (*dr < 0)
        for (int k = 0; k < *n; k++)
            if (prio6(&LAB.devs[all[k].dev], all[k].ifidx) > 0 && (*dr < 0 || beats(&all[k], &all[*dr])))
                *dr = k;
    if (*bdr < 0)
        for (int k = 0; k < *n; k++)
            if (k != *dr && prio6(&LAB.devs[all[k].dev], all[k].ifidx) > 0 &&
                (*bdr < 0 || beats(&all[k], &all[*bdr])))
                *bdr = k;
}

/* 1 DR, 2 BDR, 3 DROTHER, 0 down (no OSPFv3 there, or alone) */
static int my_role(Device *d, int i, uint32_t *dr_rid, uint32_t *bdr_rid, int *ndr, int *nbdr)
{
    End all[16];
    int n, dr, bdr;
    elect(d, i, all, &n, &dr, &bdr);
    if (dr_rid)
        *dr_rid = dr >= 0 ? ospf6_rid(&LAB.devs[all[dr].dev]) : 0;
    if (bdr_rid)
        *bdr_rid = bdr >= 0 ? ospf6_rid(&LAB.devs[all[bdr].dev]) : 0;
    if (ndr)
        *ndr = dr;
    if (nbdr)
        *nbdr = bdr;
    if (n == 0)
        return 0;
    return dr == 0 ? 1 : bdr == 0 ? 2 : 3;
}

/* FULL with a neighbor: on a segment, only DR and BDR are FULL with everyone */
static int full_with(Device *d, int i, const End *e)
{
    int a = my_role(d, i, NULL, NULL, NULL, NULL);
    int b = my_role(&LAB.devs[e->dev], e->ifidx, NULL, NULL, NULL, NULL);
    return a == 1 || a == 2 || b == 1 || b == 2;
}

/* --- state across commands: who holds DR/BDR, and the adjacency messages --------------- */

typedef struct {
    int dev, ifidx, nbr;
} Adj;
static Adj adj[256];
static int nadj;

static int collect(Adj *out, int max)
{
    int n = 0;
    for (int di = 0; di < LAB.ndev; di++) {
        Device *d = &LAB.devs[di];
        for (int i = 0; i < d->nif; i++) {
            End e[16];
            int np = peers(d, i, e, 16);
            for (int k = 0; k < np && n < max; k++)
                if (full_with(d, i, &e[k]))
                    out[n++] = (Adj){ di, i, e[k].dev };
        }
    }
    return n;
}

static int has_adj(const Adj *t, int n, const Adj *x)
{
    for (int k = 0; k < n; k++)
        if (t[k].dev == x->dev && t[k].ifidx == x->ifidx && t[k].nbr == x->nbr)
            return 1;
    return 0;
}

/* after a change: keep the DR and BDR each segment has now, log adjacencies */
void ospf6_settle(void)
{
    Held nh[128];
    int nn = 0;
    for (int di = 0; di < LAB.ndev; di++) {
        Device *d = &LAB.devs[di];
        for (int i = 0; i < d->nif && nn < 128; i++) {
            int r = my_role(d, i, NULL, NULL, NULL, NULL);
            if (r == 1 || r == 2)
                nh[nn++] = (Held){ di, i, r };
        }
    }
    memcpy(held, nh, sizeof nh[0] * (size_t)nn);
    nheld = nn;
    Adj now[256];
    int n = collect(now, 256);
    if (!net_quiet) {
        char rid[16];
        for (int k = 0; k < n; k++)
            if (!has_adj(adj, nadj, &now[k])) {
                ip_str(ospf6_rid(&LAB.devs[now[k].nbr]), rid);
                Device *d = &LAB.devs[now[k].dev];
                dev_log_later(d, 1500, "%%OSPFv3-5-ADJCHG: Process %d, Nbr %s on %s from LOADING to FULL, "
                              "Loading Done", d->ospf6.pid, rid, d->ifs[now[k].ifidx].name);
            }
        for (int k = 0; k < nadj; k++)
            if (!has_adj(now, n, &adj[k]) && adj[k].dev < LAB.ndev && adj[k].nbr < LAB.ndev) {
                Device *d = &LAB.devs[adj[k].dev];
                ip_str(ospf6_rid(&LAB.devs[adj[k].nbr]), rid);
                if (d->ospf6.pid)
                    dev_log_later(d, 300, "%%OSPFv3-5-ADJCHG: Process %d, Nbr %s on %s from FULL to DOWN, "
                                  "Neighbor Down: Interface down or detached", d->ospf6.pid, rid,
                                  adj[k].ifidx < d->nif ? d->ifs[adj[k].ifidx].name : "?");
            }
    }
    memcpy(adj, now, sizeof now[0] * (size_t)n);
    nadj = n;
}

void ospf6_forget(void)
{
    nheld = 0;
    nadj = 0;
    for (int di = 0; di < LAB.ndev; di++)
        LAB.devs[di].ospf6.rid = 0;
    int q = net_quiet;
    net_quiet = 1;
    ospf6_settle();
    net_quiet = q;
}

void ospf6_clear(Device *d)
{
    int di = dev_index(d);
    for (int k = 0; k < nheld; k++)
        if (held[k].dev == di) {
            held[k] = held[--nheld];
            k--;
        }
    d->ospf6.rid = 0;
}

/* --- routes ---------------------------------------------------------------------------- */

static int prefix_of6(const uint8_t *a, int plen, uint8_t *out)
{
    memset(out, 0, 16);
    for (int b = 0; b < plen; b++)
        if (a[b / 8] & (0x80 >> (b % 8)))
            out[b / 8] |= (uint8_t)(0x80 >> (b % 8));
    return plen;
}

/* the OSPFv3 routes of d (code 'O'), at most max */
int ospf6_routes(Device *d, Route6 *out, int max)
{
    if (!d->ospf6.pid || !ospf6_rid(d) || !d->v6_routing)
        return 0;
    int N = LAB.ndev;
    long *dist = xmalloc(sizeof(long) * (size_t)N);
    int *first_if = xmalloc(sizeof(int) * (size_t)N), *done = xmalloc(sizeof(int) * (size_t)N);
    uint8_t (*first_nh)[16] = xmalloc(16 * (size_t)N);
    int me = dev_index(d);
    for (int k = 0; k < N; k++) {
        dist[k] = -1;
        done[k] = 0;
        first_if[k] = -1;
    }
    dist[me] = 0;
    for (;;) {
        int u = -1;
        for (int k = 0; k < N; k++)
            if (!done[k] && dist[k] >= 0 && (u < 0 || dist[k] < dist[u] ||
                                             (dist[k] == dist[u] && ospf6_rid(&LAB.devs[k]) < ospf6_rid(&LAB.devs[u]))))
                u = k;
        if (u < 0)
            break;
        done[u] = 1;
        Device *du = &LAB.devs[u];
        for (int i = 0; i < du->nif; i++) {
            End e[16];
            int np = peers(du, i, e, 16);
            for (int k = 0; k < np; k++) {
                long c = dist[u] + ospf6_cost(du, i);
                int v = e[k].dev;
                if (done[v] || (dist[v] >= 0 && dist[v] <= c))
                    continue;
                dist[v] = c;
                if (u == me) {
                    first_if[v] = i;
                    v6_ll(&LAB.devs[v], e[k].ifidx, first_nh[v]);
                } else {
                    first_if[v] = first_if[u];
                    memcpy(first_nh[v], first_nh[u], 16);
                }
            }
        }
    }
    int n = 0;
    /* each router's prefixes on its OSPFv3 interfaces: the cheapest way to each */
    for (int k = 0; k < N && n < max; k++) {
        if (k == me || dist[k] < 0 || first_if[k] < 0)
            continue;
        Device *o = &LAB.devs[k];
        for (int i = 0; i < o->nif && n < max; i++) {
            long area;
            if (!ospf6_on_if(o, i, &area) || !if_up(o, i))
                continue;
            uint8_t ad[4][16];
            int pl[4];
            int na = v6_addrs(o, i, ad, pl, 4);
            for (int a = 0; a < na && n < max; a++) {
                Route6 r = { .ifidx = first_if[k], .has_nh = 1, .ad = 110 };
                r.plen = o->ifs[i].kind == IF_LOOP ? 128 : pl[a];
                prefix_of6(ad[a], r.plen, r.net);
                memcpy(r.nh, first_nh[k], 16);
                r.metric = (int)(dist[k] + ospf6_cost(o, i));
                long my_area = -1;
                ospf6_on_if(d, first_if[k], &my_area);
                r.inter = my_area != area;
                /* connected on d itself: not an OSPF route */
                int mine = 0;
                for (int q = 0; q < d->nif && !mine; q++) {
                    uint8_t da[4][16];
                    int dp[4];
                    int nd = d->ifs[q].exists && if_up(d, q) ? v6_addrs(d, q, da, dp, 4) : 0;
                    for (int z = 0; z < nd; z++) {
                        uint8_t p2[16];
                        prefix_of6(da[z], dp[z], p2);
                        if (dp[z] == r.plen && !memcmp(p2, r.net, 16))
                            mine = 1;
                    }
                }
                int dup = -1;
                for (int q = 0; q < n; q++)
                    if (out[q].plen == r.plen && !memcmp(out[q].net, r.net, 16))
                        dup = q;
                if (mine)
                    continue;
                if (dup >= 0) {
                    if (r.metric < out[dup].metric)
                        out[dup] = r;
                    continue;
                }
                out[n++] = r;
            }
        }
    }
    free(dist);
    free(first_if);
    free(done);
    free(first_nh);
    return n;
}

/* --- commands ------------------------------------------------------------------------------------------ */

int c_v6_router_ospf(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    int pid = atoi(v[3]);
    if (neg) {
        if (d->ospf6.pid == pid) {
            memset(&d->ospf6, 0, sizeof d->ospf6);
            changed(s);
        }
        return 0;
    }
    if (!d->v6_routing) {
        out(s, "% IPv6 routing not enabled\n");
        return 0;
    }
    if (d->ospf6.pid && d->ospf6.pid != pid) {
        outf(s, "%% netsim simulates one OSPFv3 process per router (ospf %d is configured)\n", d->ospf6.pid);
        return 0;
    }
    if (!d->ospf6.pid) {
        d->ospf6.pid = pid;
        if (!ospf6_rid(d) && s->script != 2)
            dev_log_later(d, 200, "%%OSPFv3-4-NORTRID: Process OSPFv3-%d-IPv6 could not pick a router-id, "
                          "please configure manually", pid);
    }
    s->mode = M_ROUTER6;
    changed(s);
    return 0;
}

int c_v6_router_id(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    uint32_t r = 0;
    if (!neg)
        ip_parse(v[1], &r);
    int had = d->ospf6.rid != 0;
    d->ospf6.rid_cfg = r;
    if (!had)
        d->ospf6.rid = 0;          /* (none yet: it takes this one now) */
    else if (s->script != 2 && d->ospf6.rid != r)
        out(s, "% OSPFv3: Reload or use \"clear ipv6 ospf process\" command, for this to take effect\n");
    changed(s);
    return 0;
}

int c_v6_passive(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (n == 2 && !strcmp(v[1], "default")) {
        d->ospf6.passive_default = !neg;
        memset(d->ospf6.passive, 0, sizeof d->ospf6.passive);
    } else {
        int i = if_find(d, v[1]);
        if (i >= 0)
            d->ospf6.passive[i] = (unsigned char)(d->ospf6.passive_default ? neg : !neg);
    }
    changed(s);
    return 0;
}

/* interface: ipv6 ospf PID area A | ipv6 ospf cost C | ipv6 ospf priority P */
static int ospf6_if_one(Session *s, Iface *f, char **v, int neg);

int c_v6_ospf_if(Session *s, char **v, int n, int neg)
{
    (void)n;
    if (s->mode == M_RANGE) {
        for (int k = 0; k < s->nrange; k++)
            if (ospf6_if_one(s, &s->dev->ifs[s->range_if[k]], v, neg) != 0)
                break;
    } else {
        ospf6_if_one(s, &s->dev->ifs[s->cur_if], v, neg);
    }
    changed(s);
    lab_changed();
    return 0;
}

static int ospf6_if_one(Session *s, Iface *f, char **v, int neg)
{
    Device *d = s->dev;
    if (!strcmp(v[2], "cost")) {
        f->ospf6_cost = neg ? 0 : atoi(v[3]);
    } else if (!strcmp(v[2], "priority")) {
        f->ospf6_prio_set = !neg;
        f->ospf6_prio = neg ? 1 : atoi(v[3]);
    } else {
        int pid = atoi(v[2]);
        if (neg) {
            f->ospf6_area = -1;
            f->ospf6_pid = 0;
        } else {
            if (!d->v6_routing) {
                out(s, "% IPv6 routing not enabled\n");
                return -1;
            }
            if (d->ospf6.pid && d->ospf6.pid != pid) {
                outf(s, "%% netsim simulates one OSPFv3 process per router (ospf %d is configured)\n",
                     d->ospf6.pid);
                return -1;
            }
            f->ospf6_pid = pid;
            f->ospf6_area = atol(v[4]);
            if (!d->ospf6.pid) {        /* (as on IOS, the process starts with its first interface) */
                d->ospf6.pid = pid;
                if (!ospf6_rid(d) && s->script != 2)
                    dev_log_later(d, 200, "%%OSPFv3-4-NORTRID: Process OSPFv3-%d-IPv6 could not pick a "
                                  "router-id, please configure manually", pid);
            }
        }
    }
    return 0;
}

int c_clear_v6_ospf(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    if (!s->dev->ospf6.pid)
        return 0;
    ask(s, ASK_CLEAR_OSPF6, "Reset selected OSPFv3 processes? [no]: ");
    return 0;
}

void ospf6_text(Buf *b, const Device *dd)
{
    Device *d = (Device *)dd;
    if (!d->ospf6.pid)
        return;
    buf_printf(b, "ipv6 router ospf %d\n", d->ospf6.pid);
    if (d->ospf6.rid_cfg) {
        char r[16];
        ip_str(d->ospf6.rid_cfg, r);
        buf_printf(b, " router-id %s\n", r);
    }
    if (d->ospf6.passive_default)
        buf_adds(b, " passive-interface default\n");
    for (int i = 0; i < d->nif; i++)
        if (d->ospf6.passive[i])
            buf_printf(b, " %spassive-interface %s\n", d->ospf6.passive_default ? "no " : "", d->ifs[i].name);
    buf_adds(b, "!\n");
}

void ospf6_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->ospf6_area >= 0)
        buf_printf(b, " ipv6 ospf %d area %ld\n", f->ospf6_pid, f->ospf6_area);
    if (f->ospf6_cost)
        buf_printf(b, " ipv6 ospf cost %d\n", f->ospf6_cost);
    if (f->ospf6_prio_set)
        buf_printf(b, " ipv6 ospf priority %d\n", f->ospf6_prio);
}

/* --- show ------------------------------------------------------------------------------------- */

static const char *ROLE[] = { "DOWN", "DR", "BDR", "DROTHER" };

static void header(Session *s, Device *d)
{
    char r[16];
    ip_str(ospf6_rid(d), r);
    outf(s, "\n            OSPFv3 Router with ID (%s) (Process ID %d)\n\n", r, d->ospf6.pid);
}

int sh_v6_ospf_nbr(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf6.pid || !ospf6_rid(d))
        return 0;
    header(s, d);
    out(s, "Neighbor ID     Pri   State           Dead Time   Interface ID    Interface\n");
    for (int i = 0; i < d->nif; i++) {
        End e[16];
        int np = peers(d, i, e, 16);
        for (int k = 0; k < np; k++) {
            Device *o = &LAB.devs[e[k].dev];
            char r[16], st[24];
            ip_str(ospf6_rid(o), r);
            int role = my_role(o, e[k].ifidx, NULL, NULL, NULL, NULL);
            snprintf(st, sizeof st, "%s/%s", full_with(d, i, &e[k]) ? "FULL" : "2WAY",
                     role == 1 ? "DR" : role == 2 ? "BDR" : "DROTHER");
            outf(s, "%-15s %3d   %-15s 00:00:3%d    %-15d %s\n", r, prio6(o, e[k].ifidx), st,
                 (int)(time(NULL) % 7) + 3, e[k].ifidx + 3, d->ifs[i].name);
        }
    }
    return 0;
}

static int count_nbrs(Device *d, int i, int *adjn)
{
    End e[16];
    int np = peers(d, i, e, 16), f = 0;
    for (int k = 0; k < np; k++)
        f += full_with(d, i, &e[k]);
    *adjn = f;
    return np;
}

int sh_v6_ospf_if(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (!d->ospf6.pid)
        return 0;
    int brief = n == 5 && !strcmp(v[4], "brief");
    int only = n == 5 && !brief ? if_find(d, v[4]) : -1;
    if (brief)
        out(s, "Interface    PID   Area            Intf ID    Cost  State Nbrs F/C\n");
    for (int i = 0; i < d->nif; i++) {
        long area;
        if (!ospf6_on_if(d, i, &area) || (only >= 0 && i != only))
            continue;
        int adjn, nb = count_nbrs(d, i, &adjn);
        uint32_t dr, bdr;
        int role = my_role(d, i, &dr, &bdr, NULL, NULL);
        /* (alone on its segment, or passive: it is its own DR) */
        const char *st = !if_up(d, i) ? "DOWN" : d->ifs[i].kind == IF_LOOP ? "LOOP" : role ? ROLE[role] : "DR";
        if (brief) {
            outf(s, "%-12s %-5d %-15ld %-10d %-5d %-5s %d/%d\n", d->ifs[i].shortname, d->ospf6.pid, area,
                 i + 3, ospf6_cost(d, i), st, adjn, nb);
            continue;
        }
        char ll[48], rid[16];
        uint8_t l[16];
        v6_ll(d, i, l);
        ip6_str(l, ll, 1);
        ip_str(ospf6_rid(d), rid);
        outf(s, "%s is %s, line protocol is %s\n", d->ifs[i].name, if_up(d, i) ? "up" : "down",
             if_up(d, i) ? "up" : "down");
        outf(s, "  Link Local Address %s, Interface ID %d\n", ll, i + 3);
        outf(s, "  Area %ld, Process ID %d, Instance ID 0, Router ID %s\n", area, d->ospf6.pid, rid);
        outf(s, "  Network Type %s, Cost: %d\n", d->ifs[i].kind == IF_LOOP ? "LOOPBACK" : "BROADCAST",
             ospf6_cost(d, i));
        if (d->ifs[i].kind == IF_LOOP) {
            out(s, "  Loopback interface is treated as a stub Host\n");
            continue;
        }
        outf(s, "  Transmit Delay is 1 sec, State %s, Priority %d\n", st, prio6(d, i));
        if (dr) {
            char r[16];
            ip_str(dr, r);
            outf(s, "  Designated Router (ID) %s\n", r);
        }
        if (bdr) {
            char r[16];
            ip_str(bdr, r);
            outf(s, "  Backup Designated router (ID) %s\n", r);
        }
        out(s, "  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5\n");
        if (passive6(d, i))
            out(s, "    No Hellos (Passive interface)\n");
        else
            out(s, "    Hello due in 00:00:04\n");
        outf(s, "  Neighbor Count is %d, Adjacent neighbor count is %d\n", nb, adjn);
    }
    return 0;
}

int sh_v6_ospf(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf6.pid)
        return 0;
    char r[16];
    ip_str(ospf6_rid(d), r);
    outf(s, " Routing Process \"ospfv3 %d\" with ID %s\n", d->ospf6.pid, r);
    out(s, " Supports NSSA (compatible with RFC 3101)\n Event-log enabled, Maximum number of events: 1000, Mode: cyclic\n"
           " Router is not originating router-LSAs with maximum metric\n"
           " Initial SPF schedule delay 5000 msecs\n Minimum hold time between two consecutive SPFs 10000 msecs\n"
           " Maximum wait time between two consecutive SPFs 10000 msecs\n"
           " Minimum LSA interval 5 secs\n Minimum LSA arrival 1000 msecs\n"
           " Reference bandwidth unit is 100 mbps\n");
    long areas[8];
    int na = 0;
    for (int i = 0; i < d->nif; i++) {
        long a;
        if (!ospf6_on_if(d, i, &a))
            continue;
        int seen = 0;
        for (int k = 0; k < na; k++)
            seen |= areas[k] == a;
        if (!seen && na < 8)
            areas[na++] = a;
    }
    outf(s, " Number of areas in this router is %d. %d normal 0 stub 0 nssa\n", na, na);
    for (int k = 0; k < na; k++) {
        int ni = 0;
        for (int i = 0; i < d->nif; i++) {
            long a;
            ni += ospf6_on_if(d, i, &a) && a == areas[k];
        }
        if (areas[k] == 0)
            out(s, " Area BACKBONE(0)\n");
        else
            outf(s, " Area %ld\n", areas[k]);
        outf(s, "        Number of interfaces in this area is %d\n", ni);
    }
    return 0;
}

int ospf6_hello(Device *d, int i, HelloInfo *h)
{
    long area;
    if (!speaks(d, i, &area))
        return 0;
    memset(h, 0, sizeof *h);
    h->rid = ospf6_rid(d);
    h->area = (uint32_t)area;
    h->hello = 10;
    h->dead = 40;
    h->prio = prio6(d, i);
    h->ifid = i + 3;        /* as show ipv6 ospf neighbor numbers them */
    my_role(d, i, &h->dr, &h->bdr, NULL, NULL);
    End e[16];
    int np = peers(d, i, e, 16);
    for (int k = 0; k < np && h->nn < 16; k++)
        h->nbr[h->nn++] = ospf6_rid(&LAB.devs[e[k].dev]);
    return 1;
}
