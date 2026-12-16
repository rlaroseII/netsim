/*
 * Switch topology: spanning tree (PVST+ and Rapid PVST+), EtherChannel
 * bundles, port security, BPDU guard.
 *
 * Spanning tree is worked out from the whole lab, per VLAN: the root
 * bridge, each switch's root port, each link's designated port; the rest
 * block. It converges at once (no listening and learning). A bundle is one
 * port to spanning tree and to frames.
 */
#define _POSIX_C_SOURCE 200809L
#include "netsim.h"

#include <stdlib.h>
#include <string.h>

/* --- remembering what was worked out until something changes ------------------------------------ */

static unsigned long epoch = 1;

void stp_changed(void)
{
    epoch++;
}

/* --- EtherChannel ---------------------------------------------------------------------------------- */

static int modes_bundle(int a, int b)
{
    if (a == CH_ON || b == CH_ON)
        return a == CH_ON && b == CH_ON;
    int la = a == CH_ACTIVE || a == CH_PASSIVE, lb = b == CH_ACTIVE || b == CH_PASSIVE;
    if (la != lb)
        return 0;
    if (la)
        return a == CH_ACTIVE || b == CH_ACTIVE;
    return a == CH_DESIRABLE || b == CH_DESIRABLE;
}

/* the settings a bundle's members must share */
static int same_settings(const Iface *a, const Iface *b)
{
    return a->sw_mode == b->sw_mode && a->access_vlan == b->access_vlan && a->native_vlan == b->native_vlan &&
           !strcmp(a->speed, b->speed) && !strcmp(a->duplex, b->duplex) &&
           !memcmp(a->allowed, b->allowed, MAX_VLAN + 1) &&
           !strncmp(a->name, b->name, 3);
}

int ec_bundled(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (!f->chan || f->kind != IF_PHYS || !if_link_up(d, i) || f->peer_dev < 0)
        return 0;
    const Device *p = &LAB.devs[f->peer_dev];
    const Iface *q = &p->ifs[f->peer_if];
    if (p->type != DEV_SWITCH || !q->chan || !modes_bundle(f->chan_mode, q->chan_mode))
        return 0;
    /* every member of the group must agree with the first one up, and go to the same switch */
    int first = -1;
    for (int k = 0; k < d->nif; k++)
        if (d->ifs[k].chan == f->chan && d->ifs[k].kind == IF_PHYS && if_link_up(d, k) && d->ifs[k].peer_dev >= 0) {
            first = k;
            break;
        }
    if (first < 0)
        return 0;
    const Iface *ff = &d->ifs[first];
    if (ff->peer_dev != f->peer_dev || !same_settings(ff, f))
        return 0;
    /* and the other end's group must agree with itself too */
    const Iface *pf = &p->ifs[ff->peer_if];
    if (pf->chan != q->chan || !same_settings(pf, q))
        return 0;
    return 1;
}

/* the member that carries a bundle's frames: the first bundled one */
static int ec_primary(const Device *d, int chan)
{
    for (int k = 0; k < d->nif; k++)
        if (d->ifs[k].chan == chan && ec_bundled(d, k))
            return k;
    return -1;
}

int ec_carrier(Device *d, int i)
{
    if (!d->ifs[i].chan || !ec_bundled(d, i))
        return 1;
    return ec_primary(d, d->ifs[i].chan) == i;
}

int ec_po_up(const Device *d, int po)
{
    int n = atoi(d->ifs[po].name + 12);     /* Port-channelN */
    return ec_primary(d, n) >= 0;
}

/* --- spanning tree ------------------------------------------------------------------------------------ */

static void bridge_mac(int di, uint8_t *m)
{
    static const uint8_t oui[3] = { 0x00, 0x1b, 0x54 };
    memcpy(m, oui, 3);
    m[3] = (uint8_t)(0x60 + di);
    m[4] = 0x40;
    m[5] = 0x00;
}

static unsigned prio_of(const Device *d, int vlan)
{
    unsigned p = d->stp_vprio[vlan] ? d->stp_vprio[vlan] : 32768;
    return p == 65535 ? 0 : p;  /* (0 is stored as 65535) */
}

static uint64_t bid(int di, int vlan)
{
    uint8_t m[6];
    bridge_mac(di, m);
    uint64_t b = (uint64_t)(prio_of(&LAB.devs[di], vlan) + (unsigned)vlan) << 48;
    for (int k = 0; k < 6; k++)
        b |= (uint64_t)m[k] << (8 * (5 - k));
    return b;
}

static int port_num(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->chan && ec_bundled(d, i))
        return 64 + f->chan;
    int k = atoi(strchr(f->name, '/') ? strchr(f->name, '/') + 1 : "0");
    return !strncmp(f->name, "Gig", 3) ? 24 + k : k;
}

static int port_cost(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->stp_cost)
        return f->stp_cost;
    if (f->chan && ec_bundled(d, i)) {
        int n = 0;
        for (int k = 0; k < d->nif; k++)
            n += d->ifs[k].chan == f->chan && ec_bundled(d, k);
        int gig = !strncmp(f->name, "Gig", 3);
        if (gig)
            return n >= 2 ? 3 : 4;
        return n >= 4 ? 9 : n >= 2 ? 12 : 19;
    }
    if (f->speed[0])
        return !strcmp(f->speed, "10") ? 100 : !strcmp(f->speed, "100") ? 19 : 4;
    return !strncmp(f->name, "Gig", 3) ? 4 : 19;
}

/* a port spanning tree runs on: up, in the VLAN, and (for a bundle) its carrier */
extern int port_in_vlan_pub(const Device *d, int i, int v);

static int stp_port(Device *d, int i, int v)
{
    return port_in_vlan_pub(d, i, v) && ec_carrier(d, i);
}

/* spanning-tree bpdufilter enable: the port sends no BPDUs and ignores those it gets */
static int filtered(const Device *d, int i)
{
    return d->ifs[i].stp_bpdufilter == 1;
}

/* the switch port at the other end, if it is a switch's (and is in the VLAN) */
static int peer_switch(Device *d, int i, int v, int *pdi, int *pi)
{
    Iface *f = &d->ifs[i];
    if (f->peer_dev < 0)
        return 0;
    Device *p = &LAB.devs[f->peer_dev];
    if (p->type != DEV_SWITCH || !vlan_exists(p, v))
        return 0;
    int q = f->peer_if;
    /* a bundle: the other end's carrier */
    if (p->ifs[q].chan && ec_bundled(p, q)) {
        int c = ec_primary(p, p->ifs[q].chan);
        if (c >= 0)
            q = c;
    }
    if (!port_in_vlan_pub(p, q, v))
        return 0;
    *pdi = f->peer_dev;
    *pi = q;
    return 1;
}

enum { R_DESG, R_ROOT, R_ALTN, R_NONE, R_ROOTINC, R_LOOPINC, R_BACK };

typedef struct {
    int vlan;
    unsigned long epoch;
    unsigned char role[64][MAX_IF];     /* per device, per port */
    long cost[64];                      /* root path cost per switch */
    uint64_t root[64];                  /* the root each switch has */
    int rootport[64];
} Tree;

/* how one tree is worked out: which links carry BPDUs */
typedef struct {
    int all_bpdus;                      /* as if no port filtered BPDUs (what loop guard expects) */
    const unsigned char (*cut)[MAX_IF]; /* ports left out (inconsistent ones), or NULL */
} How;

/* a switch that runs spanning tree in v (not "no spanning-tree vlan v") */
static int runs(const Device *d, int v)
{
    return d->type == DEV_SWITCH && vlan_exists((Device *)d, v) && !d->stp_off[v];
}

/*
 * The spanning-tree port at the other end of port i: the next switch's, or,
 * when that switch has spanning tree off for v (it floods BPDUs as any
 * frame), the first switch running it beyond. It may be another port of d
 * itself: d then hears its own BPDUs, and the higher port is a backup.
 */
static int stp_peer(Device *d, int i, int v, int *pdi, int *pi)
{
    int b, j;
    if (!peer_switch(d, i, v, &b, &j) || b >= 64)
        return 0;
    if (runs(&LAB.devs[b], v)) {
        *pdi = b;
        *pi = j;
        return 1;
    }
    /* through switches that do not run it: breadth first, the nearest one that does */
    int q[64], qin[64], nq = 0, seen[64] = { 0 };
    q[nq] = b;
    qin[nq++] = j;
    seen[b] = 1;
    for (int k = 0; k < nq; k++) {
        Device *x = &LAB.devs[q[k]];
        for (int p = 0; p < x->nif; p++) {
            int c, cj;
            if (p == qin[k] || !stp_port(x, p, v) || !peer_switch(x, p, v, &c, &cj) || c >= 64)
                continue;
            if (runs(&LAB.devs[c], v)) {
                if (c == dev_index(d) && cj == i)
                    continue;
                *pdi = c;
                *pi = cj;
                return 1;
            }
            if (!seen[c] && nq < 64) {
                seen[c] = 1;
                q[nq] = c;
                qin[nq++] = cj;
            }
        }
    }
    return 0;
}

/* the switch heard across port i: BPDUs go both ways on it */
static int hears(Device *d, int a, int i, int v, const How *h, int *pdi, int *pi)
{
    if (h->cut && h->cut[a][i])
        return 0;
    if (!stp_peer(d, i, v, pdi, pi))
        return 0;
    if (h->cut && h->cut[*pdi][*pi])
        return 0;
    return h->all_bpdus || (!filtered(d, i) && !filtered(&LAB.devs[*pdi], *pi));
}

static void base(Tree *t, int v, const How *h)
{
    memset(t, 0, sizeof *t);
    t->vlan = v;
    int nd = LAB.ndev < 64 ? LAB.ndev : 64;
    for (int a = 0; a < nd; a++) {
        t->cost[a] = -1;
        t->rootport[a] = -1;
        for (int i = 0; i < MAX_IF; i++)
            t->role[a][i] = R_NONE;
    }
    /* the root of each switch's component: the lowest bridge ID it can reach */
    for (int a = 0; a < nd; a++) {
        Device *d = &LAB.devs[a];
        if (!runs(d, v))
            continue;
        int seen[64] = { 0 }, q[64], nq = 0;
        q[nq++] = a;
        seen[a] = 1;
        uint64_t best = bid(a, v);
        for (int k = 0; k < nq; k++) {
            Device *x = &LAB.devs[q[k]];
            for (int i = 0; i < x->nif; i++) {
                int pdi, pi;
                if (!stp_port(x, i, v) || !hears(x, q[k], i, v, h, &pdi, &pi) || seen[pdi])
                    continue;
                seen[pdi] = 1;
                q[nq++] = pdi;
                if (bid(pdi, v) < best)
                    best = bid(pdi, v);
            }
        }
        t->root[a] = best;
        if (best == bid(a, v))
            t->cost[a] = 0;
    }
    /* root path costs: relax until nothing changes */
    for (int round = 0; round < nd + 2; round++) {
        int moved = 0;
        for (int a = 0; a < nd; a++) {
            Device *d = &LAB.devs[a];
            if (!runs(d, v))
                continue;
            for (int i = 0; i < d->nif; i++) {
                int pdi, pi;
                if (!stp_port(d, i, v) || !hears(d, a, i, v, h, &pdi, &pi) || t->cost[pdi] < 0 || pdi == a)
                    continue;
                long c = t->cost[pdi] + port_cost(d, i);
                if (t->cost[a] != 0 && (t->cost[a] < 0 || c < t->cost[a])) {
                    t->cost[a] = c;
                    moved = 1;
                }
            }
        }
        if (!moved)
            break;
    }
    /* root ports */
    for (int a = 0; a < nd; a++) {
        Device *d = &LAB.devs[a];
        if (!runs(d, v) || t->cost[a] <= 0)
            continue;
        int best = -1;
        uint64_t bb = 0;
        int bp = 0, bo = 0;
        for (int i = 0; i < d->nif; i++) {
            int pdi, pi;
            if (!stp_port(d, i, v) || !hears(d, a, i, v, h, &pdi, &pi) || t->cost[pdi] < 0 || pdi == a)
                continue;
            if (t->cost[pdi] + port_cost(d, i) != t->cost[a])
                continue;
            Device *p = &LAB.devs[pdi];
            uint64_t sb = bid(pdi, v);
            int sp = p->ifs[pi].stp_prio * 1000 + port_num(p, pi);
            int own = d->ifs[i].stp_prio * 1000 + port_num(d, i);
            if (best < 0 || sb < bb || (sb == bb && (sp < bp || (sp == bp && own < bo)))) {
                best = i;
                bb = sb;
                bp = sp;
                bo = own;
            }
        }
        t->rootport[a] = best;
    }
    /* each port's role */
    for (int a = 0; a < nd; a++) {
        Device *d = &LAB.devs[a];
        if (d->type != DEV_SWITCH || !vlan_exists(d, v))
            continue;
        for (int i = 0; i < d->nif; i++) {
            if (!stp_port(d, i, v))
                continue;
            int pdi, pi;
            if (!runs(d, v) || !hears(d, a, i, v, h, &pdi, &pi)) {
                t->role[a][i] = R_DESG;     /* toward a host or a router, or no spanning tree */
                continue;
            }
            if (i == t->rootport[a]) {
                t->role[a][i] = R_ROOT;
                continue;
            }
            /* designated: the better end of the link */
            Device *p = &LAB.devs[pdi];
            long mc = t->cost[a], pc = t->cost[pdi];
            uint64_t mb = bid(a, v), pb = bid(pdi, v);
            int mp = d->ifs[i].stp_prio * 1000 + port_num(d, i), pp = p->ifs[pi].stp_prio * 1000 + port_num(p, pi);
            int mine = mc < pc || (mc == pc && (mb < pb || (mb == pb && mp < pp)));
            t->role[a][i] = mine ? R_DESG : pdi == a ? R_BACK : R_ALTN;
        }
    }
}

static int loop_guarded(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    return f->stp_guard == 2 || (f->stp_guard == 0 && d->stp_loopguard_default);
}

static Tree cache[8];
static int cache_next;
static unsigned char cut[64][MAX_IF];

/*
 * Root guard: a guarded port that would hear a better root (or become the
 * root port) is root-inconsistent, blocked, and left out. Loop guard: a
 * guarded port that would be root or alternate if its neighbor sent BPDUs,
 * and hears none (the neighbor filters them), is loop-inconsistent and
 * blocked, instead of becoming designated and closing a loop.
 */
static Tree *compute(int v)
{
    for (int k = 0; k < 8; k++)
        if (cache[k].epoch == epoch && cache[k].vlan == v)
            return &cache[k];
    int nd = LAB.ndev < 64 ? LAB.ndev : 64;
    static Tree all, rg;
    How h_all = { 1, NULL };
    base(&all, v, &h_all);
    /* root guard: worked out with the guarded ports left out */
    memset(cut, 0, sizeof cut);
    int any_rg = 0;
    for (int a = 0; a < nd; a++)
        for (int i = 0; i < LAB.devs[a].nif; i++)
            if (LAB.devs[a].type == DEV_SWITCH && LAB.devs[a].ifs[i].stp_guard == 1) {
                cut[a][i] = 1;
                any_rg = 1;
            }
    unsigned char inc[64][MAX_IF];
    memset(inc, 0, sizeof inc);
    if (any_rg) {
        How h_rg = { 0, (const unsigned char (*)[MAX_IF])cut };
        base(&rg, v, &h_rg);
        for (int a = 0; a < nd; a++) {
            Device *d = &LAB.devs[a];
            for (int i = 0; i < d->nif; i++) {
                int pdi, pi;
                How plain = { 0, NULL };
                if (!cut[a][i] || !runs(d, v) || !stp_port(d, i, v) || !hears(d, a, i, v, &plain, &pdi, &pi))
                    continue;
                if (rg.cost[pdi] < 0 || rg.cost[a] < 0)
                    continue;
                if (rg.root[pdi] < rg.root[a] ||
                    (rg.root[pdi] == rg.root[a] && rg.cost[pdi] + port_cost(d, i) < rg.cost[a]))
                    inc[a][i] = R_ROOTINC;
            }
        }
    }
    /* loop guard: a port that hears nothing where it would hear BPDUs, and would not be designated */
    for (int a = 0; a < nd; a++) {
        Device *d = &LAB.devs[a];
        for (int i = 0; i < d->nif; i++) {
            int pdi, pi;
            How plain = { 0, NULL };
            if (inc[a][i] || d->type != DEV_SWITCH || !loop_guarded(d, i) || !runs(d, v) || !stp_port(d, i, v))
                continue;
            if (!stp_peer(d, i, v, &pdi, &pi) || hears(d, a, i, v, &plain, &pdi, &pi))
                continue;
            if (filtered(d, i))
                continue;               /* (its own filter: it never expects BPDUs) */
            if (all.role[a][i] == R_ROOT || all.role[a][i] == R_ALTN)
                inc[a][i] = R_LOOPINC;
        }
    }
    Tree *t = &cache[cache_next];
    cache_next = (cache_next + 1) % 8;
    for (int a = 0; a < nd; a++)
        for (int i = 0; i < MAX_IF; i++)
            cut[a][i] = inc[a][i] != 0;
    How h = { 0, (const unsigned char (*)[MAX_IF])cut };
    base(t, v, &h);
    for (int a = 0; a < nd; a++)
        for (int i = 0; i < MAX_IF; i++)
            if (inc[a][i] && t->role[a][i] != R_NONE)
                t->role[a][i] = inc[a][i];
    t->epoch = epoch;
    return t;
}

int stp_forwarding(Device *d, int i, int v)
{
    if (d->type != DEV_SWITCH)
        return 1;
    int a = dev_index(d);
    if (a >= 64)
        return 1;
    /* a bundle's member: as its carrier does */
    if (d->ifs[i].chan && ec_bundled(d, i)) {
        int c = ec_primary(d, d->ifs[i].chan);
        if (c >= 0)
            i = c;
    }
    Tree *t = compute(v);
    int r = t->role[a][i];
    return r != R_ALTN && r != R_ROOTINC && r != R_LOOPINC && r != R_BACK;
}

/* --- show spanning-tree -------------------------------------------------------------------------------- */

static int edge(const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->stp_portfast == 2)
        return 0;
    if (f->stp_portfast == 1)
        return 1;
    return d->stp_portfast_default && sw_oper_mode(d, i) == SW_ACCESS;
}

void stp_show(Buf *b, Device *d, int only_vlan)
{
    int a = dev_index(d);
    for (int v = 1; v <= MAX_VLAN; v++) {
        if (!vlan_exists(d, v) || (v >= 1002 && v <= 1005) || (only_vlan && v != only_vlan))
            continue;
        if (d->stp_off[v]) {
            if (only_vlan)
                buf_printf(b, "Spanning tree instance(s) for vlan %d does not exist.\n", v);
            continue;
        }
        Tree *t = compute(v);
        int ports = 0;
        for (int i = 0; i < d->nif; i++)
            ports += stp_port(d, i, v);
        if (!ports) {
            if (only_vlan)
                buf_printf(b, "Spanning tree instance(s) for vlan %d does not exist.\n", v);
            continue;
        }
        uint8_t m[6];
        char mac[16], rmac[16];
        bridge_mac(a, m);
        mac_str(m, mac);
        uint64_t r = t->root[a];
        uint8_t rm[6];
        for (int k = 0; k < 6; k++)
            rm[k] = (uint8_t)(r >> (8 * (5 - k)));
        mac_str(rm, rmac);
        buf_printf(b, "\nVLAN%04d\n  Spanning tree enabled protocol %s\n", v, d->stp_rapid ? "rstp" : "ieee");
        buf_printf(b, "  Root ID    Priority    %u\n             Address     %s\n", (unsigned)(r >> 48), rmac);
        if (t->cost[a] == 0)
            buf_adds(b, "             This bridge is the root\n");
        else {
            int rp = t->rootport[a];
            buf_printf(b, "             Cost        %ld\n             Port        %d (%s)\n", t->cost[a],
                       rp >= 0 ? port_num(d, rp) : 0, rp >= 0 ? d->ifs[rp].name : "");
        }
        buf_adds(b, "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n");
        buf_printf(b, "  Bridge ID  Priority    %u  (priority %u sys-id-ext %d)\n             Address     %s\n",
                   prio_of(d, v) + (unsigned)v, prio_of(d, v), v, mac);
        buf_adds(b, "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n"
                    "             Aging Time  300 sec\n\n");
        buf_adds(b, "Interface           Role Sts Cost      Prio.Nbr Type\n"
                    "------------------- ---- --- --------- -------- --------------------------------\n");
        /* bundles first by name as IOS sorts: Fa, Gi, then Po */
        for (int pass = 0; pass < 2; pass++)
            for (int i = 0; i < d->nif; i++) {
                if (!stp_port(d, i, v))
                    continue;
                int bundled = d->ifs[i].chan && ec_bundled(d, i);
                if ((pass == 1) != bundled)
                    continue;
                static const char *roles[] = { "Desg", "Root", "Altn", "Desg", "Desg", "Desg", "Back" };
                int role = t->role[a][i];
                int inc = role == R_ROOTINC || role == R_LOOPINC;
                char name[16];
                if (bundled)
                    snprintf(name, sizeof name, "Po%d", d->ifs[i].chan);
                else
                    snprintf(name, sizeof name, "%s", d->ifs[i].shortname);
                char pn[16];
                snprintf(pn, sizeof pn, "%d.%d", d->ifs[i].stp_prio, port_num(d, i));
                buf_printf(b, "%-19s %s %s %-9d %-8s %s%s\n", name, roles[role],
                           inc ? "BKN*" : role == R_ALTN || role == R_BACK ? "BLK" : "FWD", port_cost(d, i), pn,
                           edge(d, i) ? "P2p Edge " : "P2p ",
                           role == R_ROOTINC ? "*ROOT_Inc" : role == R_LOOPINC ? "*LOOP_Inc" : "");
            }
    }
}

void stp_summary(Buf *b, Device *d)
{
    buf_printf(b, "Switch is in %s mode\n", d->stp_rapid ? "rapid-pvst" : "pvst");
    buf_adds(b, "Root bridge for:");
    int any = 0, a = dev_index(d);
    for (int v = 1; v <= MAX_VLAN; v++) {
        if (!vlan_exists(d, v) || (v >= 1002 && v <= 1005))
            continue;
        Tree *t = compute(v);
        int ports = 0;
        for (int i = 0; i < d->nif; i++)
            ports += stp_port(d, i, v);
        if (ports && t->cost[a] == 0) {
            buf_printf(b, "%s VLAN%04d", any ? "," : "", v);
            any = 1;
        }
    }
    buf_printf(b, "%s\n", any ? "" : " none");
    buf_printf(b, "Extended system ID                      is enabled\n"
                  "Portfast Default                        is %s\n"
                  "PortFast BPDU Guard Default             is %s\n"
                  "Portfast BPDU Filter Default            is disabled\n"
                  "Loopguard Default                       is %s\n"
                  "EtherChannel misconfig guard            is enabled\n"
                  "UplinkFast                              is disabled\n"
                  "BackboneFast                            is disabled\n"
                  "Configured Pathcost method used is short\n",
               d->stp_portfast_default ? "enabled" : "disabled", d->stp_bpduguard_default ? "enabled" : "disabled",
               d->stp_loopguard_default ? "enabled" : "disabled");
}

/* --- BPDU guard ---------------------------------------------------------------------------------------- */

extern int net_quiet;

static void errdisable(Device *d, int i, const char *cause, const char *pm)
{
    Iface *f = &d->ifs[i];
    if (f->errdis[0])
        return;
    snprintf(f->errdis, sizeof f->errdis, "%s", cause);
    stp_changed();
    if (net_quiet)
        return;
    if (pm)
        dev_log_later(d, 100, "%s", pm);
    dev_log_later(d, 200, "%%PM-4-ERR_DISABLE: %s error detected on %s, putting %s in err-disable state", cause,
                  f->shortname, f->shortname);
    dev_log_later(d, 1200, "%%LINEPROTO-5-UPDOWN: Line protocol on Interface %s, changed state to down", f->name);
    dev_log_later(d, 2200, "%%LINK-3-UPDOWN: Interface %s, changed state to down", f->name);
}

static void guard_logs(void);
static void storms(void);

void stp_guards(void)
{
    for (int a = 0; a < LAB.ndev; a++) {
        Device *d = &LAB.devs[a];
        if (d->type != DEV_SWITCH)
            continue;
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            if (f->kind != IF_PHYS || f->errdis[0] || f->shutdown || f->peer_dev < 0)
                continue;
            int guard = f->stp_bpduguard == 1 || (f->stp_bpduguard == 0 && d->stp_bpduguard_default && edge(d, i));
            if (!guard)
                continue;
            Device *p = &LAB.devs[f->peer_dev];
            if (p->type != DEV_SWITCH || p->ifs[f->peer_if].shutdown || p->ifs[f->peer_if].errdis[0])
                continue;
            if (filtered(d, i) || filtered(p, f->peer_if))
                continue;       /* no BPDUs cross a filtered link */
            char m[200];
            snprintf(m, sizeof m, "%%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port %s with BPDU Guard enabled. "
                                  "Disabling port.", f->shortname);
            errdisable(d, i, "bpduguard", m);
        }
    }
    guard_logs();
    storms();
}

/* --- root guard and loop guard: say when a port blocks and unblocks --------------------------------------- */

static unsigned char gprev[64][MAX_IF];   /* 1: root-inconsistent, 2: loop-inconsistent (any VLAN) */

static int lab_vlan(int v)
{
    for (int a = 0; a < LAB.ndev; a++)
        if (LAB.devs[a].type == DEV_SWITCH && vlan_exists(&LAB.devs[a], v))
            return 1;
    return 0;
}

static void guard_logs(void)
{
    int nd = LAB.ndev < 64 ? LAB.ndev : 64;
    unsigned char now[64][MAX_IF];
    int where[64][MAX_IF];
    memset(now, 0, sizeof now);
    for (int v = 1; v <= MAX_VLAN; v++) {
        if (!lab_vlan(v))
            continue;
        Tree *t = NULL;
        for (int a = 0; a < nd; a++) {
            Device *d = &LAB.devs[a];
            if (d->type != DEV_SWITCH)
                continue;
            for (int i = 0; i < d->nif; i++) {
                if (!d->ifs[i].stp_guard && !d->stp_loopguard_default)
                    continue;
                if (!t)
                    t = compute(v);
                int r = t->role[a][i], k = r == R_ROOTINC ? 1 : r == R_LOOPINC ? 2 : 0;
                if (k && !now[a][i]) {
                    now[a][i] = (unsigned char)k;
                    where[a][i] = v;
                }
            }
        }
    }
    for (int a = 0; a < nd; a++) {
        Device *d = &LAB.devs[a];
        for (int i = 0; i < MAX_IF; i++) {
            int was = gprev[a][i], is = now[a][i];
            gprev[a][i] = (unsigned char)is;
            if (was == is || net_quiet || d->type != DEV_SWITCH || i >= d->nif)
                continue;
            if (was)
                dev_log_later(d, 300, "%%SPANTREE-2-%s_UNBLOCK: %s guard unblocking port %s on VLAN%04d.",
                              was == 1 ? "ROOTGUARD" : "LOOPGUARD", was == 1 ? "Root" : "Loop", d->ifs[i].name,
                              is ? where[a][i] : 1);
            if (is)
                dev_log_later(d, 300, "%%SPANTREE-2-%s_BLOCK: %s guard blocking port %s on VLAN%04d.",
                              is == 1 ? "ROOTGUARD" : "LOOPGUARD", is == 1 ? "Root" : "Loop", d->ifs[i].name,
                              where[a][i]);
        }
    }
}

void stp_inconsistent(Buf *b, Device *d)
{
    int a = dev_index(d), n = 0;
    buf_adds(b, "Name                 Interface                Inconsistency\n"
                "-------------------- ------------------------ ------------------\n");
    for (int v = 1; v <= MAX_VLAN && a < 64; v++) {
        if (!vlan_exists(d, v) || d->stp_off[v])
            continue;
        Tree *t = compute(v);
        for (int i = 0; i < d->nif; i++) {
            int r = t->role[a][i];
            if (r != R_ROOTINC && r != R_LOOPINC)
                continue;
            char vn[16];
            snprintf(vn, sizeof vn, "VLAN%04d", v);
            buf_printf(b, "%-20s %-24s %s\n", vn, d->ifs[i].name, r == R_ROOTINC ? "Root Inconsistent" : "Loop Inconsistent");
            n++;
        }
    }
    buf_printf(b, "\nNumber of inconsistent ports (segments) in the system : %d\n\n", n);
}

/* --- broadcast storms and storm control ---------------------------------------------------------------- */

static unsigned char storm_now[MAX_VLAN + 1];

int stp_storm(int v)
{
    return v >= 1 && v <= MAX_VLAN && storm_now[v];
}

typedef struct { int a, i, b, j; } Link;

static int uf[64];
static int uf_find(int x)
{
    while (uf[x] != x)
        x = uf[x] = uf[uf[x]];
    return x;
}

/* switch-to-switch links that carry VLAN v's frames both ways */
static int links(int v, Link *l, int max)
{
    int n = 0, nd = LAB.ndev < 64 ? LAB.ndev : 64;
    for (int a = 0; a < nd; a++) {
        Device *d = &LAB.devs[a];
        if (d->type != DEV_SWITCH || !vlan_exists(d, v))
            continue;
        for (int i = 0; i < d->nif; i++) {
            int b, j;
            if (!stp_port(d, i, v) || !peer_switch(d, i, v, &b, &j) || b >= 64 || b < a || (b == a && j <= i))
                continue;
            if (!stp_forwarding(d, i, v) || !stp_forwarding(&LAB.devs[b], j, v))
                continue;
            if (n < max)
                l[n++] = (Link){ a, i, b, j };
        }
    }
    return n;
}

static int blocks(const Link *k)
{
    return LAB.devs[k->a].ifs[k->i].storm_blocking || LAB.devs[k->b].ifs[k->j].storm_blocking;
}

/* is there a loop, with link skip left out and (if honor) the filtering ports' links too */
static int loopy(const Link *l, int n, int skip, int honor)
{
    for (int k = 0; k < 64; k++)
        uf[k] = k;
    for (int k = 0; k < n; k++) {
        if (k == skip || (honor && blocks(&l[k])))
            continue;
        int x = uf_find(l[k].a), y = uf_find(l[k].b);
        if (x == y)
            return 1;
        uf[x] = y;
    }
    return 0;
}

/* are a and b joined without link skip */
static int joined(const Link *l, int n, int skip)
{
    for (int k = 0; k < 64; k++)
        uf[k] = k;
    for (int k = 0; k < n; k++)
        if (k != skip)
            uf[uf_find(l[k].a)] = uf_find(l[k].b);
    return uf_find(l[skip].a) == uf_find(l[skip].b);
}

static void storm_hit(Device *d, int i)
{
    Iface *f = &d->ifs[i];
    if (!f->storm_bc || f->errdis[0])
        return;
    if (f->storm_action == 1) {
        char m[160];
        snprintf(m, sizeof m, "%%STORM_CONTROL-3-SHUTDOWN: A packet storm was detected on %s. "
                              "The interface has been disabled.", f->name);
        errdisable(d, i, "storm-control", m);
        return;
    }
    if (!f->storm_blocking) {
        f->storm_blocking = 1;
        stp_changed();
        if (f->storm_action == 2 && !net_quiet)
            dev_log_later(d, 100, "%%STORM_CONTROL-3-FILTERED: A packet storm was detected on %s. "
                                  "A packet filter action has been applied on the interface.", f->shortname);
    }
}

/* a host whose frames would flap between two of a's ports */
static const uint8_t *flapper(int v)
{
    for (int a = 0; a < LAB.ndev; a++) {
        Device *d = &LAB.devs[a];
        if (d->type == DEV_SWITCH)
            continue;
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            if (f->peer_dev < 0 || LAB.devs[f->peer_dev].type != DEV_SWITCH)
                continue;
            if (port_in_vlan_pub(&LAB.devs[f->peer_dev], f->peer_if, v))
                return f->mac;
        }
    }
    return NULL;
}

static void storms(void)
{
    static Link l[512];
    int nd = LAB.ndev < 64 ? LAB.ndev : 64;
    unsigned char keep[64][MAX_IF];
    memset(keep, 0, sizeof keep);
    for (int v = 1; v <= MAX_VLAN; v++) {
        if (!lab_vlan(v)) {
            storm_now[v] = 0;
            continue;
        }
        int n = links(v, l, 512);
        if (!loopy(l, n, -1, 0)) {
            storm_now[v] = 0;
            continue;
        }
        /* a loop: storm control on its links reacts */
        for (int k = 0; k < n; k++) {
            if (!joined(l, n, k))
                continue;       /* not on the loop */
            Device *x = &LAB.devs[l[k].a], *y = &LAB.devs[l[k].b];
            storm_hit(x, l[k].i);
            storm_hit(y, l[k].j);
            keep[l[k].a][l[k].i] = keep[l[k].b][l[k].j] = 1;
        }
        n = links(v, l, 512);
        int was = storm_now[v];
        storm_now[v] = (unsigned char)loopy(l, n, -1, 1);
        if (storm_now[v] && !was && !net_quiet) {
            /* the switches see a host's MAC on two ports at once */
            const uint8_t *m = flapper(v);
            for (int a = 0; a < nd && m; a++) {
                Device *d = &LAB.devs[a];
                int p1 = -1, p2 = -1;
                for (int k = 0; k < n; k++) {
                    int port = l[k].a == a ? l[k].i : l[k].b == a ? l[k].j : -1;
                    if (port < 0 || blocks(&l[k]))
                        continue;
                    if (p1 < 0)
                        p1 = port;
                    else if (p2 < 0)
                        p2 = port;
                }
                if (p2 < 0)
                    continue;
                char ms[16];
                mac_str(m, ms);
                dev_log_later(d, 400, "%%SW_MATM-4-MACFLAP_NOTIF: Host %s in vlan %d is flapping between port %s and port %s",
                              ms, v, d->ifs[p1].shortname, d->ifs[p2].shortname);
            }
        }
    }
    /* filtering stops where the loop is gone */
    for (int a = 0; a < nd; a++)
        for (int i = 0; i < LAB.devs[a].nif; i++)
            if (LAB.devs[a].ifs[i].storm_blocking && !keep[a][i]) {
                LAB.devs[a].ifs[i].storm_blocking = 0;
                stp_changed();
            }
}

/* --- port security --------------------------------------------------------------------------------- */

int psec_allow(Device *d, int i, const uint8_t *mac, int vlan)
{
    Iface *f = &d->ifs[i];
    if (d->type != DEV_SWITCH || !f->psec || f->kind != IF_PHYS)
        return 1;
    for (int k = 0; k < f->npsec; k++)
        if (!memcmp(f->psec_mac[k], mac, 6))
            return 1;
    int max = f->psec_max ? f->psec_max : 1;
    if (f->npsec < max && f->npsec < 8) {
        memcpy(f->psec_mac[f->npsec], mac, 6);
        f->psec_kind[f->npsec] = f->psec_sticky ? 1 : 0;
        f->npsec++;
        memcpy(f->psec_last, mac, 6);
        f->psec_last_vlan = vlan;
        if (f->psec_sticky) {
            d->config_changed = 1;
            lab_changed();
        }
        return 1;
    }
    /* one too many */
    f->psec_count++;
    memcpy(f->psec_last, mac, 6);
    f->psec_last_vlan = vlan;
    char m[16];
    mac_str(mac, m);
    char msg[200];
    snprintf(msg, sizeof msg, "%%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC "
                              "address %s on port %s.", m, f->name);
    if (f->psec_viol == PSEC_SHUTDOWN)
        errdisable(d, i, "psecure-violation", msg);
    else if (f->psec_viol == PSEC_RESTRICT && !net_quiet)
        dev_log_later(d, 100, "%s", msg);
    lab_changed();
    return 0;
}

int stp_bpdu(Device *d, int i, int v, BpduInfo *b)
{
    int a = dev_index(d);
    if (!runs(d, v) || a >= 64 || !stp_port(d, i, v) || filtered(d, i))
        return 0;
    if (d->ifs[i].chan && ec_bundled(d, i) && ec_primary(d, d->ifs[i].chan) != i)
        return 0;           /* a bundle sends on one member */
    Tree *t = compute(v);
    if (t->role[a][i] != R_DESG)
        return 0;
    b->root = t->root[a];
    b->bridge = bid(a, v);
    b->cost = t->cost[a];
    b->port = d->ifs[i].stp_prio << 8 | (port_num(d, i) & 255);
    b->rapid = d->stp_rapid;
    b->age = t->cost[a] ? 1 : 0;
    return 1;
}
