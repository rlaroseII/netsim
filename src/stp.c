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

enum { R_DESG, R_ROOT, R_ALTN, R_NONE };

typedef struct {
    int vlan;
    unsigned long epoch;
    unsigned char role[64][MAX_IF];     /* per device, per port */
    long cost[64];                      /* root path cost per switch */
    uint64_t root[64];                  /* the root each switch has */
    int rootport[64];
} Tree;

static Tree cache[8];
static int cache_next;

static Tree *compute(int v)
{
    for (int k = 0; k < 8; k++)
        if (cache[k].epoch == epoch && cache[k].vlan == v)
            return &cache[k];
    Tree *t = &cache[cache_next];
    cache_next = (cache_next + 1) % 8;
    memset(t, 0, sizeof *t);
    t->vlan = v;
    t->epoch = epoch;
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
        if (d->type != DEV_SWITCH || !vlan_exists(d, v))
            continue;
        int seen[64] = { 0 }, q[64], nq = 0;
        q[nq++] = a;
        seen[a] = 1;
        uint64_t best = bid(a, v);
        for (int h = 0; h < nq; h++) {
            Device *x = &LAB.devs[q[h]];
            for (int i = 0; i < x->nif; i++) {
                int pdi, pi;
                if (!stp_port(x, i, v) || !peer_switch(x, i, v, &pdi, &pi) || pdi >= 64 || seen[pdi])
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
            if (d->type != DEV_SWITCH || !vlan_exists(d, v))
                continue;
            for (int i = 0; i < d->nif; i++) {
                int pdi, pi;
                if (!stp_port(d, i, v) || !peer_switch(d, i, v, &pdi, &pi) || pdi >= 64 || t->cost[pdi] < 0)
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
        if (d->type != DEV_SWITCH || !vlan_exists(d, v) || t->cost[a] <= 0)
            continue;
        int best = -1;
        uint64_t bb = 0;
        int bp = 0, bo = 0;
        for (int i = 0; i < d->nif; i++) {
            int pdi, pi;
            if (!stp_port(d, i, v) || !peer_switch(d, i, v, &pdi, &pi) || pdi >= 64 || t->cost[pdi] < 0)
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
            if (!peer_switch(d, i, v, &pdi, &pi) || pdi >= 64) {
                t->role[a][i] = R_DESG;     /* toward a host or a router */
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
            t->role[a][i] = mine ? R_DESG : R_ALTN;
        }
    }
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
    return t->role[a][i] != R_ALTN;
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
                static const char *roles[] = { "Desg", "Root", "Altn", "Desg" };
                int role = t->role[a][i];
                char name[16];
                if (bundled)
                    snprintf(name, sizeof name, "Po%d", d->ifs[i].chan);
                else
                    snprintf(name, sizeof name, "%s", d->ifs[i].shortname);
                char pn[16];
                snprintf(pn, sizeof pn, "%d.%d", d->ifs[i].stp_prio, port_num(d, i));
                buf_printf(b, "%-19s %s %s %-9d %-8s %s\n", name, roles[role], role == R_ALTN ? "BLK" : "FWD",
                           port_cost(d, i), pn, edge(d, i) ? "P2p Edge " : "P2p ");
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
                  "Loopguard Default                       is disabled\n"
                  "EtherChannel misconfig guard            is enabled\n"
                  "UplinkFast                              is disabled\n"
                  "BackboneFast                            is disabled\n"
                  "Configured Pathcost method used is short\n",
               d->stp_portfast_default ? "enabled" : "disabled", d->stp_bpduguard_default ? "enabled" : "disabled");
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
            char m[200];
            snprintf(m, sizeof m, "%%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port %s with BPDU Guard enabled. "
                                  "Disabling port.", f->shortname);
            errdisable(d, i, "bpduguard", m);
        }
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
