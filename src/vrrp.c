/*
 * VRRP (version 2, as classic IOS configures it with "vrrp N ip"): routers
 * on a LAN share a virtual IP; the master answers for it, with the virtual
 * MAC 0000.5e00.01XX (XX the group), and the backups wait. A router whose
 * own address is the virtual IP owns it: priority 255, always master.
 * Otherwise the highest priority wins, then the highest primary address.
 * Unlike HSRP, preemption is on unless turned off; a master with
 * preemption off on the others keeps the job against a better one.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>

enum { V_INIT, V_BACKUP, V_MASTER };
static const char *VNAME[] = { "Init", "Backup", "Master" };

typedef struct {
    int dev, ifidx, num;
} Held;
static Held held[64];
static int nheld;

typedef struct {
    int dev, ifidx, g;
} Mem;

static int eligible(const Device *d, int i, int g)
{
    const Iface *f = &d->ifs[i];
    return d->type == DEV_ROUTER && f->exists && f->vrrp[g].used && f->vrrp[g].vip && f->ip_set && if_up(d, i);
}

static int prio_of(const Device *d, int i, int g)
{
    const Iface *f = &d->ifs[i];
    return f->ip_set && f->ip == f->vrrp[g].vip ? 255 : f->vrrp[g].prio;
}

static int members(Device *d, int i, int g, Mem *m, int max)
{
    int n = 0;
    m[n++] = (Mem){ dev_index(d), i, g };
    int pd[64], pi[64];
    int np = segment_peers(d, i, pd, pi, 64);
    int num = d->ifs[i].vrrp[g].num;
    for (int k = 0; k < np && n < max; k++) {
        Device *e = &LAB.devs[pd[k]];
        for (int q = 0; q < 2; q++)
            if (e->ifs[pi[k]].vrrp[q].used && e->ifs[pi[k]].vrrp[q].num == num && eligible(e, pi[k], q))
                m[n++] = (Mem){ pd[k], pi[k], q };
    }
    return n;
}

static int better(const Mem *a, const Mem *b)
{
    const Device *da = &LAB.devs[a->dev], *db = &LAB.devs[b->dev];
    int pa = prio_of(da, a->ifidx, a->g), pb = prio_of(db, b->ifidx, b->g);
    return pa != pb ? pa > pb : da->ifs[a->ifidx].ip > db->ifs[b->ifidx].ip;
}

static int is_held(const Mem *m)
{
    const Iface *f = &LAB.devs[m->dev].ifs[m->ifidx];
    for (int k = 0; k < nheld; k++)
        if (held[k].dev == m->dev && held[k].ifidx == m->ifidx && held[k].num == f->vrrp[m->g].num)
            return 1;
    return 0;
}

/* the master of (d, i)'s group g: an index into m, -1 for none */
static int elect(Mem *m, int n)
{
    int act = -1;
    for (int k = 0; k < n; k++)
        if (is_held(&m[k]))
            act = k;
    for (int k = 0; k < n; k++) {
        const Device *e = &LAB.devs[m[k].dev];
        int pre = e->ifs[m[k].ifidx].vrrp[m[k].g].preempt || prio_of(e, m[k].ifidx, m[k].g) == 255;
        if (act >= 0 && k != act && pre && better(&m[k], &m[act]))
            act = k;
    }
    if (act < 0)
        for (int k = 0; k < n; k++)
            if (act < 0 || better(&m[k], &m[act]))
                act = k;
    return act;
}

static int role(Device *d, int i, int g, uint32_t *master_ip, int *master_prio)
{
    if (master_ip)
        *master_ip = 0;
    if (!eligible(d, i, g))
        return V_INIT;
    Mem m[16];
    int n = members(d, i, g, m, 16), a = elect(m, n);
    if (a >= 0) {
        const Device *e = &LAB.devs[m[a].dev];
        if (master_ip)
            *master_ip = e->ifs[m[a].ifidx].ip;
        if (master_prio)
            *master_prio = prio_of(e, m[a].ifidx, m[a].g);
    }
    return a == 0 ? V_MASTER : V_BACKUP;
}

static void vmac(const Iface *f, int g, uint8_t mac[6])
{
    uint8_t m[6] = { 0x00, 0x00, 0x5e, 0x00, 0x01, (uint8_t)f->vrrp[g].num };
    memcpy(mac, m, 6);
}

int vrrp_used(const Iface *f)
{
    return f->vrrp[0].used || f->vrrp[1].used;
}

int vrrp_owner(const Device *dd, int i, uint32_t ip, uint8_t mac[6])
{
    Device *d = (Device *)dd;
    if (d->type != DEV_ROUTER)
        return 0;
    const Iface *f = &d->ifs[i];
    for (int g = 0; g < 2; g++)
        if (f->vrrp[g].used && f->vrrp[g].vip == ip && role(d, i, g, NULL, NULL) == V_MASTER) {
            if (mac)
                vmac(f, g, mac);
            return 1;
        }
    return 0;
}

/* --- state changes and their messages -------------------------------------------------------------- */

static unsigned char snap[64][MAX_IF][2];

void vrrp_snapshot(void)
{
    for (int di = 0; di < LAB.ndev && di < 64; di++)
        for (int i = 0; i < LAB.devs[di].nif; i++)
            for (int g = 0; g < 2; g++)
                snap[di][i][g] = (unsigned char)role(&LAB.devs[di], i, g, NULL, NULL);
}

void vrrp_report(void)
{
    int now[64][MAX_IF][2];
    for (int di = 0; di < LAB.ndev && di < 64; di++)
        for (int i = 0; i < LAB.devs[di].nif; i++)
            for (int g = 0; g < 2; g++)
                now[di][i][g] = role(&LAB.devs[di], i, g, NULL, NULL);
    nheld = 0;
    for (int di = 0; di < LAB.ndev && di < 64; di++)
        for (int i = 0; i < LAB.devs[di].nif; i++)
            for (int g = 0; g < 2; g++)
                if (now[di][i][g] == V_MASTER && nheld < 64)
                    held[nheld++] = (Held){ di, i, LAB.devs[di].ifs[i].vrrp[g].num };
    if (net_quiet)
        return;
    for (int di = 0; di < LAB.ndev && di < 64; di++) {
        Device *d = &LAB.devs[di];
        for (int i = 0; i < d->nif; i++)
            for (int g = 0; g < 2; g++) {
                int a = snap[di][i][g], b = now[di][i][g];
                if (a == b || !d->ifs[i].vrrp[g].used)
                    continue;
                dev_log_later(d, b == V_MASTER ? 3600 : 400, "%%VRRP-6-STATECHANGE: %s Grp %d state %s -> %s",
                              d->ifs[i].shortname, d->ifs[i].vrrp[g].num, VNAME[a], VNAME[b]);
            }
    }
}

void vrrp_forget(void)
{
    nheld = 0;
    vrrp_snapshot();
    vrrp_report();
}

/* --- commands ------------------------------------------------------------------------------------------ */

static int slot(Iface *f, int num, int make)
{
    for (int g = 0; g < 2; g++)
        if (f->vrrp[g].used && f->vrrp[g].num == num)
            return g;
    if (!make)
        return -1;
    for (int g = 0; g < 2; g++)
        if (!f->vrrp[g].used) {
            memset(&f->vrrp[g], 0, sizeof f->vrrp[g]);
            f->vrrp[g].used = 1;
            f->vrrp[g].num = num;
            f->vrrp[g].prio = 100;
            f->vrrp[g].preempt = 1;
            return g;
        }
    return -1;
}

/* vrrp N ip A.B.C.D | vrrp N priority P | vrrp N preempt | vrrp N description LINE */
int c_vrrp(Session *s, char **v, int n, int neg)
{
    (void)n;
    Iface *f = &s->dev->ifs[s->cur_if];
    int num = atoi(v[1]);
    int g = slot(f, num, !neg);
    if (g < 0) {
        if (!neg)
            out(s, "% netsim simulates two VRRP groups per interface\n");
        return 0;
    }
    const char *what = v[2];
    if (!strcmp(what, "ip")) {
        if (neg) {
            f->vrrp[g].used = 0;
        } else {
            uint32_t ip;
            ip_parse(v[3], &ip);
            if (f->ip_set && (ip & f->mask) != (f->ip & f->mask)) {
                outf(s, "%% Address %s in group %d is not on the subnet of %s\n", v[3], num, f->name);
                return 0;
            }
            f->vrrp[g].vip = ip;
        }
    } else if (!strcmp(what, "priority")) {
        f->vrrp[g].prio = neg ? 100 : atoi(v[3]);
    } else if (!strcmp(what, "preempt")) {
        f->vrrp[g].preempt = !neg;
    } else if (!strcmp(what, "description")) {
        snprintf(f->vrrp[g].desc, sizeof f->vrrp[g].desc, "%s", neg ? "" : v[3]);
    }
    changed(s);
    lab_changed();
    return 0;
}

void vrrp_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    for (int g = 0; g < 2; g++) {
        if (!f->vrrp[g].used)
            continue;
        int num = f->vrrp[g].num;
        if (f->vrrp[g].desc[0])
            buf_printf(b, " vrrp %d description %s\n", num, f->vrrp[g].desc);
        if (f->vrrp[g].vip) {
            char ip[16];
            ip_str(f->vrrp[g].vip, ip);
            buf_printf(b, " vrrp %d ip %s\n", num, ip);
        }
        if (f->vrrp[g].prio != 100)
            buf_printf(b, " vrrp %d priority %d\n", num, f->vrrp[g].prio);
        if (!f->vrrp[g].preempt)
            buf_printf(b, " no vrrp %d preempt\n", num);
    }
}

/* the master-down interval: three advertisements, and a skew that makes
 * the best backup speak first */
static void down_interval(int prio, char *b, size_t n)
{
    int skew = (256 - prio) * 1000 / 256;
    snprintf(b, n, "%d.%03d", 3 + skew / 1000, skew % 1000);
}

int sh_vrrp(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    int brief = n > 2 && !strcmp(v[2], "brief");
    if (brief)
        out(s, "Interface          Grp Pri Time  Own Pre State   Master addr     Group addr\n");
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        for (int g = 0; g < 2; g++) {
            if (!f->exists || !f->vrrp[g].used)
                continue;
            uint32_t mip;
            int mp = 0;
            int r = role(d, i, g, &mip, &mp);
            int p = prio_of(d, i, g);
            char ms[16] = "unknown", vs[16] = "unknown", di[16];
            if (r != V_INIT && mip)
                ip_str(mip, ms);
            if (f->vrrp[g].vip)
                ip_str(f->vrrp[g].vip, vs);
            down_interval(p, di, sizeof di);
            int own = p == 255;
            if (brief) {
                char t[16];
                snprintf(t, sizeof t, "%d", 3000 + (256 - p) * 1000 / 256);
                outf(s, "%-18s %-3d %-3d %-5s %-3s %-3s %-7s %-15s %s\n", f->shortname, f->vrrp[g].num, p, t,
                     own ? "Y" : "", f->vrrp[g].preempt ? "Y" : "", VNAME[r], ms, vs);
                continue;
            }
            uint8_t m[6];
            vmac(f, g, m);
            outf(s, "%s - Group %d\n", f->name, f->vrrp[g].num);
            if (f->vrrp[g].desc[0])
                outf(s, "  %s\n", f->vrrp[g].desc);
            outf(s, "  State is %s\n  Virtual IP address is %s\n"
                    "  Virtual MAC address is %02x%02x.%02x%02x.%02x%02x\n"
                    "  Advertisement interval is 1.000 sec\n  Preemption %s\n  Priority is %d%s\n",
                 VNAME[r], vs, m[0], m[1], m[2], m[3], m[4], m[5],
                 f->vrrp[g].preempt ? "enabled" : "disabled", p, own ? " (owner)" : "");
            if (r == V_MASTER)
                outf(s, "  Master Router is %s (local), priority is %d\n", ms, p);
            else if (r == V_BACKUP)
                outf(s, "  Master Router is %s, priority is %d\n", ms, mp);
            else
                out(s, "  Master Router is unknown, priority is unknown\n");
            outf(s, "  Master Advertisement interval is 1.000 sec\n  Master Down interval is %s sec\n", di);
        }
    }
    return 0;
}

int vrrp_advert(Device *d, int i, int g, GroupHello *h)
{
    const Iface *f = &d->ifs[i];
    if (d->type != DEV_ROUTER || !f->vrrp[g].used || role(d, i, g, NULL, NULL) != V_MASTER)
        return 0;
    h->state = 0;
    h->num = f->vrrp[g].num;
    h->prio = prio_of(d, i, g);
    h->ver = 2;
    h->vip = f->vrrp[g].vip;
    vmac(f, g, h->mac);
    return 1;
}
