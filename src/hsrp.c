/*
 * HSRP: routers on a LAN share a virtual IP (and a virtual MAC); the
 * active one answers for it, the standby takes over when the active goes.
 * Highest priority wins, then the highest interface address; an active
 * router keeps the job against a better one unless that one preempts.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>

enum { H_INIT, H_LISTEN, H_STANDBY, H_ACTIVE };
static const char *HNAME[] = { "Init", "Listen", "Standby", "Active" };

typedef struct {
    int dev, ifidx, num;
} Held;
static Held held[64];
static int nheld;

typedef struct {
    int dev, ifidx, g;      /* g: index into the interface's hsrp[] */
} Mem;

static int eligible(const Device *d, int i, int g)
{
    const Iface *f = &d->ifs[i];
    return d->type == DEV_ROUTER && f->exists && f->hsrp[g].used && f->hsrp[g].vip && f->ip_set && if_up(d, i);
}

/* the routers in the same group on (d, i)'s segment, d's own interface first */
static int members(Device *d, int i, int g, Mem *m, int max)
{
    int n = 0;
    m[n++] = (Mem){ dev_index(d), i, g };
    int pd[64], pi[64];
    int np = segment_peers(d, i, pd, pi, 64);
    int num = d->ifs[i].hsrp[g].num;
    for (int k = 0; k < np && n < max; k++) {
        Device *e = &LAB.devs[pd[k]];
        for (int q = 0; q < 2; q++)
            if (e->ifs[pi[k]].hsrp[q].used && e->ifs[pi[k]].hsrp[q].num == num && eligible(e, pi[k], q))
                m[n++] = (Mem){ pd[k], pi[k], q };
    }
    return n;
}

/* the group's priority now: the configured one, less the decrement of each
 * tracked interface whose line protocol is down (never below 0) */
static int eff_prio(const Device *d, int i, int g)
{
    const Iface *f = &d->ifs[i];
    int p = f->hsrp[g].prio;
    for (int t = 0; t < f->hsrp[g].ntrack; t++)
        if (!if_up(d, f->hsrp[g].track_if[t]))
            p -= f->hsrp[g].track_dec[t];
    return p < 0 ? 0 : p;
}

static int better(const Mem *a, const Mem *b)
{
    const Iface *fa = &LAB.devs[a->dev].ifs[a->ifidx], *fb = &LAB.devs[b->dev].ifs[b->ifidx];
    int pa = eff_prio(&LAB.devs[a->dev], a->ifidx, a->g), pb = eff_prio(&LAB.devs[b->dev], b->ifidx, b->g);
    return pa != pb ? pa > pb : fa->ip > fb->ip;
}

static int is_held(const Mem *m)
{
    const Iface *f = &LAB.devs[m->dev].ifs[m->ifidx];
    for (int k = 0; k < nheld; k++)
        if (held[k].dev == m->dev && held[k].ifidx == m->ifidx && held[k].num == f->hsrp[m->g].num)
            return 1;
    return 0;
}

/* who is active and standby in (d, i)'s group g: indexes into m, -1 for none */
static void elect(Mem *m, int n, int *act, int *stb)
{
    *act = *stb = -1;
    for (int k = 0; k < n; k++)
        if (is_held(&m[k]))
            *act = k;
    /* a better router that preempts takes over */
    for (int k = 0; k < n; k++) {
        const Iface *f = &LAB.devs[m[k].dev].ifs[m[k].ifidx];
        if (*act >= 0 && k != *act && f->hsrp[m[k].g].preempt && better(&m[k], &m[*act]))
            *act = k;
    }
    if (*act < 0)
        for (int k = 0; k < n; k++)
            if (*act < 0 || better(&m[k], &m[*act]))
                *act = k;
    for (int k = 0; k < n; k++)
        if (k != *act && (*stb < 0 || better(&m[k], &m[*stb])))
            *stb = k;
}

static int role(Device *d, int i, int g, uint32_t *act_ip, uint32_t *stb_ip, int *stb_prio)
{
    if (act_ip)
        *act_ip = 0;
    if (stb_ip)
        *stb_ip = 0;
    if (!eligible(d, i, g))
        return H_INIT;
    Mem m[16];
    int n = members(d, i, g, m, 16), a, sb;
    elect(m, n, &a, &sb);
    if (act_ip && a >= 0)
        *act_ip = LAB.devs[m[a].dev].ifs[m[a].ifidx].ip;
    if (stb_ip && sb >= 0) {
        *stb_ip = LAB.devs[m[sb].dev].ifs[m[sb].ifidx].ip;
        if (stb_prio)
            *stb_prio = eff_prio(&LAB.devs[m[sb].dev], m[sb].ifidx, m[sb].g);
    }
    return a == 0 ? H_ACTIVE : sb == 0 ? H_STANDBY : H_LISTEN;
}

static void vmac(const Iface *f, int g, uint8_t mac[6])
{
    int num = f->hsrp[g].num;
    if (f->hsrp_ver == 2) {
        uint8_t m[6] = { 0x00, 0x00, 0x0c, 0x9f, (uint8_t)(0xf0 | (num >> 8 & 0x0f)), (uint8_t)num };
        memcpy(mac, m, 6);
    } else {
        uint8_t m[6] = { 0x00, 0x00, 0x0c, 0x07, 0xac, (uint8_t)num };
        memcpy(mac, m, 6);
    }
}

int hsrp_owner(const Device *dd, int i, uint32_t ip, uint8_t mac[6])
{
    Device *d = (Device *)dd;
    if (d->type != DEV_ROUTER)
        return 0;
    const Iface *f = &d->ifs[i];
    for (int g = 0; g < 2; g++)
        if (f->hsrp[g].used && f->hsrp[g].vip == ip && role(d, i, g, NULL, NULL, NULL) == H_ACTIVE) {
            if (mac)
                vmac(f, g, mac);
            return 1;
        }
    return 0;
}

/* --- state changes and their messages -------------------------------------------------------------- */

static unsigned char snap[64][MAX_IF][2];

/* a new lab: every router starts together, a fresh election, no messages */
void hsrp_forget(void)
{
    nheld = 0;
    hsrp_snapshot();
    hsrp_report();
    vrrp_forget();
    ospf6_forget();
}

void hsrp_snapshot(void)
{
    vrrp_snapshot();
    for (int di = 0; di < LAB.ndev && di < 64; di++)
        for (int i = 0; i < LAB.devs[di].nif; i++)
            for (int g = 0; g < 2; g++)
                snap[di][i][g] = (unsigned char)role(&LAB.devs[di], i, g, NULL, NULL, NULL);
}

/* (VRRP and OSPFv3 settle here too: this runs after every command and cable change) */
void hsrp_report(void)
{
    vrrp_report();
    ospf6_settle();
    int now[64][MAX_IF][2];
    for (int di = 0; di < LAB.ndev && di < 64; di++)
        for (int i = 0; i < LAB.devs[di].nif; i++)
            for (int g = 0; g < 2; g++)
                now[di][i][g] = role(&LAB.devs[di], i, g, NULL, NULL, NULL);
    /* the active ones keep the job from now on */
    nheld = 0;
    for (int di = 0; di < LAB.ndev && di < 64; di++)
        for (int i = 0; i < LAB.devs[di].nif; i++)
            for (int g = 0; g < 2; g++)
                if (now[di][i][g] == H_ACTIVE && nheld < 64)
                    held[nheld++] = (Held){ di, i, LAB.devs[di].ifs[i].hsrp[g].num };
    if (net_quiet)
        return;
    for (int di = 0; di < LAB.ndev && di < 64; di++) {
        Device *d = &LAB.devs[di];
        for (int i = 0; i < d->nif; i++)
            for (int g = 0; g < 2; g++) {
                int a = snap[di][i][g], b = now[di][i][g];
                if (a == b || !d->ifs[i].hsrp[g].used)
                    continue;
                const char *n = d->ifs[i].shortname;
                int num = d->ifs[i].hsrp[g].num;
                if (b == H_INIT || (a == H_ACTIVE && b == H_LISTEN) || (a == H_STANDBY && b == H_LISTEN)) {
                    if (a >= H_STANDBY)
                        dev_log_later(d, 400, "%%HSRP-5-STATECHANGE: %s Grp %d state %s -> %s", n, num, HNAME[a],
                                      b == H_INIT ? "Init" : "Speak");
                    continue;
                }
                if (a < H_STANDBY)
                    dev_log_later(d, 2000, "%%HSRP-5-STATECHANGE: %s Grp %d state Speak -> Standby", n, num);
                if (b == H_ACTIVE)
                    dev_log_later(d, a < H_STANDBY ? 3000 : 600, "%%HSRP-5-STATECHANGE: %s Grp %d state Standby -> Active", n, num);
            }
    }
}

/* --- commands ------------------------------------------------------------------------------------------ */

static int targets(Session *s, int *l)
{
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        return s->nrange;
    }
    l[0] = s->cur_if;
    return 1;
}

static int slot(Iface *f, int num, int make)
{
    for (int g = 0; g < 2; g++)
        if (f->hsrp[g].used && f->hsrp[g].num == num)
            return g;
    if (!make)
        return -1;
    for (int g = 0; g < 2; g++)
        if (!f->hsrp[g].used) {
            memset(&f->hsrp[g], 0, sizeof f->hsrp[g]);
            f->hsrp[g].used = 1;
            f->hsrp[g].num = num;
            f->hsrp[g].prio = 100;
            return g;
        }
    return -1;
}

/* standby [N] ip A.B.C.D | standby [N] priority P | standby [N] preempt | standby version 1|2 */
int c_standby(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        Iface *f = &s->dev->ifs[l[k]];
        if (!strcmp(v[1], "version")) {
            int ver = neg ? 1 : atoi(v[2]);
            if (ver == 1)
                for (int g = 0; g < 2; g++)
                    if (f->hsrp[g].used && f->hsrp[g].num > 255) {
                        out(s, "% Group number must be in range 0-255 for HSRP version 1\n");
                        return 0;
                    }
            f->hsrp_ver = ver;
            continue;
        }
        int i = 1, num = 0;
        if (v[1][0] >= '0' && v[1][0] <= '9') {
            num = atoi(v[1]);
            i = 2;
        }
        if (num > 255 && f->hsrp_ver != 2) {
            out(s, "% Group number must be in range 0-255 for HSRP version 1\n");
            return 0;
        }
        int g = slot(f, num, !neg);
        if (g < 0) {
            if (!neg)
                out(s, "% netsim simulates two HSRP groups per interface\n");
            continue;
        }
        const char *what = v[i];
        if (!strcmp(what, "ip")) {
            if (neg) {
                f->hsrp[g].used = 0;
                continue;
            }
            uint32_t ip;
            ip_parse(v[i + 1], &ip);
            if (f->ip_set && (ip & f->mask) != (f->ip & f->mask)) {
                outf(s, "%% Address %s in group %d is not on the subnet of %s\n", v[i + 1], num, f->name);
                return 0;
            }
            if (f->ip_set && ip == f->ip) {
                out(s, "% address cannot equal interface IP address\n");
                return 0;
            }
            f->hsrp[g].vip = ip;
        } else if (!strcmp(what, "priority")) {
            f->hsrp[g].prio = neg ? 100 : atoi(v[i + 1]);
        } else if (!strcmp(what, "preempt")) {
            f->hsrp[g].preempt = !neg;
        } else if (!strcmp(what, "track")) {
            int ti = if_find(s->dev, v[i + 1]);
            if (ti < 0)
                continue;
            int dec = 10;               /* (the default decrement) */
            for (int q = i + 2; q < n; q++)
                if (v[q][0] >= '0' && v[q][0] <= '9')
                    dec = atoi(v[q]);
            int t;
            for (t = 0; t < f->hsrp[g].ntrack && f->hsrp[g].track_if[t] != ti; t++)
                ;
            if (neg) {
                if (t < f->hsrp[g].ntrack) {
                    for (; t + 1 < f->hsrp[g].ntrack; t++) {
                        f->hsrp[g].track_if[t] = f->hsrp[g].track_if[t + 1];
                        f->hsrp[g].track_dec[t] = f->hsrp[g].track_dec[t + 1];
                    }
                    f->hsrp[g].ntrack--;
                }
                continue;
            }
            if (t == f->hsrp[g].ntrack) {
                if (t >= 4) {
                    out(s, "% netsim tracks four interfaces per group\n");
                    continue;
                }
                f->hsrp[g].ntrack++;
            }
            f->hsrp[g].track_if[t] = ti;
            f->hsrp[g].track_dec[t] = dec;
        }
    }
    changed(s);
    lab_changed();
    return 0;
}

void hsrp_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->hsrp_ver == 2)
        buf_adds(b, " standby version 2\n");
    for (int g = 0; g < 2; g++) {
        if (!f->hsrp[g].used)
            continue;
        char gn[8] = "";
        if (f->hsrp[g].num)
            snprintf(gn, sizeof gn, " %d", f->hsrp[g].num);
        if (f->hsrp[g].vip) {
            char ip[16];
            ip_str(f->hsrp[g].vip, ip);
            buf_printf(b, " standby%s ip %s\n", gn, ip);
        }
        if (f->hsrp[g].prio != 100)
            buf_printf(b, " standby%s priority %d\n", gn, f->hsrp[g].prio);
        if (f->hsrp[g].preempt)
            buf_printf(b, " standby%s preempt\n", gn);
        for (int t = 0; t < f->hsrp[g].ntrack; t++)
            buf_printf(b, " standby%s track %s %d\n", gn, d->ifs[f->hsrp[g].track_if[t]].name,
                       f->hsrp[g].track_dec[t]);
    }
}

int sh_standby(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    int brief = n > 2 && !strcmp(v[2], "brief");
    if (brief)
        out(s, "                     P indicates configured to preempt.\n                     |\n"
               "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n");
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        for (int g = 0; g < 2; g++) {
            if (!f->exists || !f->hsrp[g].used)
                continue;
            uint32_t a, sb;
            int sp = 0;
            int r = role(d, i, g, &a, &sb, &sp);
            char as[16] = "unknown", ss[16] = "unknown", vs[16] = "unknown";
            if (r == H_ACTIVE)
                snprintf(as, sizeof as, "local");
            else if (a)
                ip_str(a, as);
            if (r == H_STANDBY)
                snprintf(ss, sizeof ss, "local");
            else if (sb)
                ip_str(sb, ss);
            if (f->hsrp[g].vip)
                ip_str(f->hsrp[g].vip, vs);
            const char *st = r == H_ACTIVE ? "Active" : r == H_STANDBY ? "Standby" : r == H_LISTEN ? "Listen" : "Init";
            if (r == H_INIT) {
                snprintf(as, sizeof as, "unknown");
                snprintf(ss, sizeof ss, "unknown");
            }
            if (brief) {
                outf(s, "%-11s %-4d %-3d %c %-7s %-15s %-15s %s\n", f->shortname, f->hsrp[g].num, eff_prio(d, i, g),
                     f->hsrp[g].preempt ? 'P' : ' ', st, as, ss, vs);
                continue;
            }
            uint8_t m[6];
            vmac(f, g, m);
            char ms[16];
            snprintf(ms, sizeof ms, "%02x%02x.%02x%02x.%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
            outf(s, "%s - Group %d%s\n  State is %s\n    2 state changes, last state change 00:01:23\n"
                    "  Virtual IP address is %s\n  Active virtual MAC address is %s (MAC %s)\n"
                    "    Local virtual MAC address is %s (v%d default)\n  Hello time 3 sec, hold time 10 sec\n",
                 f->name, f->hsrp[g].num, f->hsrp_ver == 2 ? " (version 2)" : "", st, vs, r == H_INIT ? "unknown" : ms,
                 r == H_ACTIVE ? "In Use" : "Not In Use", ms, f->hsrp_ver == 2 ? 2 : 1);
            if (r == H_ACTIVE)
                out(s, "    Next hello sent in 1.024 secs\n");
            out(s, f->hsrp[g].preempt ? "  Preemption enabled\n" : "  Preemption disabled\n");
            if (r == H_ACTIVE)
                out(s, "  Active router is local\n");
            else
                outf(s, "  Active router is %s%s\n", as, a ? ", priority unknown (expires in 9.344 sec)" : "");
            if (r == H_STANDBY)
                out(s, "  Standby router is local\n");
            else if (sb)
                outf(s, "  Standby router is %s, priority %d (expires in 9.248 sec)\n", ss, sp);
            else
                out(s, "  Standby router is unknown\n");
            outf(s, "  Priority %d (configured %d)\n", eff_prio(d, i, g), f->hsrp[g].prio);
            for (int t = 0; t < f->hsrp[g].ntrack; t++)
                outf(s, "    Track interface %s state %s decrement %d\n", d->ifs[f->hsrp[g].track_if[t]].name,
                     if_up(d, f->hsrp[g].track_if[t]) ? "Up" : "Down", f->hsrp[g].track_dec[t]);
            outf(s, "  Group name is \"hsrp-%s-%d\" (default)\n", f->shortname, f->hsrp[g].num);
        }
    }
    return 0;
}

int hsrp_hello(Device *d, int i, int g, GroupHello *h)
{
    const Iface *f = &d->ifs[i];
    if (d->type != DEV_ROUTER || !f->hsrp[g].used)
        return 0;
    int r = role(d, i, g, NULL, NULL, NULL);
    if (r != H_ACTIVE && r != H_STANDBY)
        return 0;
    h->state = r == H_ACTIVE ? 16 : 8;
    h->num = f->hsrp[g].num;
    h->prio = eff_prio(d, i, g);
    h->ver = f->hsrp_ver == 2 ? 2 : 1;
    h->vip = f->hsrp[g].vip;
    if (r == H_ACTIVE)
        vmac(f, g, h->mac);
    else
        memcpy(h->mac, f->kind == IF_SUB ? d->ifs[f->parent].mac : f->mac, 6);
    return 1;
}
