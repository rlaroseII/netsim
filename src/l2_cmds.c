/* Spanning tree, EtherChannel and port security: their commands and show output. */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void stp_show(Buf *b, Device *d, int only_vlan);
void stp_summary(Buf *b, Device *d);
void stp_inconsistent(Buf *b, Device *d);

static int targets(Session *s, int *l)
{
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        return s->nrange;
    }
    l[0] = s->cur_if;
    return 1;
}

/* --- spanning tree ------------------------------------------------------------------------------- */

int c_stp_mode(Session *s, char **v, int n, int neg)
{
    (void)n;
    s->dev->stp_rapid = !neg && !strcmp(v[2], "rapid-pvst");
    changed(s);
    return 0;
}

int c_stp_prio(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    unsigned char set[MAX_VLAN + 1];
    memset(set, 0, sizeof set);
    if (parse_vlan_list(v[2], set, 1) < 0) {
        caret_word(s, 2);
        return 0;
    }
    unsigned p = 32768;
    if (!neg && !strcmp(v[3], "priority")) {
        p = (unsigned)atoi(v[4]);
        if (p % 4096) {
            out(s, "% Bridge Priority must be in increments of 4096.\n% Allowed values are: \n"
                   "  0     4096  8192  12288 16384 20480 24576 28672\n"
                   "  32768 36864 40960 45056 49152 53248 57344 61440\n");
            return 0;
        }
    }
    for (int vl = 1; vl <= MAX_VLAN; vl++) {
        if (!set[vl])
            continue;
        unsigned q = p;
        if (!neg && !strcmp(v[3], "root")) {
            if (!strcmp(v[4], "secondary"))
                q = 28672;
            else {
                /* primary: 24576, or below the current root's */
                q = 24576;
                for (int k = 0; k < LAB.ndev; k++) {
                    Device *o = &LAB.devs[k];
                    if (o == d || o->type != DEV_SWITCH || !vlan_exists(o, vl))
                        continue;
                    unsigned op = o->stp_vprio[vl] ? (o->stp_vprio[vl] == 65535 ? 0 : o->stp_vprio[vl]) : 32768;
                    while (op <= q && q >= 4096)
                        q -= 4096;
                }
            }
        }
        d->stp_vprio[vl] = q == 32768 ? 0 : q == 0 ? 65535 : (unsigned short)q;
    }
    changed(s);
    return 0;
}

int c_stp_default(Session *s, char **v, int n, int neg)
{
    if (!strcmp(v[1], "loopguard")) {
        s->dev->stp_loopguard_default = !neg;
        changed(s);
        return 0;
    }
    if (n == 3)
        s->dev->stp_portfast_default = !neg;
    else
        s->dev->stp_bpduguard_default = !neg;
    changed(s);
    return 0;
}

static const char PORTFAST_WARN[] =
    "%Warning: portfast should only be enabled on ports connected to a single\n"
    " host. Connecting hubs, concentrators, switches, bridges, etc... to this\n"
    " interface  when portfast is enabled, can cause temporary bridging loops.\n"
    " Use with CAUTION\n\n";

int c_stp_if(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = targets(s, l);
    Device *d = s->dev;
    for (int k = 0; k < nl; k++) {
        Iface *f = &d->ifs[l[k]];
        const char *w = v[1];
        if (!strcmp(w, "portfast")) {
            f->stp_portfast = neg ? 0 : n > 2 && !strcmp(v[2], "disable") ? 2 : 1;
            if (f->stp_portfast == 1 && s->script != 2) {
                out(s, PORTFAST_WARN);
                if (sw_oper_mode(d, l[k]) != SW_ACCESS)
                    outf(s, "%%Portfast has been configured on %s but will only\n have effect when the interface "
                            "is in a non-trunking mode.\n", f->name);
            }
        } else if (!strcmp(w, "bpduguard"))
            f->stp_bpduguard = neg ? 0 : !strcmp(v[2], "enable") ? 1 : 2;
        else if (!strcmp(w, "bpdufilter"))
            f->stp_bpdufilter = neg ? 0 : !strcmp(v[2], "enable") ? 1 : 2;
        else if (!strcmp(w, "guard"))
            f->stp_guard = neg ? 0 : !strcmp(v[2], "root") ? 1 : !strcmp(v[2], "loop") ? 2 : 3;
        else if (!strcmp(w, "cost"))
            f->stp_cost = neg ? 0 : atoi(v[2]);
        else if (!strcmp(w, "port-priority")) {
            int p = neg ? 128 : atoi(v[2]);
            if (p % 16) {
                out(s, "% Port Priority in increments of 16 is required\n");
                return 0;
            }
            f->stp_prio = p;
        }
    }
    changed(s);
    return 0;
}

static void vlan_groups(Buf *b, const Device *d)
{
    /* vlans with the same priority, as one line: spanning-tree vlan 1,10 priority 24576 */
    unsigned char done[MAX_VLAN + 1];
    memset(done, 0, sizeof done);
    for (int v = 1; v <= MAX_VLAN; v++) {
        if (!d->stp_vprio[v] || done[v])
            continue;
        unsigned short p = d->stp_vprio[v];
        unsigned char set[MAX_VLAN + 1];
        memset(set, 0, sizeof set);
        for (int w = v; w <= MAX_VLAN; w++)
            if (d->stp_vprio[w] == p) {
                set[w] = 1;
                done[w] = 1;
            }
        buf_adds(b, "spanning-tree vlan ");
        int first = 1;
        for (int w = 1; w <= MAX_VLAN; w++) {
            if (!set[w])
                continue;
            int e = w;
            while (e + 1 <= MAX_VLAN && set[e + 1])
                e++;
            buf_printf(b, "%s%d", first ? "" : ",", w);
            if (e > w)
                buf_printf(b, "-%d", e);
            first = 0;
            w = e;
        }
        buf_printf(b, " priority %u\n", p == 65535 ? 0 : p);
    }
}

/* no spanning-tree vlan N: on and off by VLAN */
int c_stp_vlan(Session *s, char **v, int n, int neg)
{
    (void)n;
    unsigned char set[MAX_VLAN + 1];
    memset(set, 0, sizeof set);
    if (parse_vlan_list(v[2], set, 1) < 0) {
        caret_word(s, 2);
        return 0;
    }
    for (int vl = 1; vl <= MAX_VLAN; vl++)
        if (set[vl])
            s->dev->stp_off[vl] = (unsigned char)neg;
    changed(s);
    return 0;
}

/* storm-control broadcast level L | storm-control action shutdown|trap */
int c_storm(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = targets(s, l);
    int lvl = 0;
    if (!strcmp(v[1], "broadcast") && !neg) {
        char *e;
        double x = strtod(v[3], &e);
        if (*e || x < 0 || x > 100) {
            caret_word(s, 3);
            return 0;
        }
        lvl = (int)(x * 100 + 0.5);
    }
    for (int k = 0; k < nl; k++) {
        Iface *f = &s->dev->ifs[l[k]];
        if (!strcmp(v[1], "broadcast"))
            f->storm_bc = neg ? 0 : lvl;
        else
            f->storm_action = neg ? 0 : !strcmp(v[2], "shutdown") ? 1 : 2;
        if (neg)
            f->storm_blocking = 0;
    }
    (void)n;
    changed(s);
    return 0;
}

void stp_config_text(Buf *b, const Device *d)
{
    buf_printf(b, "spanning-tree mode %s\n", d->stp_rapid ? "rapid-pvst" : "pvst");
    if (d->stp_loopguard_default)
        buf_adds(b, "spanning-tree loopguard default\n");
    if (d->stp_portfast_default)
        buf_adds(b, "spanning-tree portfast default\n");
    if (d->stp_bpduguard_default)
        buf_adds(b, "spanning-tree portfast bpduguard default\n");
    buf_adds(b, "spanning-tree extend system-id\n");
    for (int v = 1; v <= MAX_VLAN; v++)
        if (d->stp_off[v])
            buf_printf(b, "no spanning-tree vlan %d\n", v);
    vlan_groups(b, d);
}

void l2_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->psec) {
        buf_adds(b, " switchport port-security\n");
        if (f->psec_max != 1)
            buf_printf(b, " switchport port-security maximum %d\n", f->psec_max);
        if (f->psec_viol != PSEC_SHUTDOWN)
            buf_printf(b, " switchport port-security violation %s\n", f->psec_viol == PSEC_RESTRICT ? "restrict" : "protect");
    }
    if (f->psec_sticky)
        buf_adds(b, " switchport port-security mac-address sticky\n");
    for (int k = 0; k < f->npsec; k++)
        if (f->psec_kind[k]) {
            char m[16];
            mac_str(f->psec_mac[k], m);
            buf_printf(b, " switchport port-security mac-address %s%s\n", f->psec_kind[k] == 1 ? "sticky " : "", m);
        }
    if (f->chan) {
        static const char *modes[] = { "", "on", "active", "passive", "desirable", "auto" };
        buf_printf(b, " channel-group %d mode %s\n", f->chan, modes[f->chan_mode]);
    }
    if (f->stp_cost)
        buf_printf(b, " spanning-tree cost %d\n", f->stp_cost);
    if (f->stp_prio != 128)
        buf_printf(b, " spanning-tree port-priority %d\n", f->stp_prio);
    if (f->stp_portfast)
        buf_printf(b, " spanning-tree portfast%s\n", f->stp_portfast == 2 ? " disable" : "");
    if (f->stp_bpdufilter)
        buf_printf(b, " spanning-tree bpdufilter %s\n", f->stp_bpdufilter == 1 ? "enable" : "disable");
    if (f->stp_bpduguard)
        buf_printf(b, " spanning-tree bpduguard %s\n", f->stp_bpduguard == 1 ? "enable" : "disable");
    if (f->stp_guard)
        buf_printf(b, " spanning-tree guard %s\n", f->stp_guard == 1 ? "root" : f->stp_guard == 2 ? "loop" : "none");
    if (f->storm_bc)
        buf_printf(b, " storm-control broadcast level %d.%02d\n", f->storm_bc / 100, f->storm_bc % 100);
    if (f->storm_action)
        buf_printf(b, " storm-control action %s\n", f->storm_action == 1 ? "shutdown" : "trap");
}

int sh_stp(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Buf b = {0};
    if (n == 2 && !strcmp(v[1], "spanning-tree"))
        stp_show(&b, s->dev, 0);
    else if (n >= 3 && !strcmp(v[2], "summary"))
        stp_summary(&b, s->dev);
    else if (n >= 3 && !strcmp(v[2], "inconsistentports"))
        stp_inconsistent(&b, s->dev);
    else
        stp_show(&b, s->dev, atoi(v[n - 1]));
    if (b.s)
        out(s, b.s);
    out(s, "\n");
    buf_free(&b);
    return 0;
}

/* --- EtherChannel ------------------------------------------------------------------------------------- */

int c_channel_group(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    int l[MAX_IF], nl = targets(s, l);
    if (neg) {
        for (int k = 0; k < nl; k++)
            d->ifs[l[k]].chan = d->ifs[l[k]].chan_mode = 0;
        changed(s);
        return 0;
    }
    int g = atoi(v[1]);
    const char *m = v[3];
    int mode = !strcmp(m, "on") ? CH_ON : !strcmp(m, "active") ? CH_ACTIVE : !strcmp(m, "passive") ? CH_PASSIVE
               : !strcmp(m, "desirable") ? CH_DESIRABLE : CH_AUTO;
    /* one protocol per group */
    for (int k = 0; k < d->nif; k++) {
        Iface *o = &d->ifs[k];
        if (o->chan != g)
            continue;
        int lo = o->chan_mode == CH_ACTIVE || o->chan_mode == CH_PASSIVE, ln = mode == CH_ACTIVE || mode == CH_PASSIVE;
        int po = o->chan_mode == CH_DESIRABLE || o->chan_mode == CH_AUTO, pn = mode == CH_DESIRABLE || mode == CH_AUTO;
        if ((lo && !ln) || (po && !pn) || ((o->chan_mode == CH_ON) != (mode == CH_ON))) {
            int inlist = 0;
            for (int q = 0; q < nl; q++)
                inlist |= l[q] == k;
            if (!inlist) {
                out(s, "Command rejected (Port-channel: the channel group already uses another mode)\n");
                return 0;
            }
        }
    }
    char name[32];
    snprintf(name, sizeof name, "Port-channel%d", g);
    int po = if_find(d, name);
    if (po < 0) {
        if (s->script != 2)
            outf(s, "Creating a port-channel interface Port-channel %d\n", g);
        po = -1;
        for (int k = 0; k < d->nif; k++)
            if (!d->ifs[k].exists && !strcmp(d->ifs[k].name, name)) {
                d->ifs[k].exists = 1;
                po = k;
            }
        if (po < 0)
            po = if_add(d, name, IF_PO, -1);
        if (po >= 0) {
            Iface *p = &d->ifs[po];
            p->shutdown = 0;
            /* it takes the first member's switchport settings */
            Iface *m0 = &d->ifs[l[0]];
            p->sw_mode = m0->sw_mode;
            p->access_vlan = m0->access_vlan;
            p->native_vlan = m0->native_vlan;
            memcpy(p->allowed, m0->allowed, MAX_VLAN + 1);
        }
    }
    for (int k = 0; k < nl; k++) {
        d->ifs[l[k]].chan = g;
        d->ifs[l[k]].chan_mode = mode;
    }
    changed(s);
    return 0;
}

int sh_ec_summary(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "Flags:  D - down        P - bundled in port-channel\n"
           "        I - stand-alone s - suspended\n"
           "        H - Hot-standby (LACP only)\n"
           "        R - Layer3      S - Layer2\n"
           "        U - in use      f - failed to allocate aggregator\n\n"
           "        M - not in use, minimum links not met\n"
           "        u - unsuitable for bundling\n"
           "        w - waiting to be aggregated\n"
           "        d - default port\n\n\n");
    int groups[8], ng = 0;
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].kind == IF_PO && d->ifs[i].exists && ng < 8)
            groups[ng++] = atoi(d->ifs[i].name + 12);
    int used = 0;
    for (int g = 0; g < ng; g++)
        for (int i = 0; i < d->nif; i++)
            if (d->ifs[i].chan == groups[g]) {
                used++;
                break;
            }
    outf(s, "Number of channel-groups in use: %d\nNumber of aggregators:           %d\n\n", used, used);
    out(s, "Group  Port-channel  Protocol    Ports\n"
           "------+-------------+-----------+-----------------------------------------------\n");
    for (int g = 0; g < ng; g++) {
        char name[32];
        snprintf(name, sizeof name, "Port-channel%d", groups[g]);
        int po = if_find(d, name);
        int mode = 0;
        Buf ports = {0};
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            if (f->chan != groups[g])
                continue;
            mode = f->chan_mode;
            char fl = !if_link_up(d, i) ? 'D' : ec_bundled(d, i) ? 'P'
                      : (f->chan_mode == CH_ON ? 'D' : f->peer_dev >= 0 && LAB.devs[f->peer_dev].type == DEV_SWITCH &&
                                                           LAB.devs[f->peer_dev].ifs[f->peer_if].chan ? 's' : 'I');
            buf_printf(&ports, "%s(%c)   ", f->shortname, fl);
        }
        const char *proto = mode == CH_ACTIVE || mode == CH_PASSIVE ? "LACP" : mode == CH_ON ? "-" : "PAgP";
        char poc[24];
        snprintf(poc, sizeof poc, "Po%d(S%c)", groups[g], po >= 0 && if_link_up(d, po) ? 'U' : 'D');
        outf(s, "%-6d %-15s %-9s %s\n", groups[g], poc, proto, ports.s ? ports.s : "");
        buf_free(&ports);
    }
    return 0;
}

/* --- port security --------------------------------------------------------------------------------- */

int c_psec(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        Iface *f = &d->ifs[l[k]];
        if (n == 2) {
            if (!neg && (f->sw_mode == SW_DYN_AUTO || f->sw_mode == SW_DYN_DESIRABLE)) {
                outf(s, "Command rejected: %s is a dynamic port.\n", f->name);
                return 0;
            }
            f->psec = !neg;
            if (neg) {
                /* the learned ones go; sticky ones stay in the config */
                int w = 0;
                for (int q = 0; q < f->npsec; q++)
                    if (f->psec_kind[q]) {
                        memcpy(f->psec_mac[w], f->psec_mac[q], 6);
                        f->psec_kind[w++] = f->psec_kind[q];
                    }
                f->npsec = w;
            }
            continue;
        }
        const char *w = v[2];
        if (!strcmp(w, "maximum"))
            f->psec_max = neg ? 1 : atoi(v[3]);
        else if (!strcmp(w, "violation"))
            f->psec_viol = neg ? PSEC_SHUTDOWN : !strcmp(v[3], "restrict") ? PSEC_RESTRICT
                           : !strcmp(v[3], "protect") ? PSEC_PROTECT : PSEC_SHUTDOWN;
        else if (!strcmp(w, "mac-address") && n == 4 && !strcmp(v[3], "sticky")) {
            f->psec_sticky = !neg;
            for (int q = 0; q < f->npsec; q++)
                if (f->psec_kind[q] != 2)
                    f->psec_kind[q] = neg ? 0 : 1;
        } else if (!strcmp(w, "mac-address")) {
            int sticky = n == 5;
            unsigned a, b, c;
            if (sscanf(v[n - 1], "%x.%x.%x", &a, &b, &c) != 3)
                return 0;
            uint8_t m[6] = { (uint8_t)(a >> 8), (uint8_t)a, (uint8_t)(b >> 8), (uint8_t)b, (uint8_t)(c >> 8), (uint8_t)c };
            int at = -1;
            for (int q = 0; q < f->npsec; q++)
                if (!memcmp(f->psec_mac[q], m, 6))
                    at = q;
            if (neg) {
                if (at >= 0) {
                    memmove(f->psec_mac[at], f->psec_mac[at + 1], (size_t)(f->npsec - at - 1) * 6);
                    memmove(&f->psec_kind[at], &f->psec_kind[at + 1], (size_t)(f->npsec - at - 1) * sizeof(int));
                    f->npsec--;
                }
            } else if (at < 0 && f->npsec < 8) {
                memcpy(f->psec_mac[f->npsec], m, 6);
                f->psec_kind[f->npsec++] = sticky ? 1 : 2;
            }
        }
    }
    changed(s);
    return 0;
}

static const char *viol_name(int v)
{
    return v == PSEC_RESTRICT ? "Restrict" : v == PSEC_PROTECT ? "Protect" : "Shutdown";
}

int sh_psec(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (n == 4 && !strcmp(v[2], "interface")) {
        int i = if_find(d, v[3]);
        if (i < 0)
            return 0;
        Iface *f = &d->ifs[i];
        int sticky = 0, conf = 0;
        for (int q = 0; q < f->npsec; q++) {
            sticky += f->psec_kind[q] == 1;
            conf += f->psec_kind[q] == 2;
        }
        char last[24] = "0000.0000.0000:0", m[16];
        if (f->psec_last_vlan) {
            mac_str(f->psec_last, m);
            snprintf(last, sizeof last, "%s:%d", m, f->psec_last_vlan);
        }
        const char *st = !f->psec ? "Secure-down" : f->errdis[0] ? "Secure-shutdown" : if_link_up(d, i) ? "Secure-up"
                                                                                                         : "Secure-down";
        outf(s, "Port Security              : %s\nPort Status                : %s\nViolation Mode             : %s\n",
             f->psec ? "Enabled" : "Disabled", st, viol_name(f->psec_viol));
        out(s, "Aging Time                 : 0 mins\nAging Type                 : Absolute\n"
               "SecureStatic Address Aging : Disabled\n");
        outf(s, "Maximum MAC Addresses      : %d\nTotal MAC Addresses        : %d\nConfigured MAC Addresses   : %d\n"
                "Sticky MAC Addresses       : %d\nLast Source Address:Vlan   : %s\nSecurity Violation Count   : %d\n\n",
             f->psec_max, f->npsec, conf, sticky, last, f->psec_count);
        return 0;
    }
    if (n == 3 && !strcmp(v[2], "address")) {
        out(s, "               Secure Mac Address Table\n"
               "-----------------------------------------------------------------------------\n"
               "Vlan    Mac Address       Type                          Ports   Remaining Age\n"
               "                                                                   (mins)    \n"
               "----    -----------       ----                          -----   -------------\n");
        int total = 0;
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            for (int q = 0; q < f->npsec; q++) {
                char m[16];
                mac_str(f->psec_mac[q], m);
                outf(s, "%4d    %s    %-29s %-7s %s\n", f->access_vlan, m,
                     f->psec_kind[q] == 1 ? "SecureSticky" : f->psec_kind[q] == 2 ? "SecureConfigured" : "SecureDynamic",
                     f->shortname, "    -");
                total++;
            }
        }
        out(s, "-----------------------------------------------------------------------------\n");
        outf(s, "Total Addresses in System (excluding one mac per port)     : %d\n"
                "Max Addresses limit in System (excluding one mac per port) : 4096\n", total);
        return 0;
    }
    out(s, "Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n"
           "                (Count)       (Count)          (Count)\n"
           "---------------------------------------------------------------------------\n");
    int extra = 0;
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        if (!f->psec)
            continue;
        outf(s, "%12s %14d %12d %18d %17s\n", f->shortname, f->psec_max, f->npsec, f->psec_count, viol_name(f->psec_viol));
        if (f->npsec > 1)
            extra += f->npsec - 1;
    }
    out(s, "---------------------------------------------------------------------------\n");
    outf(s, "Total Addresses in System (excluding one mac per port)     : %d\n"
            "Max Addresses limit in System (excluding one mac per port) : 4096\n", extra);
    return 0;
}

int c_errdis_recovery(Session *s, char **v, int n, int neg)
{
    (void)s, (void)v, (void)n, (void)neg;
    changed(s);
    return 0;
}

/* show storm-control [IF] */
int sh_storm(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    int only = -1;
    if (n == 3) {
        only = if_find(d, v[2]);
        if (only < 0)
            return 0;
    }
    Buf b = { 0 };
    buf_adds(&b, "Interface  Filter State   Upper        Lower        Current\n"
                 "---------  -------------  -----------  -----------  ----------\n");
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        if (f->kind != IF_PHYS || (only >= 0 && i != only) || (only < 0 && !f->storm_bc))
            continue;
        const char *st = f->errdis[0] ? "Error Disabled" : !if_link_up(d, i) ? "Link Down"
                       : f->storm_blocking ? "Blocking" : "Forwarding";
        int cur = f->storm_blocking ? 10000 : 0;
        if (!f->storm_bc)
            buf_printf(&b, "%-10s %-14s %11s  %11s  %10s\n", f->shortname, "inactive", "100.00%", "100.00%", "0.00%");
        else
            buf_printf(&b, "%-10s %-14s %10d.%02d%%  %8d.%02d%%  %7d.%02d%%\n", f->shortname, st, f->storm_bc / 100,
                       f->storm_bc % 100, f->storm_bc / 100, f->storm_bc % 100, cur / 100, cur % 100);
    }
    if (b.s)
        out(s, b.s);
    buf_free(&b);
    return 0;
}
