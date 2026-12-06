/* OSPF's commands: router ospf and its mode, the interface commands, show ip ospf. */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

static Ospf *O(Session *s)
{
    return &s->dev->ospf;
}

static long area_of(const char *t)
{
    uint32_t a;
    if (strchr(t, '.') && ip_parse(t, &a) == 0)
        return (long)a;
    return atol(t);
}

static void area_str(long a, char *b, size_t n)
{
    snprintf(b, n, "%ld", a);
}

int c_router_ospf(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    int pid = atoi(v[2]);
    if (neg) {
        if (d->ospf.pid == pid) {
            free(d->ospf.nets);
            memset(&d->ospf, 0, sizeof d->ospf);
            changed(s);
        }
        return 0;
    }
    if (d->ospf.pid && d->ospf.pid != pid) {
        outf(s, "%% netsim simulates one OSPF process per router (ospf %d is configured)\n", d->ospf.pid);
        return 0;
    }
    if (!d->ospf.pid) {
        d->ospf.pid = pid;
        d->ospf.ref_bw = 100;
        if (!ospf_rid(d) && s->script != 2)
            dev_log_later(d, 200, "%%OSPF-4-NORTRID: OSPF process %d failed to allocate unique router-id and cannot start", pid);
    }
    s->mode = M_ROUTER;
    changed(s);
    return 0;
}

int c_router_id(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    uint32_t r = 0;
    if (!neg)
        ip_parse(v[1], &r);
    d->ospf.rid_cfg = r;
    if (d->ospf.rid && d->ospf.rid != r && s->script != 2) {
        out(s, "% OSPF: Reload or use \"clear ip ospf process\" command, for this to take effect\n");
    } else if (r) {
        d->ospf.rid = r;
    }
    if (s->script == 2)
        d->ospf.rid = 0;    /* booting: chosen afresh */
    changed(s);
    return 0;
}

int c_ospf_network(Session *s, char **v, int n, int neg)
{
    (void)n;
    Ospf *o = O(s);
    uint32_t net, wild;
    ip_parse(v[1], &net);
    ip_parse(v[2], &wild);
    long area = area_of(v[4]);
    for (int k = 0; k < o->nnets; k++)
        if (o->nets[k].net == net && o->nets[k].wild == wild) {
            if (neg) {
                memmove(o->nets + k, o->nets + k + 1, (size_t)(o->nnets - k - 1) * sizeof *o->nets);
                o->nnets--;
            } else if (o->nets[k].area != area) {
                char a[24];
                area_str(o->nets[k].area, a, sizeof a);
                outf(s, "%% OSPF: \"network %s %s area %s\" is already configured\n", v[1], v[2], a);
                return 0;
            }
            changed(s);
            return 0;
        }
    if (neg) {
        return 0;
    }
    o->nets = xrealloc(o->nets, (size_t)(o->nnets + 1) * sizeof *o->nets);
    o->nets[o->nnets++] = (OspfNet){ net & ~wild, wild, area };
    ospf_rid(s->dev);
    changed(s);
    return 0;
}

int c_passive(Session *s, char **v, int n, int neg)
{
    (void)n;
    Ospf *o = O(s);
    if (!strcmp(v[1], "default")) {
        o->passive_default = !neg;
        memset(o->passive, 0, sizeof o->passive);
    } else {
        int i = if_find(s->dev, v[1]);
        if (i < 0)
            return 0;
        /* with "passive-interface default", "no passive-interface X" is what is recorded */
        o->passive[i] = o->passive_default ? (unsigned char)neg : (unsigned char)!neg;
    }
    changed(s);
    return 0;
}

int c_def_orig(Session *s, char **v, int n, int neg)
{
    (void)v;
    O(s)->def_orig = !neg;
    O(s)->def_orig_always = !neg && n == 3;
    changed(s);
    return 0;
}

int c_ref_bw(Session *s, char **v, int n, int neg)
{
    (void)n;
    O(s)->ref_bw = neg ? 100 : atol(v[2]);
    if (!neg && s->script != 2)
        out(s, "% OSPF: Reference bandwidth is changed.\n        Please ensure reference bandwidth is "
               "consistent across all routers.\n");
    changed(s);
    return 0;
}

static int targets(Session *s, int *l)
{
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        return s->nrange;
    }
    l[0] = s->cur_if;
    return 1;
}

int c_ip_ospf(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = targets(s, l);
    Device *d = s->dev;
    if (!neg && strcmp(v[2], "cost") && strcmp(v[2], "priority") && strcmp(v[2], "hello-interval") &&
        strcmp(v[2], "dead-interval") && strcmp(v[2], "network")) {
        /* ip ospf PID area A: the process comes into being, as router ospf PID would make it */
        int pid = atoi(v[2]);
        if (d->ospf.pid && d->ospf.pid != pid) {
            outf(s, "%% netsim simulates one OSPF process per router (ospf %d is configured)\n", d->ospf.pid);
            return 0;
        }
        if (!d->ospf.pid) {
            d->ospf.pid = pid;
            d->ospf.ref_bw = 100;
        }
    }
    for (int k = 0; k < nl; k++) {
        Iface *f = &s->dev->ifs[l[k]];
        const char *what = v[2];
        if (!strcmp(what, "cost"))
            f->ospf_cost = neg ? 0 : atoi(v[3]);
        else if (!strcmp(what, "priority"))
            f->ospf_prio = neg ? 1 : atoi(v[3]);
        else if (!strcmp(what, "hello-interval"))
            f->ospf_hello = neg ? 0 : atoi(v[3]);
        else if (!strcmp(what, "dead-interval")) {
            f->ospf_dead = neg ? 0 : atoi(v[3]);
            f->ospf_dead_set = !neg;
        } else if (!strcmp(what, "network"))
            f->ospf_p2p = !neg && n > 3 && !strcmp(v[3], "point-to-point");
        else {
            /* ip ospf PID area A */
            f->ospf_pid = neg ? 0 : atoi(v[2]);
            f->ospf_area = neg ? -1 : area_of(v[4]);
        }
    }
    changed(s);
    return 0;
}

int c_clear_ospf(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    if (!s->dev->ospf.pid)
        return 0;
    ask(s, ASK_CLEAR_OSPF, "Reset ALL OSPF processes? [no]: ");
    return 0;
}

/* the running-config's lines */
void ospf_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->ospf_p2p)
        buf_adds(b, " ip ospf network point-to-point\n");
    if (f->ospf_hello)
        buf_printf(b, " ip ospf hello-interval %d\n", f->ospf_hello);
    if (f->ospf_dead_set)
        buf_printf(b, " ip ospf dead-interval %d\n", f->ospf_dead);
    if (f->ospf_prio != 1)
        buf_printf(b, " ip ospf priority %d\n", f->ospf_prio);
    if (f->ospf_area >= 0)
        buf_printf(b, " ip ospf %d area %ld\n", f->ospf_pid, f->ospf_area);
    if (f->ospf_cost)
        buf_printf(b, " ip ospf cost %d\n", f->ospf_cost);
}

void ospf_text(Buf *b, const Device *d)
{
    const Ospf *o = &d->ospf;
    if (!o->pid)
        return;
    buf_printf(b, "router ospf %d\n", o->pid);
    if (o->rid_cfg) {
        char r[16];
        ip_str(o->rid_cfg, r);
        buf_printf(b, " router-id %s\n", r);
    }
    if (o->ref_bw && o->ref_bw != 100)
        buf_printf(b, " auto-cost reference-bandwidth %ld\n", o->ref_bw);
    if (o->passive_default)
        buf_adds(b, " passive-interface default\n");
    for (int i = 0; i < d->nif; i++)
        if (o->passive[i] && d->ifs[i].exists)
            buf_printf(b, " %spassive-interface %s\n", o->passive_default ? "no " : "", d->ifs[i].name);
    for (int k = 0; k < o->nnets; k++) {
        char n[16], w[16];
        ip_str(o->nets[k].net, n);
        ip_str(o->nets[k].wild, w);
        buf_printf(b, " network %s %s area %ld\n", n, w, o->nets[k].area);
    }
    if (o->def_orig)
        buf_printf(b, " default-information originate%s\n", o->def_orig_always ? " always" : "");
    buf_adds(b, "!\n");
}

/* --- show ------------------------------------------------------------------------------------------------- */

static const char *role_name(int r)
{
    return r == 1 ? "DR" : r == 2 ? "BDR" : r == 3 ? " -" : "DROTHER";
}

int sh_ospf_nbr(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf.pid)
        return 0;
    OspfNbr nb[64];
    int nn = ospf_neighbors(nb, 64);
    out(s, "\nNeighbor ID     Pri   State           Dead Time   Address         Interface\n");
    for (int k = 0; k < nn; k++) {
        if (nb[k].dev != dev_index(d))
            continue;
        const Device *p = &LAB.devs[nb[k].ndev];
        char rid[16], ip[16], st[24], dt[16];
        ip_str(nb[k].nrid, rid);
        ip_str(p->ifs[nb[k].nif].ip, ip);
        if (nb[k].nrole == 3)
            snprintf(st, sizeof st, "FULL/  -");
        else
            snprintf(st, sizeof st, "%s/%s", nb[k].full ? "FULL" : "2WAY", role_name(nb[k].nrole));
        int dead = p->ifs[nb[k].nif].ospf_dead_set ? p->ifs[nb[k].nif].ospf_dead
                   : 4 * (p->ifs[nb[k].nif].ospf_hello ? p->ifs[nb[k].nif].ospf_hello : 10);
        int hello = p->ifs[nb[k].nif].ospf_hello ? p->ifs[nb[k].nif].ospf_hello : 10;
        snprintf(dt, sizeof dt, "00:00:%02d", dead - (int)(time(NULL) % hello));
        outf(s, "%-15s %3d   %-15s %-11s %-15s %s\n", rid, p->ifs[nb[k].nif].ospf_prio, st, dt, ip,
             d->ifs[nb[k].ifidx].name);
    }
    return 0;
}

static int nbr_counts(const Device *d, int i, int *fullc)
{
    OspfNbr nb[64];
    int nn = ospf_neighbors(nb, 64), c = 0;
    *fullc = 0;
    for (int k = 0; k < nn; k++)
        if (nb[k].dev == dev_index(d) && nb[k].ifidx == i) {
            c++;
            *fullc += nb[k].full;
        }
    return c;
}

static int is_passive(const Device *d, int i)
{
    return d->ospf.passive_default ? !d->ospf.passive[i] : d->ospf.passive[i];
}

int sh_ospf_int_brief(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf.pid)
        return 0;
    out(s, "Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n");
    for (int i = 0; i < d->nif; i++) {
        long area;
        if (!ospf_enabled_if(d, i, &area))
            continue;
        const Iface *f = &d->ifs[i];
        char a[24], ipm[24], ip[16];
        area_str(area, a, sizeof a);
        ip_str(f->ip, ip);
        snprintf(ipm, sizeof ipm, "%s/%d", ip, mask_len(f->mask));
        const char *st;
        uint32_t dr, dri, bdr, bdri;
        if (!if_up(d, i))
            st = "DOWN";
        else if (f->kind == IF_LOOP)
            st = "LOOP";
        else if (is_passive(d, i))
            st = f->ospf_p2p ? "P2P" : "DR";
        else {
            int r = ospf_role(d, i, &dr, &dri, &bdr, &bdri);
            st = r == 3 ? "P2P" : r == 1 ? "DR" : r == 2 ? "BDR" : r == 0 ? "DROTH" : "DOWN";
            if (r == 0 && !dr)
                st = "WAIT";
        }
        int fc, c = nbr_counts(d, i, &fc);
        outf(s, "%-12s %-5d %-15s %-18s %-5d %-5s %d/%d\n", f->shortname, d->ospf.pid, a, ipm, ospf_if_cost(d, i), st,
             fc, c);
    }
    return 0;
}

static void ospf_if_detail(Session *s, int i)
{
    Device *d = s->dev;
    const Iface *f = &d->ifs[i];
    long area;
    char ip[16], rid[16];
    if (!ospf_enabled_if(d, i, &area)) {
        outf(s, "%s is %s, line protocol is %s \n  OSPF not enabled on this interface\n", f->name,
             f->shutdown ? "administratively down" : if_link_up(d, i) ? "up" : "down", if_up(d, i) ? "up" : "down");
        return;
    }
    ip_str(f->ip, ip);
    ip_str(ospf_rid(d), rid);
    outf(s, "%s is %s, line protocol is %s \n", f->name, f->shutdown ? "administratively down" : if_link_up(d, i) ? "up" : "down",
         if_up(d, i) ? "up" : "down");
    outf(s, "  Internet Address %s/%d, Area %ld, Attached via %s\n", ip, mask_len(f->mask), area,
         f->ospf_area >= 0 ? "Interface Enable" : "Network Statement");
    int hello = f->ospf_hello ? f->ospf_hello : 10;
    int dead = f->ospf_dead_set ? f->ospf_dead : 4 * hello;
    const char *nt = f->kind == IF_LOOP && !f->ospf_p2p ? "LOOPBACK" : f->ospf_p2p ? "POINT_TO_POINT" : "BROADCAST";
    outf(s, "  Process ID %d, Router ID %s, Network Type %s, Cost: %d\n", d->ospf.pid, rid, nt, ospf_if_cost(d, i));
    out(s, "  Topology-MTID    Cost    Disabled    Shutdown      Topology Name\n");
    outf(s, "        0           %-4d      no          no            Base\n", ospf_if_cost(d, i));
    if (f->kind == IF_LOOP && !f->ospf_p2p) {
        out(s, "  Loopback interface is treated as a stub Host\n");
        return;
    }
    uint32_t dr = 0, dri = 0, bdr = 0, bdri = 0;
    int r = is_passive(d, i) ? 1 : ospf_role(d, i, &dr, &dri, &bdr, &bdri);
    if (is_passive(d, i)) {
        dr = ospf_rid(d);
        dri = f->ip;
    }
    if (!f->ospf_p2p) {
        outf(s, "  Transmit Delay is 1 sec, State %s, Priority %d\n", r == 1 ? "DR" : r == 2 ? "BDR" : "DROTHER",
             f->ospf_prio);
        if (dr) {
            char a[16], b[16];
            ip_str(dr, a);
            ip_str(dri, b);
            outf(s, "  Designated Router (ID) %s, Interface address %s\n", a, b);
        } else
            out(s, "  No designated router on this network\n");
        if (bdr) {
            char a[16], b[16];
            ip_str(bdr, a);
            ip_str(bdri, b);
            outf(s, "  Backup Designated router (ID) %s, Interface address %s\n", a, b);
        } else
            out(s, "  No backup designated router on this network\n");
    } else {
        out(s, "  Transmit Delay is 1 sec, State POINT_TO_POINT\n");
    }
    outf(s, "  Timer intervals configured, Hello %d, Dead %d, Wait %d, Retransmit 5\n", hello, dead, dead);
    out(s, "    oob-resync timeout 40\n");
    if (is_passive(d, i)) {
        out(s, "    No Hellos (Passive interface) \n");
    } else
        outf(s, "    Hello due in 00:00:%02d\n", hello - 1 - (int)(time(NULL) % hello));
    out(s, "  Supports Link-local Signaling (LLS)\n  Cisco NSF helper support enabled\n"
           "  IETF NSF helper support enabled\n  Index 1/1/1, flood queue length 0\n  Next 0x0(0)/0x0(0)/0x0(0)\n"
           "  Last flood scan length is 1, maximum is 1\n  Last flood scan time is 0 msec, maximum is 0 msec\n");
    int fc, c = nbr_counts(d, i, &fc);
    outf(s, "  Neighbor Count is %d, Adjacent neighbor count is %d \n", c, fc);
    OspfNbr nb[64];
    int nn = ospf_neighbors(nb, 64);
    for (int k = 0; k < nn; k++)
        if (nb[k].dev == dev_index(d) && nb[k].ifidx == i && nb[k].full) {
            char a[16];
            ip_str(nb[k].nrid, a);
            outf(s, "    Adjacent with neighbor %s%s\n", a,
                 nb[k].nrole == 1 ? "  (Designated Router)" : nb[k].nrole == 2 ? "  (Backup Designated Router)" : "");
        }
    out(s, "  Suppress hello for 0 neighbor(s)\n");
}

int sh_ospf_int(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (!d->ospf.pid)
        return 0;
    if (n == 5) {
        int i = if_find(d, v[4]);
        if (i >= 0)
            ospf_if_detail(s, i);
        return 0;
    }
    for (int i = 0; i < d->nif; i++) {
        long a;
        if (ospf_enabled_if(d, i, &a))
            ospf_if_detail(s, i);
    }
    return 0;
}

int sh_ip_protocols(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf.pid)
        return 0;
    char rid[16];
    ip_str(ospf_rid(d), rid);
    out(s, "*** IP Routing is NSF aware ***\n\n");
    outf(s, "Routing Protocol is \"ospf %d\"\n", d->ospf.pid);
    out(s, "  Outgoing update filter list for all interfaces is not set\n"
           "  Incoming update filter list for all interfaces is not set\n");
    outf(s, "  Router ID %s\n", rid);
    if (d->ospf.def_orig)
        out(s, "  It is an autonomous system boundary router\n"
               " Redistributing External Routes from,\n");
    long areas[16];
    int na = 0;
    for (int i = 0; i < d->nif; i++) {
        long a;
        if (!ospf_enabled_if(d, i, &a))
            continue;
        int dup = 0;
        for (int k = 0; k < na; k++)
            if (areas[k] == a)
                dup = 1;
        if (!dup && na < 16)
            areas[na++] = a;
    }
    outf(s, "  Number of areas in this router is %d. %d normal 0 stub 0 nssa\n", na, na);
    out(s, "  Maximum path: 4\n  Routing for Networks:\n");
    for (int k = 0; k < d->ospf.nnets; k++) {
        char a[16], w[16];
        ip_str(d->ospf.nets[k].net, a);
        ip_str(d->ospf.nets[k].wild, w);
        outf(s, "    %s %s area %ld\n", a, w, d->ospf.nets[k].area);
    }
    int ifen = 0;
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists && d->ifs[i].ospf_area >= 0)
            ifen = 1;
    if (ifen) {
        out(s, "  Routing on Interfaces Configured Explicitly (Area 0):\n");
        for (int i = 0; i < d->nif; i++)
            if (d->ifs[i].exists && d->ifs[i].ospf_area >= 0)
                outf(s, "    %s\n", d->ifs[i].name);
    }
    int anyp = 0;
    for (int i = 0; i < d->nif; i++) {
        long a;
        if (d->ifs[i].exists && is_passive(d, i) && (ospf_enabled_if(d, i, &a) || d->ospf.passive_default)) {
            if (!anyp)
                out(s, "  Passive Interface(s):\n");
            anyp = 1;
            outf(s, "    %s\n", d->ifs[i].name);
        }
    }
    out(s, "  Routing Information Sources:\n    Gateway         Distance      Last Update\n");
    OspfNbr nb[64];
    int nn = ospf_neighbors(nb, 64);
    uint32_t shown[64];
    int ns = 0;
    for (int k = 0; k < nn; k++) {
        if (nb[k].dev != dev_index(d) || !nb[k].full)
            continue;
        int dup = 0;
        for (int q = 0; q < ns; q++)
            if (shown[q] == nb[k].nrid)
                dup = 1;
        if (dup)
            continue;
        shown[ns++] = nb[k].nrid;
        char a[16];
        ip_str(nb[k].nrid, a);
        long age = (long)(time(NULL) - d->ospf.started);
        outf(s, "    %-15s %8d      %02ld:%02ld:%02ld\n", a, 110, age / 3600, age / 60 % 60, age % 60);
    }
    out(s, "  Distance: (default is 110)\n\n");
    return 0;
}

int sh_ospf(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf.pid)
        return 0;
    char rid[16];
    ip_str(ospf_rid(d), rid);
    outf(s, " Routing Process \"ospf %d\" with ID %s\n", d->ospf.pid, rid);
    long up = (long)(time(NULL) - d->ospf.started);
    outf(s, " Start time: 00:%02ld:%02ld.000, Time elapsed: %02ld:%02ld:%02ld.000\n", up / 60 % 60, up % 60,
         up / 3600, up / 60 % 60, up % 60);
    out(s, " Supports only single TOS(TOS0) routes\n Supports opaque LSA\n Supports Link-local Signaling (LLS)\n"
           " Supports area transit capability\n Supports NSSA (compatible with RFC 3101)\n"
           " Supports Database Exchange Summary List Optimization (RFC 5243)\n Event-log enabled, Maximum number of events: 1000, Mode: cyclic\n"
           " Router is not originating router-LSAs with maximum metric\n"
           " Initial SPF schedule delay 5000 msecs\n Minimum hold time between two consecutive SPFs 10000 msecs\n"
           " Maximum wait time between two consecutive SPFs 10000 msecs\n");
    outf(s, " Reference bandwidth unit is %ld mbps\n", d->ospf.ref_bw ? d->ospf.ref_bw : 100);
    return 0;
}

int sh_ospf_db(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->ospf.pid)
        return 0;
    char rid[16];
    ip_str(ospf_rid(d), rid);
    outf(s, "\n            OSPF Router with ID (%s) (Process ID %d)\n", rid, d->ospf.pid);
    /* every router reachable in the area: its router LSA; every DR: a network LSA */
    long areas[8];
    int na = 0;
    for (int i = 0; i < d->nif; i++) {
        long a;
        if (!ospf_enabled_if(d, i, &a) || !if_up(d, i))
            continue;
        int dup = 0;
        for (int k = 0; k < na; k++)
            dup |= areas[k] == a;
        if (!dup && na < 8)
            areas[na++] = a;
    }
    OspfNbr nb[128];
    int nn = ospf_neighbors(nb, 128);
    for (int ai = 0; ai < na; ai++) {
        outf(s, "\n\t\tRouter Link States (Area %ld)\n\n", areas[ai]);
        out(s, "Link ID         ADV Router      Age         Seq#       Checksum Link count\n");
        /* the routers in this area that d can reach through neighbors in it */
        int reach[64], nr = 0;
        reach[nr++] = dev_index(d);
        for (int q = 0; q < nr; q++)
            for (int k = 0; k < nn; k++) {
                long a;
                if (nb[k].dev != reach[q] || !nb[k].full || !ospf_enabled_if(&LAB.devs[nb[k].dev], nb[k].ifidx, &a) ||
                    a != areas[ai])
                    continue;
                int dup = 0;
                for (int z = 0; z < nr; z++)
                    dup |= reach[z] == nb[k].ndev;
                if (!dup && nr < 64)
                    reach[nr++] = nb[k].ndev;
            }
        for (int q = 0; q < nr; q++) {
            Device *r = &LAB.devs[reach[q]];
            char id[16];
            ip_str(ospf_rid(r), id);
            int links = 0;
            for (int i = 0; i < r->nif; i++) {
                long a;
                if (ospf_enabled_if(r, i, &a) && a == areas[ai] && if_up(r, i))
                    links++;
            }
            unsigned ck = (unsigned)(ospf_rid(r) * 2654435761u) & 0xffff;
            outf(s, "%-15s %-15s %-11ld 0x%08X 0x%06X %d\n", id, id, (long)(time(NULL) - r->ospf.started) % 1800,
                 0x80000002u + (unsigned)links, ck, links);
        }
        int any = 0;
        for (int q = 0; q < nr; q++) {
            Device *r = &LAB.devs[reach[q]];
            for (int i = 0; i < r->nif; i++) {
                uint32_t dr, dri, bdr, bdri;
                long a;
                if (!ospf_enabled_if(r, i, &a) || a != areas[ai])
                    continue;
                if (ospf_role(r, i, &dr, &dri, &bdr, &bdri) != 1)
                    continue;
                int has = 0;
                for (int k = 0; k < nn; k++)
                    has |= nb[k].dev == reach[q] && nb[k].ifidx == i && nb[k].full;
                if (!has)
                    continue;
                if (!any)
                    outf(s, "\n\t\tNet Link States (Area %ld)\n\n"
                            "Link ID         ADV Router      Age         Seq#       Checksum\n", areas[ai]);
                any = 1;
                char a1[16], a2[16];
                ip_str(r->ifs[i].ip, a1);
                ip_str(ospf_rid(r), a2);
                outf(s, "%-15s %-15s %-11ld 0x80000001 0x%06X\n", a1, a2, (long)(time(NULL) - r->ospf.started) % 1800,
                     (unsigned)(r->ifs[i].ip * 2246822519u) & 0xffff);
            }
        }
    }
    return 0;
}

/* --- the messages: adjacencies that came and went ------------------------------------------------------------ */

typedef struct {
    int n;
    OspfNbr *v;
} OspfSnap;

void *ospf_snapshot(void)
{
    OspfSnap *s = xcalloc(1, sizeof *s);
    s->v = xcalloc(256, sizeof *s->v);
    s->n = ospf_neighbors(s->v, 256);
    return s;
}

extern int net_quiet;
extern time_t ospf_topo_time;

void ospf_report(void *before)
{
    OspfSnap *b = before;
    OspfNbr now[256];
    int nn = ospf_neighbors(now, 256);
    if (nn != b->n || memcmp(now, b->v, (size_t)nn * sizeof *now))
        ospf_topo_time = time(NULL);
    if (!net_quiet) {
        for (int k = 0; k < nn; k++) {
            int was = -1;
            for (int q = 0; q < b->n; q++)
                if (b->v[q].dev == now[k].dev && b->v[q].ifidx == now[k].ifidx && b->v[q].nrid == now[k].nrid)
                    was = b->v[q].full;
            if (was == -1 || (was == 0 && now[k].full)) {
                Device *d = &LAB.devs[now[k].dev];
                char r[16];
                ip_str(now[k].nrid, r);
                if (now[k].full)
                    dev_log_later(d, 3500, "%%OSPF-5-ADJCHG: Process %d, Nbr %s on %s from LOADING to FULL, Loading Done",
                                  d->ospf.pid, r, d->ifs[now[k].ifidx].name);
            }
        }
        for (int q = 0; q < b->n; q++) {
            int still = 0;
            for (int k = 0; k < nn; k++)
                if (b->v[q].dev == now[k].dev && b->v[q].ifidx == now[k].ifidx && b->v[q].nrid == now[k].nrid)
                    still = 1;
            if (still)
                continue;
            Device *d = &LAB.devs[b->v[q].dev];
            if (!d->ospf.pid)
                continue;
            char r[16];
            ip_str(b->v[q].nrid, r);
            int ifdown = !if_up(d, b->v[q].ifidx);
            dev_log_later(d, ifdown ? 1200 : 3000,
                          "%%OSPF-5-ADJCHG: Process %d, Nbr %s on %s from %s to DOWN, Neighbor Down: %s", d->ospf.pid, r,
                          d->ifs[b->v[q].ifidx].name, b->v[q].full ? "FULL" : "2WAY",
                          ifdown ? "Interface down or detached" : "Dead timer expired");
        }
    }
    free(b->v);
    free(b);
}
