/*
 * IPv6 RA guard: a switch drops router advertisements that come in on a port
 * whose policy says a host is there (device-role host, the default), so a
 * rogue router on an access port cannot hand out its prefix and become the
 * hosts' gateway. ipv6 nd router-preference: which RA a host prefers.
 */
#include "cli.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int targets(Session *s, int *l)
{
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        return s->nrange;
    }
    l[0] = s->cur_if;
    return 1;
}

static int find_pol(const Device *d, const char *name)
{
    for (int k = 0; k < d->nragp; k++)
        if (!strcmp(d->ragp[k].name, name))
            return k;
    return -1;
}

int raguard_drops(Device *sw, int port)
{
    if (sw->type != DEV_SWITCH)
        return 0;
    const char *p = sw->ifs[port].raguard;
    if (!p[0])
        return 0;
    int k = find_pol(sw, p);
    return k < 0 || !sw->ragp[k].router;     /* no policy by that name: the defaults (host) */
}

/* ipv6 nd raguard policy NAME */
int c_ragp(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    int k = find_pol(d, v[4]);
    if (neg) {
        if (k >= 0) {
            d->ragp[k] = d->ragp[--d->nragp];
            changed(s);
        }
        return 0;
    }
    if (k < 0) {
        if (d->nragp >= 8) {
            out(s, "% Too many policies\n");
            return 0;
        }
        k = d->nragp++;
        memset(&d->ragp[k], 0, sizeof d->ragp[k]);
        snprintf(d->ragp[k].name, sizeof d->ragp[k].name, "%s", v[4]);
        changed(s);
    }
    s->cur_ragp = k;
    s->mode = M_RAGUARD;
    return 0;
}

/* device-role host|router */
int c_ragp_role(Session *s, char **v, int n, int neg)
{
    (void)n;
    s->dev->ragp[s->cur_ragp].router = !neg && !strcmp(v[1], "router");
    changed(s);
    return 0;
}

/* ipv6 nd raguard attach-policy [NAME] */
int c_raguard_if(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        char *g = s->dev->ifs[l[k]].raguard;
        if (neg)
            g[0] = '\0';
        else
            snprintf(g, 32, "%s", n == 5 ? v[4] : "default");
    }
    changed(s);
    return 0;
}

/* ipv6 nd router-preference High|Medium|Low */
int c_ra_pref(Session *s, char **v, int n, int neg)
{
    (void)n;
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++)
        s->dev->ifs[l[k]].ra_pref = neg ? 0 : !strcasecmp(v[3], "high") ? 1 : !strcasecmp(v[3], "low") ? -1 : 0;
    changed(s);
    return 0;
}

void raguard_text(Buf *b, const Device *d)
{
    for (int k = 0; k < d->nragp; k++) {
        buf_printf(b, "ipv6 nd raguard policy %s\n", d->ragp[k].name);
        if (d->ragp[k].router)
            buf_adds(b, " device-role router\n");
        buf_adds(b, "!\n");
    }
}

void raguard_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (!f->raguard[0])
        return;
    if (!strcmp(f->raguard, "default"))
        buf_adds(b, " ipv6 nd raguard attach-policy\n");
    else
        buf_printf(b, " ipv6 nd raguard attach-policy %s\n", f->raguard);
}

/* show ipv6 nd raguard policy [NAME] */
int sh_raguard(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    Buf b = {0};
    const char *only = n == 6 ? v[5] : NULL;
    /* the policies: those configured, and "default" if a port uses it */
    char names[9][32];
    int nn = 0;
    for (int k = 0; k < d->nragp; k++)
        snprintf(names[nn++], 32, "%s", d->ragp[k].name);
    for (int i = 0; i < d->nif; i++)
        if (!strcmp(d->ifs[i].raguard, "default") && find_pol(d, "default") < 0) {
            snprintf(names[nn++], 32, "default");
            break;
        }
    int shown = 0;
    for (int k = 0; k < nn; k++) {
        if (only && strcmp(only, names[k]))
            continue;
        int p = find_pol(d, names[k]);
        int router = p >= 0 && d->ragp[p].router;
        buf_printf(&b, "Policy %s configuration: \n  device-role %s\n", names[k], router ? "router" : "host");
        int first = 1;
        for (int i = 0; i < d->nif; i++) {
            if (strcmp(d->ifs[i].raguard, names[k]))
                continue;
            if (first)
                buf_printf(&b, "Policy %s is applied on the following targets: \n"
                                "Target               Type  Policy               Feature        Target range\n",
                           names[k]);
            first = 0;
            buf_printf(&b, "%-20s PORT  %-20s RA guard       vlan all\n", d->ifs[i].shortname, names[k]);
        }
        shown = 1;
    }
    if (!shown && only)
        buf_printf(&b, "Policy %s not found\n", only);
    if (b.s)
        out(s, b.s);
    buf_free(&b);
    return 0;
}
