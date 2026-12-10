/*
 * Access lists (standard and extended, numbered and named), NAT (static,
 * dynamic, overload), and what a device listens on.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* --- ports by name, as IOS writes them ------------------------------------------------------ */

static const struct {
    const char *name;
    int proto, port;
} PORTS[] = {
    { "bgp", 6, 179 }, { "chargen", 6, 19 }, { "cmd", 6, 514 }, { "daytime", 6, 13 }, { "discard", 6, 9 },
    { "domain", 6, 53 }, { "echo", 6, 7 }, { "finger", 6, 79 }, { "ftp", 6, 21 }, { "ftp-data", 6, 20 },
    { "gopher", 6, 70 }, { "hostname", 6, 101 }, { "ident", 6, 113 }, { "irc", 6, 194 }, { "klogin", 6, 543 },
    { "kshell", 6, 544 }, { "login", 6, 513 }, { "lpd", 6, 515 }, { "nntp", 6, 119 }, { "pop2", 6, 109 },
    { "pop3", 6, 110 }, { "smtp", 6, 25 }, { "sunrpc", 6, 111 }, { "tacacs", 6, 49 }, { "talk", 6, 517 },
    { "telnet", 6, 23 }, { "time", 6, 37 }, { "uucp", 6, 540 }, { "whois", 6, 43 }, { "www", 6, 80 },
    { "biff", 17, 512 }, { "bootpc", 17, 68 }, { "bootps", 17, 67 }, { "discard", 17, 9 }, { "dnsix", 17, 195 },
    { "domain", 17, 53 }, { "echo", 17, 7 }, { "isakmp", 17, 500 }, { "mobile-ip", 17, 434 },
    { "nameserver", 17, 42 }, { "netbios-dgm", 17, 138 }, { "netbios-ns", 17, 137 }, { "netbios-ss", 17, 139 },
    { "ntp", 17, 123 }, { "rip", 17, 520 }, { "snmp", 17, 161 }, { "snmptrap", 17, 162 }, { "sunrpc", 17, 111 },
    { "syslog", 17, 514 }, { "tacacs", 17, 49 }, { "talk", 17, 517 }, { "tftp", 17, 69 }, { "time", 17, 37 },
    { "who", 17, 513 }, { "xdmcp", 17, 177 },
};

const char *port_name(int proto, int port)
{
    static char b[8];
    for (size_t i = 0; i < sizeof PORTS / sizeof *PORTS; i++)
        if (PORTS[i].proto == proto && PORTS[i].port == port)
            return PORTS[i].name;
    snprintf(b, sizeof b, "%d", port);
    return b;
}

int port_parse(int proto, const char *s)
{
    char *end;
    long v = strtol(s, &end, 10);
    if (*s && !*end)
        return v >= 0 && v <= 65535 ? (int)v : -1;
    for (size_t i = 0; i < sizeof PORTS / sizeof *PORTS; i++)
        if (PORTS[i].proto == proto && !strcasecmp(PORTS[i].name, s))
            return PORTS[i].port;
    return -1;
}

/* --- the lists ----------------------------------------------------------------------------------- */

Acl *acl_find(Device *d, const char *name)
{
    for (int i = 0; i < d->nacl; i++)
        if (!strcmp(d->acls[i].name, name))
            return &d->acls[i];
    return NULL;
}

static Acl *acl_get(Device *d, const char *name, int ext, int named)
{
    Acl *a = acl_find(d, name);
    if (a)
        return a;
    d->acls = xrealloc(d->acls, (size_t)(d->nacl + 1) * sizeof *d->acls);
    a = &d->acls[d->nacl++];
    memset(a, 0, sizeof *a);
    snprintf(a->name, sizeof a->name, "%s", name);
    a->ext = ext;
    a->named = named;
    return a;
}

static void entry_free(AclEntry *e)
{
    free(e->text);
}

static void acl_delete(Device *d, const char *name)
{
    for (int i = 0; i < d->nacl; i++)
        if (!strcmp(d->acls[i].name, name)) {
            for (int k = 0; k < d->acls[i].n; k++)
                entry_free(&d->acls[i].e[k]);
            free(d->acls[i].e);
            d->acls[i] = d->acls[--d->nacl];
            return;
        }
}

void acl_free_all(Device *d)
{
    while (d->nacl)
        acl_delete(d, d->acls[0].name);
    free(d->acls);
    d->acls = NULL;
}

static int is_num(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++)
        if (!isdigit((unsigned char)*s))
            return 0;
    return 1;
}

/* the kind of a numbered list: 1 standard, 2 extended, 0 neither */
static int num_kind(const char *name)
{
    if (!is_num(name))
        return 0;
    int n = atoi(name);
    if ((n >= 1 && n <= 99) || (n >= 1300 && n <= 1999))
        return 1;
    if ((n >= 100 && n <= 199) || (n >= 2000 && n <= 2699))
        return 2;
    return 0;
}

/*
 * An address: any | host A | A [W]. Advances *i. Returns 0, or the word
 * that was wrong (as an index) with *bad set.
 */
static int parse_addr(char **t, int n, int *i, uint32_t *a, uint32_t *w, int std, int *bad)
{
    if (*i >= n) {
        *bad = -1;
        return -1;
    }
    if (!strcasecmp(t[*i], "any")) {
        *a = 0;
        *w = 0xffffffffu;
        (*i)++;
        return 0;
    }
    if (!strcasecmp(t[*i], "host")) {
        if (*i + 1 >= n) {
            *bad = -1;
            return -1;
        }
        if (ip_parse(t[*i + 1], a) < 0) {
            *bad = *i + 1;
            return -1;
        }
        *w = 0;
        *i += 2;
        return 0;
    }
    if (ip_parse(t[*i], a) < 0) {
        *bad = *i;
        return -1;
    }
    (*i)++;
    *w = 0;
    if (*i < n && ip_parse(t[*i], w) == 0) {
        (*i)++;
    } else if (!std) {
        /* an extended list needs the wildcard */
        *bad = *i < n ? *i : -1;
        return -1;
    }
    *a &= ~*w;
    return 0;
}

static int parse_ports(char **t, int n, int *i, int proto, int *op, int *p1, int *p2, int *bad)
{
    *op = OP_NONE;
    if (*i >= n || (proto != P_TCP && proto != P_UDP))
        return 0;
    const char *w = t[*i];
    int o = !strcasecmp(w, "eq") ? OP_EQ : !strcasecmp(w, "neq") ? OP_NEQ : !strcasecmp(w, "lt") ? OP_LT
            : !strcasecmp(w, "gt") ? OP_GT : !strcasecmp(w, "range") ? OP_RANGE : OP_NONE;
    if (o == OP_NONE)
        return 0;
    if (*i + 1 >= n || (o == OP_RANGE && *i + 2 >= n)) {
        *bad = -1;
        return -1;
    }
    *p1 = port_parse(proto, t[*i + 1]);
    if (*p1 < 0) {
        *bad = *i + 1;
        return -1;
    }
    if (o == OP_RANGE) {
        *p2 = port_parse(proto, t[*i + 2]);
        if (*p2 < 0) {
            *bad = *i + 2;
            return -1;
        }
        *i += 3;
    } else
        *i += 2;
    *op = o;
    return 0;
}

static const struct {
    const char *name;
    int type;
} ICMPS[] = { { "echo", 8 }, { "echo-reply", 0 }, { "unreachable", 3 }, { "time-exceeded", 11 },
              { "redirect", 5 }, { "source-quench", 4 }, { "parameter-problem", 12 } };

/*
 * permit|deny ... from word `from` of the line (`std`: a standard list's
 * syntax). Returns 0, or -1 having printed the error.
 */
static int parse_entry(Session *s, int from, int std, AclEntry *e)
{
    const char *line = line_from_word(0);
    char copy[512];
    snprintf(copy, sizeof copy, "%s", line);
    char *t[64];
    int n = 0;
    char *save;
    for (char *w = strtok_r(copy, " \t", &save); w && n < 64; w = strtok_r(NULL, " \t", &save))
        t[n++] = w;
    memset(e, 0, sizeof *e);
    e->itype = -1;
    int i = from;
    if (i < n && is_num(t[i])) {
        e->seq = atoi(t[i]);
        i++;
    }
    if (i >= n) {
        out(s, "% Incomplete command.\n\n");
        return -1;
    }
    if (!strcasecmp(t[i], "remark")) {
        e->remark = 1;
        e->text = xstrdup(line_from_word(i + 1));
        return 0;
    }
    e->permit = !strncasecmp(t[i], "permit", strlen(t[i])) && strlen(t[i]) >= 1 && tolower((unsigned char)t[i][0]) == 'p';
    i++;
    int bad = 0;
    if (std) {
        e->proto = 0;
        if (parse_addr(t, n, &i, &e->src, &e->swild, 1, &bad) < 0)
            goto err;
        e->dwild = 0xffffffffu;
    } else {
        if (i >= n) {
            bad = -1;
            goto err;
        }
        const char *pr = t[i];
        e->proto = !strcasecmp(pr, "ip") ? 0 : !strcasecmp(pr, "icmp") ? P_ICMP : !strcasecmp(pr, "tcp") ? P_TCP
                   : !strcasecmp(pr, "udp") ? P_UDP : is_num(pr) ? atoi(pr) : -1;
        if (e->proto < 0) {
            bad = i;
            goto err;
        }
        i++;
        if (parse_addr(t, n, &i, &e->src, &e->swild, 0, &bad) < 0 ||
            parse_ports(t, n, &i, e->proto, &e->sop, &e->sp1, &e->sp2, &bad) < 0 ||
            parse_addr(t, n, &i, &e->dst, &e->dwild, 0, &bad) < 0 ||
            parse_ports(t, n, &i, e->proto, &e->dop, &e->dp1, &e->dp2, &bad) < 0)
            goto err;
        if (e->proto == P_ICMP && i < n) {
            for (size_t k = 0; k < sizeof ICMPS / sizeof *ICMPS; k++)
                if (!strcasecmp(t[i], ICMPS[k].name)) {
                    e->itype = ICMPS[k].type;
                    i++;
                    break;
                }
        }
        if (e->proto == P_TCP && i < n && !strcasecmp(t[i], "established")) {
            e->established = 1;
            i++;
        }
    }
    if (i < n && !strcasecmp(t[i], "log")) {
        e->log = 1;
        i++;
    }
    if (i < n) {
        bad = i;
        goto err;
    }
    return 0;
err:
    if (bad < 0)
        out(s, "% Incomplete command.\n\n");
    else
        caret_word(s, bad);
    return -1;
}

static int next_seq(const Acl *a)
{
    int m = 0;
    for (int k = 0; k < a->n; k++)
        if (a->e[k].seq > m)
            m = a->e[k].seq;
    return (m / 10 + 1) * 10;
}

static void acl_add(Acl *a, AclEntry *e)
{
    if (!e->seq)
        e->seq = next_seq(a);
    /* in sequence order */
    a->e = xrealloc(a->e, (size_t)(a->n + 1) * sizeof *a->e);
    int at = a->n;
    while (at > 0 && a->e[at - 1].seq > e->seq) {
        a->e[at] = a->e[at - 1];
        at--;
    }
    a->e[at] = *e;
    a->n++;
}

static int same_entry(const AclEntry *x, const AclEntry *y)
{
    return x->permit == y->permit && x->proto == y->proto && x->src == y->src && x->swild == y->swild &&
           x->dst == y->dst && x->dwild == y->dwild && x->sop == y->sop && x->sp1 == y->sp1 && x->dop == y->dop &&
           x->dp1 == y->dp1 && x->established == y->established && x->itype == y->itype && !x->remark && !y->remark;
}

/* access-list N ... */
int c_access_list(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    const char *name = v[1];
    int kind = num_kind(name);
    if (neg && n == 2) {
        acl_delete(d, name);
        changed(s);
        return 0;
    }
    AclEntry e;
    if (parse_entry(s, 2, kind == 1, &e) < 0)
        return 0;
    Acl *a = acl_find(d, name);
    if (neg) {
        /* "no access-list 1 permit ..." removes the whole list, as IOS does */
        if (a)
            acl_delete(d, name);
        entry_free(&e);
        changed(s);
        return 0;
    }
    a = acl_get(d, name, kind == 2, 0);
    e.seq = 0;
    for (int k = 0; k < a->n; k++)
        if (same_entry(&a->e[k], &e)) {
            entry_free(&e);
            return 0;
        }
    acl_add(a, &e);
    changed(s);
    return 0;
}

/* ip access-list standard|extended NAME */
int c_ip_access_list(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    int ext = !strcmp(v[2], "extended");
    const char *name = v[3];
    int kind = num_kind(name);
    if (kind && kind != (ext ? 2 : 1)) {
        caret_word(s, 3);
        return 0;
    }
    if (neg) {
        acl_delete(d, name);
        changed(s);
        return 0;
    }
    Acl *a = acl_find(d, name);
    if (a && a->ext != ext) {
        outf(s, "%% A named %s IP access list with this name already exists\n", a->ext ? "extended" : "standard");
        return 0;
    }
    acl_get(d, name, ext, !kind);
    snprintf(s->cur_acl, sizeof s->cur_acl, "%s", name);
    s->mode = ext ? M_ACL_EXT : M_ACL_STD;
    changed(s);
    return 0;
}

/* in the list's mode: [seq] permit|deny ..., remark ..., no seq */
int c_acl_entry(Session *s, char **v, int n, int neg)
{
    (void)v;
    Device *d = s->dev;
    Acl *a = acl_find(d, s->cur_acl);
    if (!a)
        return 0;
    if (neg && n == 1 && is_num(v[0])) {
        int seq = atoi(v[0]);
        for (int k = 0; k < a->n; k++)
            if (a->e[k].seq == seq) {
                entry_free(&a->e[k]);
                memmove(a->e + k, a->e + k + 1, (size_t)(a->n - k - 1) * sizeof *a->e);
                a->n--;
                changed(s);
                return 0;
            }
        return 0;
    }
    AclEntry e;
    if (parse_entry(s, neg ? 1 : 0, !a->ext, &e) < 0)
        return 0;
    if (neg) {
        for (int k = 0; k < a->n; k++)
            if (same_entry(&a->e[k], &e)) {
                entry_free(&a->e[k]);
                memmove(a->e + k, a->e + k + 1, (size_t)(a->n - k - 1) * sizeof *a->e);
                a->n--;
                break;
            }
        entry_free(&e);
        changed(s);
        return 0;
    }
    for (int k = 0; k < a->n; k++) {
        if (e.seq && a->e[k].seq == e.seq) {
            out(s, "% Duplicate sequence number\n");
            entry_free(&e);
            return 0;
        }
        if (same_entry(&a->e[k], &e)) {
            entry_free(&e);
            return 0;
        }
    }
    acl_add(a, &e);
    changed(s);
    return 0;
}

int c_access_group(Session *s, char **v, int n, int neg)
{
    (void)n;
    Iface *f = &s->dev->ifs[s->cur_if];
    int out_dir = !strcmp(v[3], "out");
    char *slot = out_dir ? f->acl_out : f->acl_in;
    if (neg)
        slot[0] = '\0';
    else
        snprintf(slot, 32, "%s", v[2]);
    changed(s);
    return 0;
}

int c_access_class(Session *s, char **v, int n, int neg)
{
    (void)n;
    Line *l = s->line_kind ? &s->dev->vty : &s->dev->con;
    if (neg)
        l->access_class[0] = '\0';
    else
        snprintf(l->access_class, sizeof l->access_class, "%s", v[1]);
    changed(s);
    return 0;
}

/* --- matching ------------------------------------------------------------------------------------- */

static int port_ok(int op, int p1, int p2, int port)
{
    switch (op) {
    case OP_EQ: return port == p1;
    case OP_NEQ: return port != p1;
    case OP_LT: return port < p1;
    case OP_GT: return port > p1;
    case OP_RANGE: return port >= p1 && port <= p2;
    }
    return 1;
}

static int entry_matches(const AclEntry *e, const Packet *p, int std)
{
    if ((p->src & ~e->swild) != (e->src & ~e->swild))
        return 0;
    if (std)
        return 1;
    if ((p->dst & ~e->dwild) != (e->dst & ~e->dwild))
        return 0;
    if (e->proto && e->proto != p->proto)
        return 0;
    if (e->proto == P_TCP || e->proto == P_UDP) {
        if (!port_ok(e->sop, e->sp1, e->sp2, p->sport) || !port_ok(e->dop, e->dp1, e->dp2, p->dport))
            return 0;
        if (e->established && !p->ack)
            return 0;
    }
    if (e->proto == P_ICMP && e->itype >= 0 && e->itype != p->itype)
        return 0;
    return 1;
}

int acl_match(Device *d, const char *name, const Packet *p, int count)
{
    Acl *a = acl_find(d, name);
    if (!a)
        return -1;
    for (int k = 0; k < a->n; k++) {
        AclEntry *e = &a->e[k];
        if (e->remark || !entry_matches(e, p, !a->ext))
            continue;
        if (count)
            e->hits++;
        return e->permit;
    }
    return 0;       /* the deny at the end of every list */
}

int acl_check(Device *d, int ifidx, int out_dir, const Packet *p)
{
    const char *name = out_dir ? d->ifs[ifidx].acl_out : d->ifs[ifidx].acl_in;
    if (!name[0])
        return 1;
    int r = acl_match(d, name, p, 1);
    return r != 0;      /* a list that does not exist lets everything through */
}

/* --- showing them --------------------------------------------------------------------------------- */

static void addr_text(Buf *b, uint32_t a, uint32_t w)
{
    char x[16], y[16];
    if (w == 0xffffffffu) {
        buf_adds(b, "any");
        return;
    }
    ip_str(a, x);
    if (!w) {
        buf_printf(b, "host %s", x);
        return;
    }
    ip_str(w, y);
    buf_printf(b, "%s %s", x, y);
}

static void ports_text(Buf *b, int proto, int op, int p1, int p2)
{
    static const char *ops[] = { "", "eq", "neq", "lt", "gt", "range" };
    if (op == OP_NONE)
        return;
    buf_printf(b, " %s %s", ops[op], port_name(proto, p1));
    if (op == OP_RANGE)
        buf_printf(b, " %s", port_name(proto, p2));
}

/* the entry as the config writes it (after permit/deny) */
static void entry_text(Buf *b, const AclEntry *e, int ext, int for_show)
{
    if (e->remark) {
        buf_printf(b, "remark %s", e->text);
        return;
    }
    buf_adds(b, e->permit ? "permit" : "deny");
    if (!ext) {
        char x[16], y[16];
        if (e->swild == 0xffffffffu)
            buf_adds(b, for_show ? (e->permit ? " any" : "   any") : " any");
        else if (!e->swild) {
            ip_str(e->src, x);
            buf_printf(b, "%s%s", for_show && !e->permit ? "   " : " ", x);
        } else {
            ip_str(e->src, x);
            ip_str(e->swild, y);
            if (for_show)
                buf_printf(b, "%s%s, wildcard bits %s", e->permit ? " " : "   ", x, y);
            else
                buf_printf(b, " %s %s", x, y);
        }
    } else {
        static const char *pn[] = { "ip", "icmp", "tcp", "udp" };
        const char *p = e->proto == 0 ? pn[0] : e->proto == P_ICMP ? pn[1] : e->proto == P_TCP ? pn[2]
                        : e->proto == P_UDP ? pn[3] : NULL;
        if (p)
            buf_printf(b, " %s ", p);
        else
            buf_printf(b, " %d ", e->proto);
        addr_text(b, e->src, e->swild);
        ports_text(b, e->proto, e->sop, e->sp1, e->sp2);
        buf_adds(b, " ");
        addr_text(b, e->dst, e->dwild);
        ports_text(b, e->proto, e->dop, e->dp1, e->dp2);
        if (e->itype >= 0)
            for (size_t k = 0; k < sizeof ICMPS / sizeof *ICMPS; k++)
                if (ICMPS[k].type == e->itype)
                    buf_printf(b, " %s", ICMPS[k].name);
        if (e->established)
            buf_adds(b, " established");
    }
    if (e->log)
        buf_adds(b, " log");
}

void acl_config_text(Buf *b, const Device *d)
{
    /* named lists, then numbered ones */
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < d->nacl; i++) {
            const Acl *a = &d->acls[i];
            if ((pass == 0) != a->named)
                continue;
            if (a->named) {
                buf_printf(b, "ip access-list %s %s\n", a->ext ? "extended" : "standard", a->name);
                for (int k = 0; k < a->n; k++) {
                    buf_adds(b, " ");
                    entry_text(b, &a->e[k], a->ext, 0);
                    buf_adds(b, "\n");
                }
            } else {
                for (int k = 0; k < a->n; k++) {
                    buf_printf(b, "access-list %s ", a->name);
                    entry_text(b, &a->e[k], a->ext, 0);
                    buf_adds(b, "\n");
                }
            }
        }
}

int sh_access_lists(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    const char *only = n > 2 && strcmp(v[n - 1], "access-lists") ? v[n - 1] : NULL;
    for (int i = 0; i < d->nacl; i++) {
        Acl *a = &d->acls[i];
        if (only && strcmp(a->name, only))
            continue;
        outf(s, "%s IP access list %s\n", a->ext ? "Extended" : "Standard", a->name);
        for (int k = 0; k < a->n; k++) {
            if (a->e[k].remark)
                continue;
            Buf b = {0};
            entry_text(&b, &a->e[k], a->ext, 1);
            if (a->e[k].hits)
                buf_printf(&b, " (%ld match%s)", a->e[k].hits, a->e[k].hits == 1 ? "" : "es");
            outf(s, "    %d %s\n", a->e[k].seq, b.s);
            buf_free(&b);
        }
    }
    return 0;
}

int c_clear_acl(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    for (int i = 0; i < s->dev->nacl; i++)
        for (int k = 0; k < s->dev->acls[i].n; k++)
            s->dev->acls[i].e[k].hits = 0;
    return 0;
}

/* --- NAT --------------------------------------------------------------------------------------------- */

void nat_free_all(Device *d)
{
    free(d->nat_static);
    free(d->nat_rules);
    free(d->nat_pools);
    free(d->xl);
    d->nat_static = NULL;
    d->nat_rules = NULL;
    d->nat_pools = NULL;
    d->xl = NULL;
    d->nnat_static = d->nnat_rules = d->nnat_pools = d->nxl = 0;
    d->nat_hits = d->nat_misses = 0;
}

int c_ip_nat_if(Session *s, char **v, int n, int neg)
{
    (void)n;
    int l[MAX_IF], nl;
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        nl = s->nrange;
    } else {
        l[0] = s->cur_if;
        nl = 1;
    }
    for (int k = 0; k < nl; k++)
        s->dev->ifs[l[k]].nat = neg ? 0 : !strcmp(v[2], "inside") ? NAT_INSIDE : NAT_OUTSIDE;
    changed(s);
    return 0;
}

static NatXlate *xl_add(Device *d, NatXlate x)
{
    d->xl = xrealloc(d->xl, (size_t)(d->nxl + 1) * sizeof *d->xl);
    d->xl[d->nxl] = x;
    return &d->xl[d->nxl++];
}

static void xl_remove_static(Device *d, uint32_t il, uint32_t ig)
{
    for (int k = 0; k < d->nxl; k++)
        if (d->xl[k].is_static && d->xl[k].il == il && d->xl[k].ig == ig) {
            d->xl[k] = d->xl[--d->nxl];
            k--;
        }
}

/* ip nat inside source static [tcp|udp] LOCAL [port] GLOBAL [port] */
int c_nat_static(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    NatStatic x = { 0 };
    int i = 5;
    if (!strcmp(v[i], "tcp") || !strcmp(v[i], "udp")) {
        x.proto = !strcmp(v[i], "tcp") ? P_TCP : P_UDP;
        i++;
        ip_parse(v[i], &x.local);
        x.lport = atoi(v[i + 1]);
        ip_parse(v[i + 2], &x.global);
        x.gport = atoi(v[i + 3]);
    } else {
        ip_parse(v[i], &x.local);
        ip_parse(v[i + 1], &x.global);
    }
    (void)n;
    for (int k = 0; k < d->nnat_static; k++) {
        NatStatic *o = &d->nat_static[k];
        if (o->local == x.local && o->global == x.global && o->proto == x.proto && o->lport == x.lport) {
            if (neg) {
                d->nat_static[k] = d->nat_static[--d->nnat_static];
                xl_remove_static(d, x.local, x.global);
                changed(s);
            }
            return 0;
        }
        if (!neg && !x.proto && !o->proto && o->local == x.local) {
            char a[16], b[16];
            ip_str(x.local, a);
            ip_str(o->global, b);
            outf(s, "%% %s already mapped (%s -> %s)\n", a, a, b);
            return 0;
        }
    }
    if (neg)
        return 0;
    d->nat_static = xrealloc(d->nat_static, (size_t)(d->nnat_static + 1) * sizeof *d->nat_static);
    d->nat_static[d->nnat_static++] = x;
    xl_add(d, (NatXlate){ x.proto, x.local, x.global, 0, x.lport, x.gport, 0, 1, time(NULL), time(NULL) });
    changed(s);
    return 0;
}

/* ip nat pool NAME START END netmask M | prefix-length N */
int c_nat_pool(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    for (int k = 0; k < d->nnat_pools; k++)
        if (!strcmp(d->nat_pools[k].name, v[3])) {
            if (neg) {
                d->nat_pools[k] = d->nat_pools[--d->nnat_pools];
                changed(s);
            }
            return 0;
        }
    if (neg)
        return 0;
    NatPool p = { 0 };
    snprintf(p.name, sizeof p.name, "%s", v[3]);
    ip_parse(v[4], &p.start);
    ip_parse(v[5], &p.end);
    if (!strcmp(v[6], "netmask"))
        ip_parse(v[7], &p.mask);
    else
        p.mask = len_mask(atoi(v[7]));
    (void)n;
    if ((p.start & p.mask) != (p.end & p.mask) || p.end < p.start) {
        out(s, "%End address less than start address\n");
        return 0;
    }
    d->nat_pools = xrealloc(d->nat_pools, (size_t)(d->nnat_pools + 1) * sizeof *d->nat_pools);
    d->nat_pools[d->nnat_pools++] = p;
    changed(s);
    return 0;
}

/* ip nat inside source list ACL pool NAME [overload] | interface IF overload */
int c_nat_rule(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    NatRule r = { 0 };
    snprintf(r.acl, sizeof r.acl, "%s", v[5]);
    r.ifidx = -1;
    if (!strcmp(v[6], "pool"))
        snprintf(r.pool, sizeof r.pool, "%s", v[7]);
    else
        r.ifidx = if_find(d, v[7]);
    r.overload = n > 8 && !strcmp(v[8], "overload");
    for (int k = 0; k < d->nnat_rules; k++)
        if (!strcmp(d->nat_rules[k].acl, r.acl)) {
            if (neg)
                d->nat_rules[k] = d->nat_rules[--d->nnat_rules];
            else
                d->nat_rules[k] = r;
            changed(s);
            return 0;
        }
    if (neg)
        return 0;
    d->nat_rules = xrealloc(d->nat_rules, (size_t)(d->nnat_rules + 1) * sizeof *d->nat_rules);
    d->nat_rules[d->nnat_rules++] = r;
    changed(s);
    return 0;
}

static int global_in_use(Device *d, uint32_t g, int proto, int port)
{
    for (int k = 0; k < d->nxl; k++) {
        NatXlate *x = &d->xl[k];
        if (x->ig != g)
            continue;
        if (!proto || !x->proto || (x->proto == proto && x->igp == port))
            return 1;
    }
    return 0;
}

/* a packet from inside to outside: its source becomes an inside global address */
int nat_inside_out(Device *d, int in_if, int out_if, Packet *p)
{
    if (d->ifs[in_if].nat != NAT_INSIDE || d->ifs[out_if].nat != NAT_OUTSIDE)
        return 1;
    int port = p->proto == P_ICMP ? p->sport : p->sport;
    /* a translation there already */
    for (int k = 0; k < d->nxl; k++) {
        NatXlate *x = &d->xl[k];
        if (x->il != p->src)
            continue;
        if (x->is_static && !x->proto) {
            p->src = x->ig;
            x->used = time(NULL);
            d->nat_hits++;
            /* a static mapping used by a flow: shown as its own line too */
            int have = 0;
            for (int q = 0; q < d->nxl; q++)
                have |= !d->xl[q].is_static && d->xl[q].proto == p->proto && d->xl[q].il == x->il &&
                        d->xl[q].ilp == port && d->xl[q].ol == p->dst;
            if (!have)
                xl_add(d, (NatXlate){ p->proto, x->il, x->ig, p->dst, port, port, p->dport, 0, time(NULL), time(NULL) });
            return 1;
        }
        if (x->is_static && x->proto == p->proto && x->ilp == port) {
            p->src = x->ig;
            p->sport = x->igp;
            d->nat_hits++;
            return 1;
        }
        if (!x->is_static && x->proto == p->proto && x->ilp == port && (x->ol == p->dst || x->igp != x->ilp)) {
            p->src = x->ig;
            p->sport = x->igp;
            x->used = time(NULL);
            d->nat_hits++;
            return 1;
        }
        if (!x->is_static && !x->proto) {
            p->src = x->ig;
            d->nat_hits++;
            return 1;
        }
    }
    /* a dynamic rule whose list permits it */
    for (int k = 0; k < d->nnat_rules; k++) {
        NatRule *r = &d->nat_rules[k];
        Packet q = *p;
        if (acl_match(d, r->acl, &q, 1) != 1)
            continue;
        uint32_t g = 0;
        if (r->ifidx >= 0) {
            if (!d->ifs[r->ifidx].ip_set)
                return 1;
            g = d->ifs[r->ifidx].ip;
        } else {
            NatPool *pool = NULL;
            for (int z = 0; z < d->nnat_pools; z++)
                if (!strcmp(d->nat_pools[z].name, r->pool))
                    pool = &d->nat_pools[z];
            if (!pool)
                return 1;
            if (r->overload)
                g = pool->start;
            else {
                for (uint32_t a = pool->start; a <= pool->end && !g; a++)
                    if (!global_in_use(d, a, 0, 0))
                        g = a;
                if (!g) {
                    d->nat_misses++;
                    return 0;       /* nothing left in the pool: dropped */
                }
            }
        }
        int gp = port;
        if (r->overload)
            while (global_in_use(d, g, p->proto, gp))
                gp = gp >= 65535 ? 1024 : gp + 1;
        if (r->overload) {
            xl_add(d, (NatXlate){ p->proto, p->src, g, p->dst, port, gp, p->dport, 0, time(NULL), time(NULL) });
        } else {
            /* the address itself, and this flow */
            xl_add(d, (NatXlate){ 0, p->src, g, 0, 0, 0, 0, 0, time(NULL), time(NULL) });
            xl_add(d, (NatXlate){ p->proto, p->src, g, p->dst, port, port, p->dport, 0, time(NULL), time(NULL) });
        }
        p->src = g;
        p->sport = gp;
        d->nat_misses++;
        return 1;
    }
    return 1;
}

/* a packet from outside: its destination, if an inside global address, becomes the inside local one */
void nat_outside_in(Device *d, int in_if, Packet *p)
{
    if (d->ifs[in_if].nat != NAT_OUTSIDE)
        return;
    for (int k = 0; k < d->nxl; k++) {
        NatXlate *x = &d->xl[k];
        if (x->ig != p->dst)
            continue;
        if (x->proto && x->proto == p->proto && x->igp == p->dport) {
            p->dst = x->il;
            p->dport = x->ilp;
            x->used = time(NULL);
            d->nat_hits++;
            return;
        }
    }
    for (int k = 0; k < d->nxl; k++) {
        NatXlate *x = &d->xl[k];
        if (x->ig == p->dst && !x->proto) {
            p->dst = x->il;
            d->nat_hits++;
            return;
        }
    }
}

int sh_nat_xlate(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "Pro Inside global      Inside local       Outside local      Outside global\n");
    for (int pass = 0; pass < 2; pass++)
        for (int k = 0; k < d->nxl; k++) {
            NatXlate *x = &d->xl[k];
            if ((pass == 0) != (x->proto != 0))
                continue;
            char ig[32], il[32], ol[32], a[16], b[16], c[16];
            ip_str(x->ig, a);
            ip_str(x->il, b);
            ip_str(x->ol, c);
            const char *pro = x->proto == P_TCP ? "tcp" : x->proto == P_UDP ? "udp" : x->proto == P_ICMP ? "icmp" : "---";
            if (x->proto) {
                snprintf(ig, sizeof ig, "%s:%d", a, x->igp);
                snprintf(il, sizeof il, "%s:%d", b, x->ilp);
                if (x->ol)
                    snprintf(ol, sizeof ol, "%s:%d", c, x->olp);
                else
                    snprintf(ol, sizeof ol, "---");
            } else {
                snprintf(ig, sizeof ig, "%s", a);
                snprintf(il, sizeof il, "%s", b);
                snprintf(ol, sizeof ol, "---");
            }
            outf(s, "%-3s %-18s %-18s %-18s %s\n", pro, ig, il, ol, ol);
        }
    return 0;
}

int sh_nat_stats(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    int st = 0, dyn = 0, ext = 0;
    for (int k = 0; k < d->nxl; k++) {
        st += d->xl[k].is_static;
        dyn += !d->xl[k].is_static;
        ext += d->xl[k].proto != 0;
    }
    outf(s, "Total active translations: %d (%d static, %d dynamic; %d extended)\n", d->nxl, st, dyn, ext);
    out(s, "Peak translations: ");
    outf(s, "%d\n", d->nxl);
    out(s, "Outside interfaces:\n ");
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists && d->ifs[i].nat == NAT_OUTSIDE)
            outf(s, " %s", d->ifs[i].name);
    out(s, "\nInside interfaces: \n ");
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists && d->ifs[i].nat == NAT_INSIDE)
            outf(s, " %s", d->ifs[i].name);
    outf(s, "\nHits: %ld  Misses: %ld\n", d->nat_hits, d->nat_misses);
    out(s, "Expired translations: 0\nDynamic mappings:\n");
    for (int k = 0; k < d->nnat_rules; k++) {
        NatRule *r = &d->nat_rules[k];
        if (r->ifidx >= 0)
            outf(s, "-- Inside Source\n[Id: %d] access-list %s interface %s refcount %d\n", k + 1, r->acl,
                 d->ifs[r->ifidx].name, dyn);
        else
            outf(s, "-- Inside Source\n[Id: %d] access-list %s pool %s refcount %d\n", k + 1, r->acl, r->pool, dyn);
    }
    return 0;
}

int c_clear_nat(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    for (int k = 0; k < d->nxl; k++)
        if (!d->xl[k].is_static) {
            d->xl[k] = d->xl[--d->nxl];
            k--;
        }
    return 0;
}

void nat_config_text(Buf *b, const Device *d)
{
    for (int k = 0; k < d->nnat_pools; k++) {
        const NatPool *p = &d->nat_pools[k];
        char a[16], e[16], m[16];
        ip_str(p->start, a);
        ip_str(p->end, e);
        ip_str(p->mask, m);
        buf_printf(b, "ip nat pool %s %s %s netmask %s\n", p->name, a, e, m);
    }
    for (int k = 0; k < d->nnat_rules; k++) {
        const NatRule *r = &d->nat_rules[k];
        if (r->ifidx >= 0)
            buf_printf(b, "ip nat inside source list %s interface %s overload\n", r->acl, d->ifs[r->ifidx].name);
        else
            buf_printf(b, "ip nat inside source list %s pool %s%s\n", r->acl, r->pool, r->overload ? " overload" : "");
    }
    for (int k = 0; k < d->nnat_static; k++) {
        const NatStatic *x = &d->nat_static[k];
        char a[16], g[16];
        ip_str(x->local, a);
        ip_str(x->global, g);
        if (x->proto)
            buf_printf(b, "ip nat inside source static %s %s %d %s %d\n", x->proto == P_TCP ? "tcp" : "udp", a,
                       x->lport, g, x->gport);
        else
            buf_printf(b, "ip nat inside source static %s %s\n", a, g);
    }
}

/* --- what answers on a port ------------------------------------------------------------------------- */

int dev_listens(const Device *d, int proto, int port)
{
    if (d->type == DEV_PC) {
        for (int k = 0; k < d->nsvc; k++)
            if (d->svc[k][0] == proto && d->svc[k][1] == port)
                return 1;
        return 0;
    }
    /* routers and switches: DHCP, telnet and ssh on the vty lines */
    if (proto == P_UDP && port == 67)
        return d->npools && !d->dhcp_service_off;
    if (proto == P_UDP && port == 123) {
        int st;
        uint32_t ref;
        return ntp_state(d, &st, &ref, 0);
    }
    if (proto == P_UDP && port == 161)
        return d->nsnmp_comm > 0;
    if (proto != P_TCP)
        return 0;
    if (port == 23)
        return d->vty.transport_telnet;
    if (port == 22)
        return d->vty.transport_ssh && d->ssh_keys;
    return 0;
}
