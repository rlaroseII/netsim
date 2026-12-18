/*
 * The commands: the table the parser works from, and what each one does.
 * Messages are IOS's own, word for word, where IOS has one.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* show.c */
int sh_run(Session *, char **, int, int);
int sh_run_if(Session *, char **, int, int);
int sh_start(Session *, char **, int, int);
int sh_ip_int_brief(Session *, char **, int, int);
int sh_ip_route(Session *, char **, int, int);
int sh_ip_route_addr(Session *, char **, int, int);
int c_vrrp(Session *, char **, int, int);
int c_v6_router_ospf(Session *, char **, int, int);
int c_v6_router_id(Session *, char **, int, int);
int c_v6_passive(Session *, char **, int, int);
int c_v6_ospf_if(Session *, char **, int, int);
int c_clear_v6_ospf(Session *, char **, int, int);
int sh_v6_ospf_nbr(Session *, char **, int, int);
int sh_v6_ospf_if(Session *, char **, int, int);
int sh_v6_ospf(Session *, char **, int, int);
int sh_vrrp(Session *, char **, int, int);
int sh_interfaces(Session *, char **, int, int);
int sh_int_trunk(Session *, char **, int, int);
int sh_int_status(Session *, char **, int, int);
int sh_int_switchport(Session *, char **, int, int);
int sh_int_desc(Session *, char **, int, int);
int sh_vlan(Session *, char **, int, int);
int sh_mac(Session *, char **, int, int);
int sh_arp(Session *, char **, int, int);
int sh_version(Session *, char **, int, int);
int sh_history(Session *, char **, int, int);
int sh_cdp(Session *, char **, int, int);
int sh_clock(Session *, char **, int, int);
int sh_flash(Session *, char **, int, int);

/* --- passwords: type 7 and a type 5 look-alike --------------------------------------- */

static const char XLAT[] = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";

void type7_encode(const char *plain, char *o, size_t n)
{
    unsigned seed = 0;
    for (const char *p = plain; *p; p++)
        seed = seed * 31 + (unsigned char)*p;
    seed %= 16;
    size_t w = (size_t)snprintf(o, n, "%02u", seed);
    for (size_t i = 0; plain[i] && w + 3 <= n; i++)
        w += (size_t)snprintf(o + w, n - w, "%02X",
                              (unsigned char)plain[i] ^ (unsigned char)XLAT[(seed + i) % 53]);
}

int type7_decode(const char *enc, char *o, size_t n)
{
    size_t l = strlen(enc);
    if (l < 2 || l % 2 || !isdigit((unsigned char)enc[0]) || !isdigit((unsigned char)enc[1]))
        return -1;
    unsigned seed = (unsigned)((enc[0] - '0') * 10 + (enc[1] - '0'));
    if (seed > 15)
        return -1;
    size_t w = 0;
    for (size_t i = 2; i < l && w + 1 < n; i += 2) {
        unsigned v;
        if (sscanf(enc + i, "%2x", &v) != 1)
            return -1;
        o[w] = (char)(v ^ (unsigned char)XLAT[(seed + (i - 2) / 2) % 53]);
        w++;
    }
    o[w] = '\0';
    return 0;
}

static const char B64[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static void secret_with_salt(const char *salt, const char *plain, char *o, size_t n)
{
    /* not MD5-crypt: the same shape, and the same secret gives the same string */
    uint64_t h = 1469598103934665603ull;
    for (int r = 0; r < 1000; r++) {
        for (const char *p = salt; *p; p++)
            h = (h ^ (unsigned char)*p) * 1099511628211ull;
        for (const char *p = plain; *p; p++)
            h = (h ^ (unsigned char)*p) * 1099511628211ull;
    }
    char hash[23];
    uint64_t g = h;
    for (int i = 0; i < 22; i++) {
        if (i == 11)
            g = h * 0x9e3779b97f4a7c15ull;
        hash[i] = B64[g % 64];
        g /= 64;
    }
    hash[22] = '\0';
    snprintf(o, n, "$1$%s$%s", salt, hash);
}

void secret_encode(const char *plain, char *o, size_t n)
{
    char salt[5];
    for (int i = 0; i < 4; i++)
        salt[i] = B64[rand() % 64];
    salt[4] = '\0';
    secret_with_salt(salt, plain, o, n);
}

int secret_match(const char *stored, const char *plain)
{
    if (strncmp(stored, "$1$", 3))
        return 0;
    const char *d = strchr(stored + 3, '$');
    if (!d)
        return 0;
    char salt[16];
    snprintf(salt, sizeof salt, "%.*s", (int)(d - stored - 3), stored + 3);
    char t[64];
    secret_with_salt(salt, plain, t, sizeof t);
    return !strcmp(t, stored);
}

int secret_decode(const char *enc, char *o, size_t n)
{
    (void)enc;
    (void)o;
    (void)n;
    return -1;
}

/* --- VLAN lists: 1-10,20 ----------------------------------------------------------------- */

int parse_vlan_list(const char *s, unsigned char *set, int value)
{
    const char *p = s;
    while (*p) {
        char *end;
        long a = strtol(p, &end, 10), b = a;
        if (end == p || a < 1 || a > MAX_VLAN)
            return -1;
        p = end;
        if (*p == '-') {
            b = strtol(p + 1, &end, 10);
            if (end == p + 1 || b < a || b > MAX_VLAN)
                return -1;
            p = end;
        }
        if (set)
            for (long v = a; v <= b; v++)
                set[v] = (unsigned char)value;
        if (*p == ',')
            p++;
        else if (*p)
            return -1;
    }
    return 0;
}

/* --- helpers ------------------------------------------------------------------------------- */

static Device *D(Session *s)
{
    return s->dev;
}

static Iface *cur(Session *s)
{
    return &s->dev->ifs[s->cur_if];
}

/* the interfaces a command in an interface mode applies to */
static int targets(Session *s, int *list)
{
    if (s->mode == M_RANGE) {
        memcpy(list, s->range_if, (size_t)s->nrange * sizeof *list);
        return s->nrange;
    }
    list[0] = s->cur_if;
    int n = 1;
    /* a Port-channel: what is set on it is set on its members too */
    Iface *f = &s->dev->ifs[s->cur_if];
    if (f->kind == IF_PO) {
        int g = atoi(f->name + 12);
        for (int k = 0; k < s->dev->nif && n < MAX_IF; k++)
            if (s->dev->ifs[k].chan == g)
                list[n++] = k;
    }
    return n;
}

static int if_create(Device *d, const char *name)
{
    int i = if_find(d, name);
    if (i >= 0)
        return i;
    int kind = !strncmp(name, "Vlan", 4) ? IF_SVI : !strncmp(name, "Loopback", 8) ? IF_LOOP
               : !strncmp(name, "Port-channel", 12) ? IF_PO : IF_SUB;
    int parent = -1;
    if (kind == IF_SUB) {
        char base[64];
        snprintf(base, sizeof base, "%.*s", (int)(strchr(name, '.') - name), name);
        parent = if_find(d, base);
    }
    for (int k = 0; k < d->nif; k++) {
        Iface *f = &d->ifs[k];
        if (!f->exists && !strcasecmp(f->name, name)) {
            f->exists = 1;
            f->shutdown = 0;
            f->ip = f->mask = 0;
            f->ip_set = 0;
            f->encap_vlan = f->encap_native = 0;
            free(f->description);
            f->description = NULL;
            return k;
        }
    }
    i = if_add(d, name, kind, parent);
    if (i >= 0)
        d->ifs[i].shutdown = 0;
    return i;
}

static int ip_owner(Device *d, uint32_t ip)
{
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists && d->ifs[i].ip_set && d->ifs[i].ip == ip)
            return i;
    return -1;
}

static void log_config_i(Session *s)
{
    if (s->script != 2)
        dev_log_later(s->dev, 400, "%%SYS-5-CONFIG_I: Configured from console by console");
}

/* --- exec ------------------------------------------------------------------------------------ */

static int c_enable(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    if (s->mode != M_USER)
        return 0;
    Device *d = D(s);
    if (s->depth && !d->enable_secret && !d->enable_password) {
        out(s, "% No password set\n");
        return 0;
    }
    if ((!s->script || s->depth) && (d->enable_secret || d->enable_password)) {
        s->pw_tries = 0;
        ask(s, ASK_PASSWORD_ENABLE, "Password: ");
        return 0;
    }
    s->mode = M_PRIV;
    return 0;
}

static int c_disable(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    s->mode = M_USER;
    return 0;
}

static void logout(Session *s)
{
    if (s->depth) {
        remote_end(s, NULL);
        return;
    }
    if (s->script) {
        s->closing = 1;
        return;
    }
    s->mode = M_USER;
    s->logged_in = 0;
    s->waiting_return = 1;
    outf(s, "\n%s con0 is now available\n\n\n\n\n\nPress RETURN to get started.\n", s->dev->hostname);
}

static int c_exit_exec(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    logout(s);
    return 0;
}

static int c_exit(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    if (s->mode == M_CONFIG) {
        s->mode = M_PRIV;
        log_config_i(s);
    } else {
        s->mode = M_CONFIG;
    }
    return 0;
}

static int c_end(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    s->mode = M_PRIV;
    log_config_i(s);
    return 0;
}

static int c_conf_t(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    out(s, "Enter configuration commands, one per line.  End with CNTL/Z.\n");
    s->mode = M_CONFIG;
    return 0;
}

static int c_conf(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    ask(s, ASK_COPY_SRCDEST, "Configuring from terminal, memory, or network [terminal]? ");
    return 0;
}

static int c_term_len(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    s->term_length = atoi(v[2]);
    return 0;
}

static void save_config(Session *s)
{
    Device *d = D(s);
    out(s, "Building configuration...\n");
    free(d->startup);
    d->startup = config_text(d);
    d->config_changed = 0;
    out(s, "[OK]\n");
    lab_changed();
}

static int c_copy_rs(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    ask(s, ASK_COPY_DEST, "Destination filename [startup-config]? ");
    return 0;
}

static int c_copy_sr(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = D(s);
    if (!d->startup) {
        out(s, "%Error opening nvram:/startup-config (No such file or directory)\n");
        return 0;
    }
    if (!s->script)
        out(s, "Destination filename [running-config]? \n");
    cli_apply_config(d, d->startup);
    outf(s, "%zu bytes copied in 0.%03d secs\n", strlen(d->startup), 100 + rand() % 800);
    changed(s);
    return 0;
}

static int c_write(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    save_config(s);
    return 0;
}

static int c_write_term(Session *s, char **v, int n, int neg)
{
    return sh_run(s, v, n, neg);
}

static int c_erase(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    ask(s, ASK_CONFIRM_ERASE,
        "Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]");
    return 0;
}

static int c_reload(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    if (D(s)->config_changed && !s->script) {
        ask(s, ASK_SAVE_RELOAD, "\nSystem configuration has been modified. Save? [yes/no]: ");
        return 0;
    }
    ask(s, ASK_CONFIRM_RELOAD, "Proceed with reload? [confirm]");
    return 0;
}

static int c_delete(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    const char *f = v[1];
    if (!strncmp(f, "flash:", 6))
        f += 6;
    if (*f == '/')
        f++;
    snprintf(s->ask_cmd, sizeof s->ask_cmd, "%s", f);
    char q[200];
    snprintf(q, sizeof q, "Delete filename [%s]? ", f);
    ask(s, ASK_DELETE_NAME, q);
    return 0;
}

static int c_clear_arp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    D(s)->narp = 0;
    return 0;
}

static int c_clear_mac(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    D(s)->nmacs = 0;
    return 0;
}

/* --- ping and traceroute ----------------------------------------------------------------- */

/* a name: the host table, then the name servers (IOS says which it asked) */
int resolve_name(Session *s, const char *name, uint32_t *ip)
{
    Device *d = D(s);
    uint32_t srv;
    int rc = dns_resolve(d, name, ip, &srv);
    char sv[16] = "255.255.255.255";
    if (srv)
        ip_str(srv, sv);
    if (rc == 0) {
        if (srv)
            outf(s, "Translating \"%s\"...domain server (%s) [OK]\n\n", name, sv);
        return 0;
    }
    if (d->domain_lookup)
        outf(s, "Translating \"%s\"...domain server (%s)\n", name, sv);
    out(s, "% Unrecognized host or address, or protocol not running.\n\n");
    return -1;
}

static int ping_common(Session *s, const char *dst, uint32_t src, int repeat)
{
    uint8_t a6[16];
    if (strchr(dst, ':') && ip6_parse(dst, a6) == 0)
        return ping6_common(s, dst, repeat);
    uint32_t ip;
    if (ip_parse(dst, &ip) < 0 && resolve_name(s, dst, &ip) < 0)
        return 0;
    char ipb[16], sb[16];
    ip_str(ip, ipb);
    out(s, "Type escape sequence to abort.\n");
    outf(s, "Sending %d, 100-byte ICMP Echos to %s, timeout is 2 seconds:\n", repeat, ipb);
    if (src) {
        ip_str(src, sb);
        outf(s, "Packet sent with a source address of %s \n", sb);
    }
    int ok = 0, u = 0;
    Buf marks = {0};
    for (int i = 0; i < repeat; i++) {
        PingResult r;
        net_ping(D(s), ip, src, &r);
        if (r.ok) {
            buf_adds(&marks, r.arp_miss ? "." : "!");
            ok += !r.arp_miss;
        } else if (r.unreachable) {
            buf_adds(&marks, u++ % 2 ? "." : "U");
        } else if (r.ttl_exceeded) {
            buf_adds(&marks, "&");          /* packet lifetime exceeded */
        } else
            buf_adds(&marks, ".");
        if ((i + 1) % 70 == 0)
            buf_adds(&marks, "\n");
    }
    outf(s, "%s\n", marks.s ? marks.s : "");
    buf_free(&marks);
    if (ok)
        outf(s, "Success rate is %d percent (%d/%d), round-trip min/avg/max = 1/1/%d ms\n", ok * 100 / repeat,
             ok, repeat, 1 + rand() % 4);
    else
        outf(s, "Success rate is 0 percent (0/%d)\n", repeat);
    return 0;
}

static int c_ping(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    return ping_common(s, v[1], 0, 5);
}

static int c_ping_src(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    uint32_t src = 0;
    if (ip_parse(v[3], &src) < 0) {
        int i = if_find(D(s), v[3]);
        if (i < 0 || !D(s)->ifs[i].ip_set) {
            outf(s, "%% Invalid source interface - IP not enabled or interface is down\n");
            return 0;
        }
        src = D(s)->ifs[i].ip;
    } else if (ip_owner(D(s), src) < 0) {
        outf(s, "%% Invalid source address- IP address not on any of our up interfaces\n");
        return 0;
    }
    return ping_common(s, v[1], src, 5);
}

static int c_ping_rep(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    return ping_common(s, v[1], 0, atoi(v[3]));
}

static int c_trace(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    uint32_t ip;
    if (ip_parse(v[1], &ip) < 0) {
        out(s, "% Unrecognized host or address, or protocol not running.\n\n");
        return 0;
    }
    char ipb[16];
    ip_str(ip, ipb);
    out(s, "Type escape sequence to abort.\n");
    outf(s, "Tracing the route to %s\n", ipb);
    out(s, "VRF info: (vrf in name/id, vrf out name/id)\n");
    PingResult r;
    net_trace(D(s), ip, &r);
    for (int h = 0; h < 30; h++) {
        Buf b = {0};
        buf_printf(&b, "%3d", h + 1);
        int shown = 0, last = h == r.hops - 1;
        for (int p = 0; p < 3; p++) {
            int ok = h < r.hops && (r.probes[h] >> p & 1);
            if (!ok) {
                buf_adds(&b, shown ? " *" : "  *");
                continue;
            }
            if (!shown) {
                char hb[16];
                ip_str(r.hop_ip[h], hb);
                buf_printf(&b, p ? " \n    %s" : " %s", hb);
                shown = 1;
            }
            if (last && r.unreachable)
                buf_adds(&b, " !H");
            else
                buf_printf(&b, " %d msec", rand() % 2 ? 1 : 0);
        }
        outf(s, "%s \n", b.s);
        buf_free(&b);
        if (last && (r.ok || r.unreachable))
            break;
    }
    return 0;
}

/* --- global configuration ------------------------------------------------------------------------------- */

static int c_hostname(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    const char *h = v[1];
    int bad = !isalpha((unsigned char)h[0]) || strlen(h) > 63;
    for (const char *p = h; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_')
            bad = 1;
    if (bad) {
        out(s, "% Hostname contains one or more illegal characters.\n");
        return 0;
    }
    snprintf(D(s)->hostname, sizeof D(s)->hostname, "%s", h);
    changed(s);
    return 0;
}

static int c_no_hostname(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    snprintf(D(s)->hostname, sizeof D(s)->hostname, "%s", D(s)->type == DEV_ROUTER ? "Router" : "Switch");
    changed(s);
    return 0;
}

static int c_interface(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = D(s);
    const char *name = v[1];
    if (!*name) {
        out(s, "% Incomplete command.\n\n");
        return 0;
    }
    if (neg) {
        int i = if_find(d, name);
        if (i < 0 || d->ifs[i].kind == IF_PHYS || !strcmp(name, "Vlan1")) {
            out(s, "% Physical interfaces cannot be removed.\n");
            return 0;
        }
        d->ifs[i].exists = 0;
        changed(s);
        return 0;
    }
    int i = if_create(d, name);
    if (i < 0) {
        out(s, "% Invalid interface\n");
        return 0;
    }
    s->cur_if = i;
    s->mode = d->ifs[i].kind == IF_SUB ? M_SUBIF : M_IF;
    changed(s);
    return 0;
}

/* fa0/1 - 12 , gi0/1 - 2 */
static int c_if_range(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    Device *d = D(s);
    char spec[256];
    int w = 0;
    for (const char *p = v[2]; *p && w < 255; p++)
        if (*p != ' ')
            spec[w++] = *p;
    spec[w] = '\0';
    int list[MAX_IF], nl = 0;
    char *save;
    for (char *part = strtok_r(spec, ",", &save); part; part = strtok_r(NULL, ",", &save)) {
        char *dash = strrchr(part, '-');
        char *slash = strrchr(part, '/');
        int last = -1;
        if (dash && slash && dash > slash) {
            *dash = '\0';
            last = atoi(dash + 1);
        }
        /* the type, as abbreviated */
        size_t a = 0;
        while (part[a] && isalpha((unsigned char)part[a]))
            a++;
        const char *types[] = { "GigabitEthernet", "FastEthernet", "Vlan" };
        int t = -1;
        for (int k = 0; k < 3; k++)
            if (a && !strncasecmp(part, types[k], a))
                t = t < 0 ? k : 9;
        if (t < 0 || t == 9 || !slash) {
            caret_word(s, 2);
            return 0;
        }
        int first = atoi(slash + 1);
        if (last < 0)
            last = first;
        if (last < first) {
            caret_word(s, 2);
            return 0;
        }
        for (int p = first; p <= last; p++) {
            char name[64];
            snprintf(name, sizeof name, "%s%.*s%d", types[t], (int)(slash - part - a + 1), part + a, p);
            int i = if_find(d, name);
            if (i < 0) {
                caret_word(s, 2);
                return 0;
            }
            if (nl < MAX_IF)
                list[nl++] = i;
        }
    }
    if (!nl) {
        out(s, "% Incomplete command.\n\n");
        return 0;
    }
    memcpy(s->range_if, list, (size_t)nl * sizeof *list);
    s->nrange = nl;
    s->mode = M_RANGE;
    return 0;
}

static int c_vlan(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = D(s);
    int id = atoi(v[1]);
    if (neg) {
        if (id == 1 || (id >= 1002 && id <= 1005)) {
            outf(s, "Default VLAN %d may not be deleted.\n", id);
            return 0;
        }
        if (d->vlan_name[id]) {
            free(d->vlan_name[id]);
            d->vlan_name[id] = NULL;
            changed(s);
        }
        return 0;
    }
    if (id >= 1006) {
        /* extended range: a 2960 in VTP server mode refuses */
        outf(s, "Extended VLANs not allowed in VTP SERVER mode\n");
        outf(s, "Failed to commit extended VLAN(s) changes.\n");
        return 0;
    }
    if (!d->vlan_name[id])
        vlan_create(d, id);
    s->cur_vlan = id;
    s->mode = M_VLAN;
    changed(s);
    return 0;
}

static int c_vlan_name(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = D(s);
    int id = s->cur_vlan;
    if (id == 1 || (id >= 1002 && id <= 1005)) {
        outf(s, "Default VLAN %d may not have its name changed.\n", id);
        return 0;
    }
    free(d->vlan_name[id]);
    if (neg) {
        char nm[16];
        snprintf(nm, sizeof nm, "VLAN%04d", id);
        d->vlan_name[id] = xstrdup(nm);
    } else
        d->vlan_name[id] = xstrndup(v[1], 32);
    changed(s);
    return 0;
}

static int route_parse(Session *s, char **v, uint32_t *net, uint32_t *mask)
{
    if (ip_parse(v[2], net) < 0 || ip_parse(v[3], mask) < 0)
        return -1;
    if (!mask_valid(*mask) || (*net & ~*mask)) {
        out(s, "%Inconsistent address and mask\n");
        return -1;
    }
    return 0;
}

static int add_route(Session *s, uint32_t net, uint32_t mask, uint32_t nh, int ifidx, int ad, int neg)
{
    Device *d = D(s);
    if (nh && ip_owner(d, nh) >= 0) {
        out(s, "%Invalid next hop address (it's this router)\n");
        return 0;
    }
    for (int i = 0; i < d->nroutes; i++) {
        StaticRoute *r = &d->routes[i];
        if (r->net == net && r->mask == mask && (neg ? (!nh || r->nexthop == nh) && (ifidx < 0 || r->ifidx == ifidx)
                                                     : r->nexthop == nh && r->ifidx == ifidx)) {
            if (neg) {
                memmove(r, r + 1, (size_t)(d->nroutes - i - 1) * sizeof *r);
                d->nroutes--;
                i--;
                changed(s);
                continue;
            }
            r->ad = ad;
            changed(s);
            return 0;
        }
    }
    if (neg) {
        return 0;
    }
    d->routes = xrealloc(d->routes, (size_t)(d->nroutes + 1) * sizeof *d->routes);
    d->routes[d->nroutes++] = (StaticRoute){ net, mask, nh, ifidx, ad, 0 };
    changed(s);
    return 0;
}

static int c_route_nh(Session *s, char **v, int n, int neg)
{
    uint32_t net, mask, nh;
    if (route_parse(s, v, &net, &mask) < 0)
        return 0;
    ip_parse(v[4], &nh);
    return add_route(s, net, mask, nh, -1, n > 5 ? atoi(v[5]) : 1, neg);
}

static int c_route_if(Session *s, char **v, int n, int neg)
{
    uint32_t net, mask, nh = 0;
    if (route_parse(s, v, &net, &mask) < 0)
        return 0;
    int i = if_find(D(s), v[4]);
    if (n > 5)
        ip_parse(v[5], &nh);
    return add_route(s, net, mask, nh, i, 1, neg);
}

static int c_route_no(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    uint32_t net, mask;
    if (route_parse(s, v, &net, &mask) < 0)
        return 0;
    Device *d = D(s);
    int before = d->nroutes;
    add_route(s, net, mask, 0, -1, 1, 1);
    if (d->nroutes == before)
        out(s, "%No matching route to delete\n");
    return 0;
}

static int c_default_gw(Session *s, char **v, int n, int neg)
{
    (void)n;
    if (neg)
        D(s)->default_gw = 0;
    else
        ip_parse(v[2], &D(s)->default_gw);
    changed(s);
    return 0;
}

static int c_domain_lookup(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    D(s)->domain_lookup = !neg;
    changed(s);
    return 0;
}

static int c_domain_name(Session *s, char **v, int n, int neg)
{
    free(D(s)->domain_name);
    D(s)->domain_name = neg ? NULL : xstrdup(v[n - 1]);
    changed(s);
    return 0;
}

static int c_enable_secret(Session *s, char **v, int n, int neg)
{
    Device *d = D(s);
    if (!neg && !(n == 4 && !strcmp(v[2], "5")) && pw_too_short(s, v[n - 1]))
        return 0;
    free(d->enable_secret);
    d->enable_secret = NULL;
    if (!neg) {
        if (n == 4 && !strcmp(v[2], "5")) {
            d->enable_secret = xstrdup(v[3]);
        } else if (n == 4 && !strcmp(v[2], "0")) {
            char e[64];
            secret_encode(v[3], e, sizeof e);
            d->enable_secret = xstrdup(e);
        } else {
            if (d->enable_password && !strcmp(d->enable_password, v[n - 1]) && s->script != 2)
                out(s, "The enable secret you have chosen is the same as your enable password.\n"
                       "This is not recommended.  Re-enter the enable secret.\n\n");
            char e[64];
            secret_encode(v[n - 1], e, sizeof e);
            d->enable_secret = xstrdup(e);
        }
    }
    changed(s);
    return 0;
}

static int c_enable_password(Session *s, char **v, int n, int neg)
{
    Device *d = D(s);
    if (!neg && !(n == 4 && !strcmp(v[2], "7")) && pw_too_short(s, v[n - 1]))
        return 0;
    free(d->enable_password);
    d->enable_password = NULL;
    d->enable_password_enc = 0;
    if (!neg) {
        if (n == 4 && !strcmp(v[2], "7")) {
            char p[128];
            if (type7_decode(v[3], p, sizeof p) < 0) {
                out(s, "Invalid encrypted password\n");
                return 0;
            }
            d->enable_password = xstrdup(p);
            d->enable_password_enc = 1;
        } else {
            d->enable_password = xstrdup(v[n - 1]);
            d->enable_password_enc = d->password_encryption;
        }
    }
    changed(s);
    return 0;
}

static int c_pw_encryption(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    Device *d = D(s);
    d->password_encryption = !neg;
    if (!neg) {
        /* what is there is encrypted now, and stays so */
        if (d->enable_password)
            d->enable_password_enc = 1;
        if (d->con.password)
            d->con.pw_enc = 1;
        if (d->vty.password)
            d->vty.pw_enc = 1;
    }
    changed(s);
    return 0;
}

static int c_banner(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    Device *d = D(s);
    if (neg) {
        free(d->banner_motd);
        d->banner_motd = NULL;
        changed(s);
        return 0;
    }
    const char *t = line_from_word(2);
    /* the delimiter: one character, or ^C as configs write it */
    char delim[3] = { t[0], 0, 0 };
    if (t[0] == '^' && t[1] == 'C')
        delim[1] = 'C';
    const char *body = t + strlen(delim);
    const char *close = strstr(body, delim);
    if (close) {
        free(d->banner_motd);
        d->banner_motd = xstrndup(body, (size_t)(close - body));
        changed(s);
        return 0;
    }
    snprintf(s->ask_cmd, sizeof s->ask_cmd, "%s%s", delim, body);
    if (*body)
        strncat(s->ask_cmd, "\n", sizeof s->ask_cmd - strlen(s->ask_cmd) - 1);
    char q[120];
    snprintf(q, sizeof q, "Enter TEXT message.  End with the character '%s'.\n", delim[1] ? "^C" : delim);
    ask(s, ASK_BANNER, q);
    return 0;
}

static int c_line(Session *s, char **v, int n, int neg)
{
    (void)neg;
    s->line_kind = !strcmp(v[1], "vty");
    if (s->line_kind && n == 4 && atoi(v[3]) < atoi(v[2])) {
        caret_word(s, 3);
        return 0;
    }
    s->mode = M_LINE;
    return 0;
}

static int c_cdp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    D(s)->cdp = !neg;
    changed(s);
    return 0;
}

static int c_ignore(Session *s, char **v, int n, int neg)
{
    (void)s, (void)v, (void)n, (void)neg;
    return 0;
}

static int c_do(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    int mode = s->mode;
    const char *rest = line_from_word(1);
    int base = s->base + (int)(rest - line_from_word(0));
    s->mode = M_PRIV;
    char copy[512];
    snprintf(copy, sizeof copy, "%s", rest);
    cli_exec(s, copy, base);
    if (s->mode == M_PRIV || s->mode == M_USER)
        s->mode = mode;
    return 0;
}

/* --- interfaces ------------------------------------------------------------------------------- */

static int c_shutdown(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        D(s)->ifs[l[k]].shutdown = !neg;
        D(s)->ifs[l[k]].errdis[0] = '\0';     /* shut, no shut: out of err-disabled */
    }
    if (neg)
        for (int k = 0; k < nl; k++)
            dhcp_router_if(D(s), l[k]);
    changed(s);
    return 0;
}

static int c_description(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    int l[MAX_IF], nl = targets(s, l);
    const char *t = neg ? NULL : line_from_word(1);
    for (int k = 0; k < nl; k++) {
        Iface *f = &D(s)->ifs[l[k]];
        free(f->description);
        f->description = t ? xstrndup(t, 240) : NULL;
    }
    changed(s);
    return 0;
}

static int c_ip_address(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = D(s);
    if (s->mode == M_RANGE) {
        caret_word(s, 1);
        return 0;
    }
    Iface *f = cur(s);
    if (d->type == DEV_SWITCH && f->kind == IF_PHYS) {
        caret_word(s, 1);
        return 0;
    }
    if (neg) {
        f->ip = f->mask = 0;
        f->ip_set = 0;
        f->ip_dhcp = 0;
        changed(s);
        return 0;
    }
    if (n == 3 && !strcmp(v[2], "dhcp")) {
        f->ip = f->mask = 0;
        f->ip_set = 0;
        f->ip_dhcp = 1;
        dhcp_router_if(d, s->cur_if);
        changed(s);
        return 0;
    }
    f->ip_dhcp = 0;
    if (f->kind == IF_SUB && !f->encap_vlan) {
        out(s, "\n% Configuring IP routing on a LAN subinterface is only allowed if that "
               "subinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q, "
               "or ISL vLAN.\n\n");
        return 0;
    }
    uint32_t ip, mask;
    ip_parse(v[2], &ip);
    ip_parse(v[3], &mask);
    char ipb[16];
    ip_str(ip, ipb);
    if (!mask_valid(mask)) {
        outf(s, "Bad mask 0x%X for address %s\n", mask, ipb);
        return 0;
    }
    int len = mask_len(mask);
    if (len < 31 && ((ip & ~mask) == 0 || (ip & ~mask) == ~mask)) {
        outf(s, "Bad mask /%d for address %s\n", len, ipb);
        return 0;
    }
    for (int i = 0; i < d->nif; i++) {
        Iface *o = &d->ifs[i];
        if (i == s->cur_if || !o->exists || !o->ip_set)
            continue;
        uint32_t m = o->mask < mask ? o->mask : mask;
        if ((o->ip & m) == (ip & m)) {
            char nb[16];
            ip_str(ip & mask, nb);
            outf(s, "%% %s overlaps with %s\n", nb, o->name);
            return 0;
        }
    }
    f->ip = ip;
    f->mask = mask;
    f->ip_set = 1;
    changed(s);
    return 0;
}

static int c_speed(Session *s, char **v, int n, int neg)
{
    (void)n;
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        Iface *f = &D(s)->ifs[l[k]];
        snprintf(f->speed, sizeof f->speed, "%s", neg || !strcmp(v[1], "auto") ? "" : v[1]);
    }
    changed(s);
    return 0;
}

static int c_duplex(Session *s, char **v, int n, int neg)
{
    (void)n;
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        Iface *f = &D(s)->ifs[l[k]];
        snprintf(f->duplex, sizeof f->duplex, "%s", neg || !strcmp(v[1], "auto") ? "" : v[1]);
    }
    changed(s);
    return 0;
}

static int l2_only(Session *s)
{
    if (s->mode != M_RANGE && cur(s)->kind != IF_PHYS && cur(s)->kind != IF_PO) {
        caret_word(s, 0);
        return 0;
    }
    return 1;
}

static int c_sw_mode(Session *s, char **v, int n, int neg)
{
    if (!l2_only(s))
        return 0;
    int mode = SW_DYN_AUTO;
    if (!neg) {
        if (!strcmp(v[2], "access"))
            mode = SW_ACCESS;
        else if (!strcmp(v[2], "trunk"))
            mode = SW_TRUNK;
        else if (n > 3 && !strcmp(v[3], "desirable"))
            mode = SW_DYN_DESIRABLE;
    }
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++) {
        Iface *f = &D(s)->ifs[l[k]];
        if ((mode == SW_DYN_AUTO || mode == SW_DYN_DESIRABLE) && f->nonegotiate) {
            out(s, "Command rejected: Conflict between 'nonegotiate' and 'dynamic' status.\n");
            return 0;
        }
    }
    for (int k = 0; k < nl; k++)
        D(s)->ifs[l[k]].sw_mode = mode;
    changed(s);
    return 0;
}

static int c_sw_access_vlan(Session *s, char **v, int n, int neg)
{
    (void)n;
    if (!l2_only(s))
        return 0;
    Device *d = D(s);
    int id = neg ? 1 : atoi(v[3]);
    if (!neg && !d->vlan_name[id]) {
        outf(s, "%% Access VLAN does not exist. Creating vlan %d\n", id);
        vlan_create(d, id);
    }
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++)
        d->ifs[l[k]].access_vlan = id;
    changed(s);
    return 0;
}

static int c_sw_native(Session *s, char **v, int n, int neg)
{
    (void)n;
    if (!l2_only(s))
        return 0;
    int id = neg ? 1 : atoi(v[4]);
    int l[MAX_IF], nl = targets(s, l);
    for (int k = 0; k < nl; k++)
        D(s)->ifs[l[k]].native_vlan = id;
    changed(s);
    return 0;
}

static int c_sw_allowed(Session *s, char **v, int n, int neg)
{
    if (!l2_only(s))
        return 0;
    int l[MAX_IF], nl = targets(s, l);
    const char *op = n > 4 ? v[4] : "";
    const char *list = v[n - 1];
    unsigned char set[MAX_VLAN + 1];
    memset(set, 0, sizeof set);
    int lists = strcmp(op, "all") && strcmp(op, "none") && !neg;
    if (lists && parse_vlan_list(list, set, 1) < 0) {
        out(s, "Command rejected: Bad VLAN allowed list. You have to include all default vlans, "
               "e.g. 1-2,1002-1005.\n");
        return 0;
    }
    for (int k = 0; k < nl; k++) {
        unsigned char *a = D(s)->ifs[l[k]].allowed;
        if (neg || !strcmp(op, "all"))
            memset(a, 1, MAX_VLAN + 1);
        else if (!strcmp(op, "none"))
            memset(a, 0, MAX_VLAN + 1);
        else if (!strcmp(op, "add"))
            for (int x = 1; x <= MAX_VLAN; x++)
                a[x] |= set[x];
        else if (!strcmp(op, "remove"))
            for (int x = 1; x <= MAX_VLAN; x++)
                a[x] &= (unsigned char)!set[x];
        else if (!strcmp(op, "except"))
            for (int x = 1; x <= MAX_VLAN; x++)
                a[x] = !set[x];
        else
            memcpy(a, set, sizeof set);
    }
    changed(s);
    return 0;
}

static int c_sw_nonego(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    if (!l2_only(s))
        return 0;
    int l[MAX_IF], nl = targets(s, l);
    if (!neg)
        for (int k = 0; k < nl; k++) {
            int m = D(s)->ifs[l[k]].sw_mode;
            if (m == SW_DYN_AUTO || m == SW_DYN_DESIRABLE) {
                out(s, "Command rejected: Conflict between 'nonegotiate' and 'dynamic' status.\n");
                return 0;
            }
        }
    for (int k = 0; k < nl; k++)
        D(s)->ifs[l[k]].nonegotiate = !neg;
    changed(s);
    return 0;
}

static int c_encap(Session *s, char **v, int n, int neg)
{
    Device *d = D(s);
    Iface *f = cur(s);
    if (neg) {
        f->encap_vlan = f->encap_native = 0;
        f->ip = f->mask = 0;
        f->ip_set = 0;
        changed(s);
        return 0;
    }
    int id = atoi(v[2]);
    for (int i = 0; i < d->nif; i++) {
        Iface *o = &d->ifs[i];
        if (i != s->cur_if && o->exists && o->kind == IF_SUB && o->parent == f->parent && o->encap_vlan == id) {
            outf(s, "Configuration of multiple subinterfaces of the same main interface with the same "
                    "VID (%d) is not permitted.\nThis VID is already configured on %s.\n", id, o->name);
            return 0;
        }
    }
    f->encap_vlan = id;
    f->encap_native = n > 3;
    changed(s);
    return 0;
}

/* --- lines -------------------------------------------------------------------------------------- */

static Line *L(Session *s)
{
    return s->line_kind ? &s->dev->vty : &s->dev->con;
}

static int c_password(Session *s, char **v, int n, int neg)
{
    Line *l = L(s);
    if (!neg && !(n == 3 && !strcmp(v[1], "7")) && pw_too_short(s, line_from_word(1)))
        return 0;
    free(l->password);
    l->password = NULL;
    l->pw_enc = 0;
    if (!neg) {
        if (n == 3 && !strcmp(v[1], "7")) {
            char p[128];
            if (type7_decode(v[2], p, sizeof p) < 0) {
                out(s, "Invalid encrypted password\n");
                return 0;
            }
            l->password = xstrdup(p);
            l->pw_enc = 1;
        } else {
            l->password = xstrdup(line_from_word(1));
            l->pw_enc = s->dev->password_encryption;
        }
    }
    l->set = 1;
    changed(s);
    return 0;
}

static int c_login(Session *s, char **v, int n, int neg)
{
    (void)v;
    L(s)->login = neg ? 0 : n == 2 ? 2 : 1;
    L(s)->no_login = neg;
    if (!neg && n == 1 && !L(s)->password && s->script != 2)
        out(s, "% Login disabled on line 0, until 'password' is set\n");
    L(s)->set = 1;
    changed(s);
    return 0;
}

static int c_logsync(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    L(s)->logging_sync = !neg;
    changed(s);
    return 0;
}

static int c_exec_timeout(Session *s, char **v, int n, int neg)
{
    Line *l = L(s);
    if (neg) {
        l->exec_timeout_min = 10;
        l->exec_timeout_sec = 0;
    } else {
        l->exec_timeout_min = atoi(v[1]);
        l->exec_timeout_sec = n > 2 ? atoi(v[2]) : 0;
    }
    changed(s);
    return 0;
}

static int c_transport(Session *s, char **v, int n, int neg)
{
    (void)n;
    Line *l = L(s);
    if (neg || !strcmp(v[2], "all")) {
        l->transport_ssh = l->transport_telnet = 1;
    } else {
        l->transport_ssh = !strcmp(v[2], "ssh") || (n > 3 && !strcmp(v[3], "ssh"));
        l->transport_telnet = !strcmp(v[2], "telnet") || (n > 3 && !strcmp(v[3], "telnet"));
    }
    changed(s);
    return 0;
}

/* --- answers to questions ---------------------------------------------------------------------------- */

static int yes(const char *a)
{
    return !*a || !strcasecmp(a, "y") || !strcasecmp(a, "yes");
}

static void reload_now(Session *s)
{
    Device *d = D(s);
    if (!s->script)
        out(s, "\n");
    do_reload(d);
}

void cli_answer(Session *s, const char *a)
{
    Device *d = D(s);
    int what = s->asking;
    s->asking = 0;
    switch (what) {
    case ASK_PASSWORD_ENABLE: {
        int ok = d->enable_secret ? secret_match(d->enable_secret, a)
                                  : d->enable_password && !strcmp(d->enable_password, a);
        if (ok) {
            s->mode = M_PRIV;
        } else if (++s->pw_tries < 3) {
            ask(s, ASK_PASSWORD_ENABLE, "Password: ");
        } else {
            out(s, "% Bad secrets\n\n");
        }
        break;
    }
    case ASK_MODULUS:
        modulus_answer(s, a);
        break;
    case ASK_VTY_USER:
    case ASK_VTY_PASS:
    case ASK_SSH_PASS:
        remote_answer(s, what, a);
        break;
    case ASK_XF_HOST:
    case ASK_XF_USER:
    case ASK_XF_SRC:
    case ASK_XF_DST:
    case ASK_XF_PASS:
    case ASK_XF_FLASHSRC:
    case ASK_XF_PCPASS:
    case ASK_XF_LOCALSRC:
    case ASK_XF_LOCALDST:
        xfer_answer(s, what, a);
        break;
    case ASK_PASSWORD_LOGIN:
        if (d->con.password && !strcmp(d->con.password, a)) {
            s->logged_in = 1;
            out(s, "\n");
        } else if (++s->pw_tries < 3) {
            ask(s, ASK_PASSWORD_LOGIN, "Password: ");
        } else {
            out(s, "% Bad passwords\n\n");
            s->waiting_return = 1;
            outf(s, "\n%s con0 is now available\n\n\n\n\n\nPress RETURN to get started.\n", d->hostname);
        }
        break;
    case ASK_COPY_SRCDEST:
        if (!*a || !strncasecmp("terminal", a, strlen(a))) {
            out(s, "Enter configuration commands, one per line.  End with CNTL/Z.\n");
            s->mode = M_CONFIG;
        } else
            out(s, "?Must be \"terminal\", \"memory\" or \"network\"\n");
        break;
    case ASK_COPY_DEST:
        if (!*a || !strcmp(a, "startup-config"))
            save_config(s);
        else
            outf(s, "%%Error opening flash:%s (Permission denied)\n", a);
        break;
    case ASK_CONFIRM_ERASE:
        if (yes(a)) {
            free(d->startup);
            d->startup = NULL;
            out(s, "[OK]\nErase of nvram: complete\n");
            if (s->script != 2)
                dev_log_later(d, 200, "%%SYS-7-NV_BLOCK_INIT: Initialized the geometry of nvram");
            lab_changed();
        }
        break;
    case ASK_SAVE_RELOAD:
        if (!strcasecmp(a, "yes") || !strcasecmp(a, "y")) {
            save_config(s);
        } else if (strcasecmp(a, "no") && strcasecmp(a, "n")) {
            ask(s, ASK_SAVE_RELOAD, "% Please answer 'yes' or 'no'.\nSystem configuration has been modified. Save? [yes/no]: ");
            break;
        }
        ask(s, ASK_CONFIRM_RELOAD, "Proceed with reload? [confirm]");
        break;
    case ASK_CLEAR_OSPF:
        if (!strncasecmp(a, "yes", strlen(a)) && *a)
            ospf_clear(d);
        break;
    case ASK_CLEAR_OSPF6:
        if (!strncasecmp(a, "yes", strlen(a)) && *a) {
            ospf6_clear(d);
            ospf6_settle();
        }
        break;
    case ASK_CONFIRM_RELOAD:
        if (yes(a))
            reload_now(s);
        break;
    case ASK_DELETE_NAME: {
        char f[512];
        snprintf(f, sizeof f, "%s", *a ? a : s->ask_cmd);
        snprintf(s->ask_cmd, sizeof s->ask_cmd, "%s", f);
        char q[600];
        snprintf(q, sizeof q, "Delete flash:/%s? [confirm]", f);
        ask(s, ASK_DELETE_CONFIRM, q);
        break;
    }
    case ASK_DELETE_CONFIRM:
        if (yes(a)) {
            if (d->type == DEV_SWITCH && !strcmp(s->ask_cmd, "vlan.dat")) {
                vlan_defaults(d);
                lab_changed();
            } else {
                outf(s, "%%Error deleting flash:/%s (No such file or directory)\n", s->ask_cmd);
            }
        }
        break;
    case ASK_BANNER: {
        /* lines until the delimiter */
        const char *delim = s->ask_cmd[0] == '^' && s->ask_cmd[1] == 'C' ? "^C" : (char[]){ s->ask_cmd[0], 0 };
        size_t dl = strlen(delim);
        const char *end = strstr(a, delim);
        Buf b = {0};
        buf_adds(&b, s->ask_cmd + dl);
        if (end) {
            buf_add(&b, a, (size_t)(end - a));
            /* drop the newline before the closing delimiter */
            if (b.len && b.s[b.len - 1] == '\n' && end == a)
                b.s[--b.len] = '\0';
            free(d->banner_motd);
            d->banner_motd = buf_take(&b);
            changed(s);
        } else {
            buf_adds(&b, a);
            buf_adds(&b, "\n");
            char keep[512];
            snprintf(keep, sizeof keep, "%s%s", delim, b.s);
            snprintf(s->ask_cmd, sizeof s->ask_cmd, "%s", keep);
            buf_free(&b);
            s->asking = ASK_BANNER;
        }
        break;
    }
    }
}

/* --- the table ------------------------------------------------------------------------------------------ */

#define IFS (MODE(M_IF) | MODE(M_SUBIF) | MODE(M_RANGE))
#define IF1 (MODE(M_IF) | MODE(M_SUBIF))      /* one interface (not a range) */
#define CFGS (CONF | IFS | MODE(M_LINE) | MODE(M_VLAN) | MODE(M_ROUTER) | MODE(M_ROUTER6) | MODE(M_RAGUARD) | MODE(M_TACSRV) | MODE(M_RADSRV) | MODE(M_ACL_STD) | MODE(M_ACL_EXT) | MODE(M_DHCP))
#define RTRM MODE(M_ROUTER)
#define RTR6 MODE(M_ROUTER6)
#define RAG MODE(M_RAGUARD)

const Cmd CMDS[] = {
    /* exec */
    { EXEC, 0, "enable", "Turn on privileged commands", c_enable, 0 },
    { PRIV, 0, "disable", "Turn off privileged commands", c_disable, 0 },
    { EXEC, 0, "exit", "Exit from the EXEC", c_exit_exec, 0 },
    { EXEC, 0, "logout", "Exit from the EXEC", c_exit_exec, 0 },
    { EXEC, 0, "ping A.B.C.D", "Send echo messages|Ping destination address or hostname", c_ping, 0 },
    { EXEC, 0, "ping A.B.C.D source A.B.C.D", "Send echo messages|Ping destination address or hostname|specify source address or name|Source address", c_ping_src, 0 },
    { EXEC, 0, "ping A.B.C.D source IF", "Send echo messages|Ping destination address or hostname|specify source address or name|", c_ping_src, 0 },
    { EXEC, 0, "ping A.B.C.D repeat <1-2147483647>", "Send echo messages|Ping destination address or hostname|specify repeat count|Repeat count", c_ping_rep, 0 },
    { EXEC, 0, "ping WORD", "Send echo messages|Ping destination address or hostname", c_ping, F_HIDDEN },
    { EXEC, 0, "ping X:X:X:X::X", "Send echo messages|Ping destination address or hostname", c_ping6, 0 },
    { EXEC, 0, "ping ipv6 X:X:X:X::X", "Send echo messages|IPv6 echo|Ping destination address or hostname", c_ping6, 0 },
    { EXEC, 0, "traceroute X:X:X:X::X", "Trace route to destination|Trace route to destination address or hostname", c_trace6, 0 },
    { EXEC, 0, "traceroute ipv6 X:X:X:X::X", "Trace route to destination|IPv6 trace|Trace route to destination address or hostname", c_trace6, 0 },
    { EXEC, RTR, "show ipv6 interface", "Show running system information|IPv6 information|IPv6 interface status and configuration", sh_v6_int, 0 },
    { EXEC, RTR, "show ipv6 interface IF", "Show running system information|IPv6 information|IPv6 interface status and configuration|", sh_v6_int, 0 },
    { EXEC, RTR, "show ipv6 interface brief", "Show running system information|IPv6 information|IPv6 interface status and configuration|Brief summary", sh_v6_int_brief, 0 },
    { EXEC, RTR, "show ipv6 route", "Show running system information|IPv6 information|Show IPv6 route table entries", sh_v6_route, 0 },
    { EXEC, RTR, "show ipv6 route static", "Show running system information|IPv6 information|Show IPv6 route table entries|Static routes", sh_v6_route, 0 },
    { EXEC, RTR, "show ipv6 route connected", "Show running system information|IPv6 information|Show IPv6 route table entries|Connected routes", sh_v6_route, 0 },
    { EXEC, RTR, "show ipv6 route local", "Show running system information|IPv6 information|Show IPv6 route table entries|Local routes", sh_v6_route, 0 },
    { EXEC, RTR, "show ipv6 neighbors", "Show running system information|IPv6 information|Show IPv6 neighbor cache entries", sh_v6_neighbors, 0 },
    { EXEC, 0, "traceroute A.B.C.D", "Trace route to destination|Trace route to destination address or hostname", c_trace, 0 },
    { EXEC, 0, "traceroute WORD", "Trace route to destination|Trace route to destination address or hostname", c_trace, F_HIDDEN },
    { EXEC, 0, "telnet A.B.C.D", "Open a telnet connection|IP address or hostname of a remote system", c_telnet, 0 },
    { EXEC, 0, "telnet WORD", "Open a telnet connection|IP address or hostname of a remote system", c_telnet, F_HIDDEN },
    { EXEC, 0, "ssh -l WORD WORD", "Open a secure shell client connection|Log in using this user name|Login name|IP address or hostname of a remote system", c_ssh, F_HIDDEN },
    { EXEC, 0, "ssh -l WORD A.B.C.D", "Open a secure shell client connection|Log in using this user name|Login name|IP address or hostname of a remote system", c_ssh, 0 },
    { EXEC, 0, "ssh -v <1-2> -l WORD A.B.C.D", "Open a secure shell client connection|Specify SSH Protocol Version|Protocol Version|Log in using this user name|Login name|IP address or hostname of a remote system", c_ssh, 0 },
    { EXEC, 0, "show privilege", "Show running system information|Show current privilege level", sh_privilege, 0 },
    { EXEC, 0, "show users", "Show running system information|Display information about terminal lines", sh_users, 0 },
    { EXEC, 0, "show ip ssh", "Show running system information|IP information|Information on SSH", sh_ip_ssh, 0 },
    { EXEC, 0, "terminal length <0-512>", "Set terminal line parameters|Set number of lines on a screen|Number of lines on screen (0 for no pausing)", c_term_len, 0 },
    { PRIV, 0, "configure terminal", "Enter configuration mode|Configure from the terminal", c_conf_t, 0 },
    { PRIV, 0, "configure", "Enter configuration mode", c_conf, F_HIDDEN },
    { PRIV, 0, "copy running-config startup-config", "Copy from one file to another|Copy from current system configuration|Copy to startup configuration", c_copy_rs, 0 },
    { PRIV, 0, "copy running-config scp:", "Copy from one file to another|Copy from current system configuration|Copy to scp: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy running-config sftp:", "Copy from one file to another|Copy from current system configuration|Copy to sftp: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy startup-config scp:", "Copy from one file to another|Copy from startup configuration|Copy to scp: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy startup-config sftp:", "Copy from one file to another|Copy from startup configuration|Copy to sftp: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy flash: scp:", "Copy from one file to another|Copy from flash: file system|Copy to scp: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy flash: sftp:", "Copy from one file to another|Copy from flash: file system|Copy to sftp: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy flash: running-config", "Copy from one file to another|Copy from flash: file system|Update (merge with) current system configuration", c_copy_xfer, 0 },
    { PRIV, 0, "copy flash: startup-config", "Copy from one file to another|Copy from flash: file system|Copy to startup configuration", c_copy_xfer, 0 },
    { PRIV, 0, "copy scp: running-config", "Copy from one file to another|Copy from scp: file system|Update (merge with) current system configuration", c_copy_xfer, 0 },
    { PRIV, 0, "copy scp: startup-config", "Copy from one file to another|Copy from scp: file system|Copy to startup configuration", c_copy_xfer, 0 },
    { PRIV, 0, "copy scp: flash:", "Copy from one file to another|Copy from scp: file system|Copy to flash: file system", c_copy_xfer, 0 },
    { PRIV, 0, "copy sftp: running-config", "Copy from one file to another|Copy from sftp: file system|Update (merge with) current system configuration", c_copy_xfer, 0 },
    { PRIV, 0, "copy sftp: startup-config", "Copy from one file to another|Copy from sftp: file system|Copy to startup configuration", c_copy_xfer, 0 },
    { PRIV, 0, "copy sftp: flash:", "Copy from one file to another|Copy from sftp: file system|Copy to flash: file system", c_copy_xfer, 0 },
    { CONF, 0, "ip scp server enable", "Global IP configuration subcommands|Scp commands|Configure SCP server|Enable scp server", c_scp_server, F_NO },
    { PRIV, 0, "dir", "List files on a filesystem", sh_flash, 0 },
    { PRIV, 0, "dir flash:", "List files on a filesystem|Directory or file name", sh_flash, 0 },
    { PRIV, 0, "copy startup-config running-config", "Copy from one file to another|Copy from startup configuration|Update (merge with) current system configuration", c_copy_sr, 0 },
    { PRIV, 0, "write", "Write running configuration to memory, network, or terminal", c_write, 0 },
    { PRIV, 0, "write memory", "Write running configuration to memory, network, or terminal|Write to NV memory", c_write, 0 },
    { PRIV, 0, "write erase", "Write running configuration to memory, network, or terminal|Erase NV memory", c_erase, 0 },
    { PRIV, 0, "write terminal", "Write running configuration to memory, network, or terminal|Write to terminal", c_write_term, 0 },
    { PRIV, 0, "erase startup-config", "Erase a filesystem|Erase contents of configuration memory", c_erase, 0 },
    { PRIV, 0, "erase nvram:", "Erase a filesystem|Filesystem to be erased", c_erase, 0 },
    { PRIV, 0, "reload", "Halt and perform a cold restart", c_reload, 0 },
    { PRIV, SWI, "delete WORD", "Delete a file|Name of file to delete", c_delete, 0 },
    { PRIV, 0, "clear arp-cache", "Reset functions|Clear the entire ARP cache", c_clear_arp, 0 },
    { PRIV, SWI, "clear mac address-table dynamic", "Reset functions|MAC forwarding table|MAC forwarding table|dynamic entry type", c_clear_mac, 0 },

    /* show */
    { PRIV, 0, "show running-config", "Show running system information|Current operating configuration", sh_run, 0 },
    { PRIV, 0, "show running-config interface IF", "Show running system information|Current operating configuration|Show interface configuration|", sh_run_if, 0 },
    { PRIV, 0, "show startup-config", "Show running system information|Contents of startup configuration", sh_start, 0 },
    { EXEC, 0, "show ip interface", "Show running system information|IP information|IP interface status and configuration", sh_ip_interface, 0 },
    { EXEC, 0, "show ip interface IF", "Show running system information|IP information|IP interface status and configuration|", sh_ip_interface, 0 },
    { EXEC, 0, "show ip interface brief", "Show running system information|IP information|IP interface status and configuration|Brief summary of IP status and configuration", sh_ip_int_brief, 0 },
    { EXEC, 0, "show ip route", "Show running system information|IP information|IP routing table", sh_ip_route, 0 },
    { EXEC, 0, "show ip route static", "Show running system information|IP information|IP routing table|Static routes", sh_ip_route, 0 },
    { EXEC, 0, "show ip route connected", "Show running system information|IP information|IP routing table|Connected networks", sh_ip_route, 0 },
    { EXEC, 0, "show ip route A.B.C.D", "Show running system information|IP information|IP routing table|Network to display information about or hostname", sh_ip_route_addr, 0 },
    { EXEC, 0, "show ip arp", "Show running system information|IP information|IP ARP table", sh_arp, 0 },
    { EXEC, 0, "show arp", "Show running system information|ARP table", sh_arp, 0 },
    { EXEC, 0, "show interfaces", "Show running system information|Interface status and configuration", sh_interfaces, 0 },
    { EXEC, 0, "show interfaces IF", "Show running system information|Interface status and configuration|", sh_interfaces, 0 },
    { EXEC, 0, "show interfaces description", "Show running system information|Interface status and configuration|Show interface description", sh_int_desc, 0 },
    { EXEC, SWI, "show interfaces trunk", "Show running system information|Interface status and configuration|Show interface trunk information", sh_int_trunk, 0 },
    { EXEC, SWI, "show interfaces status", "Show running system information|Interface status and configuration|Show interface line status", sh_int_status, 0 },
    { EXEC, SWI, "show interfaces switchport", "Show running system information|Interface status and configuration|Show interface switchport information", sh_int_switchport, 0 },
    { EXEC, SWI, "show interfaces IF switchport", "Show running system information|Interface status and configuration||Show interface switchport information", sh_int_switchport, 0 },
    { EXEC, SWI, "show vlan", "Show running system information|VTP VLAN status", sh_vlan, 0 },
    { EXEC, SWI, "show vlan brief", "Show running system information|VTP VLAN status|VTP all VLAN status in brief", sh_vlan, 0 },
    { EXEC, SWI, "show mac address-table", "Show running system information|MAC configuration|MAC forwarding table", sh_mac, 0 },
    { EXEC, SWI, "show mac address-table dynamic", "Show running system information|MAC configuration|MAC forwarding table|dynamic entry type", sh_mac, 0 },
    { EXEC, 0, "show version", "Show running system information|System hardware and software status", sh_version, 0 },
    { EXEC, 0, "show history", "Show running system information|Display the session command history", sh_history, 0 },
    { EXEC, 0, "show cdp neighbors", "Show running system information|CDP information|CDP neighbor entries", sh_cdp, 0 },
    { EXEC, 0, "show cdp neighbors detail", "Show running system information|CDP information|CDP neighbor entries|Show detailed information", sh_cdp, 0 },
    { EXEC, 0, "show clock", "Show running system information|Display the system clock", sh_clock_tz, 0 },
    { EXEC, 0, "show logging", "Show running system information|Show the contents of logging buffers", sh_logging, 0 },
    { PRIV, 0, "show monitor capture", "Show running system information|Monitoring information|Packet capture", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD", "Show running system information|Monitoring information|Packet capture|Name of the capture point", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer brief", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents|A line a packet", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer detailed", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents|Every field of every packet", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer display-filter LINE", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents|Wireshark display filter|A filter, in quotes (\"icmp\", \"ip.addr==10.1.1.1 && tcp\")", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer brief display-filter LINE", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents|A line a packet|Wireshark display filter|A filter, in quotes (\"icmp\", \"ip.addr==10.1.1.1 && tcp\")", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer detailed display-filter LINE", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents|Every field of every packet|Wireshark display filter|A filter, in quotes (\"icmp\", \"ip.addr==10.1.1.1 && tcp\")", sh_moncap, 0 },
    { PRIV, 0, "show monitor capture WORD buffer dump", "Show running system information|Monitoring information|Packet capture|Name of the capture point|Buffer contents|The bytes, in hex", sh_moncap, 0 },
    { PRIV, 0, "monitor capture WORD interface IF both", "Monitoring|Packet capture|Name of the capture point|Capture on an interface|Interface|Both directions", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD interface IF in", "Monitoring|Packet capture|Name of the capture point|Capture on an interface|Interface|Inbound", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD interface IF out", "Monitoring|Packet capture|Name of the capture point|Capture on an interface|Interface|Outbound", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD match any", "Monitoring|Packet capture|Name of the capture point|What to capture|All packets", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD match ipv4 any any", "Monitoring|Packet capture|Name of the capture point|What to capture|IPv4 packets|Any source|Any destination", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD start", "Monitoring|Packet capture|Name of the capture point|Start capturing", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD stop", "Monitoring|Packet capture|Name of the capture point|Stop capturing", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD clear", "Monitoring|Packet capture|Name of the capture point|Empty the buffer", c_moncap, 0 },
    { PRIV, 0, "monitor capture WORD export WORD", "Monitoring|Packet capture|Name of the capture point|Save the buffer as a pcap file|flash:NAME.pcap", c_moncap, 0 },
    { PRIV, 0, "no monitor capture WORD", "Negate a command or set its defaults|Monitoring|Packet capture|Name of the capture point", c_moncap_no, 0 },
    { EXEC, 0, "show ntp associations", "Show running system information|Network time protocol|NTP associations", sh_ntp_assoc, 0 },
    { EXEC, 0, "show ntp status", "Show running system information|Network time protocol|NTP status", sh_ntp_status, 0 },
    { EXEC, 0, "show snmp", "Show running system information|snmp statistics", sh_snmp, 0 },
    { EXEC, 0, "show snmp community", "Show running system information|snmp statistics|show snmp communities", sh_snmp, 0 },
    { EXEC, 0, "show snmp location", "Show running system information|snmp statistics|show snmp location", sh_snmp, 0 },
    { EXEC, 0, "show snmp contact", "Show running system information|snmp statistics|show snmp contact", sh_snmp, 0 },
    { EXEC, 0, "show hosts", "Show running system information|IP domain-name, lookup style, nameservers, and host table", sh_hosts, 0 },
    { EXEC, 0, "show lldp", "Show running system information|LLDP information", sh_lldp, 0 },
    { EXEC, 0, "show lldp neighbors", "Show running system information|LLDP information|LLDP neighbor entries", sh_lldp, 0 },
    { EXEC, 0, "show lldp neighbors detail", "Show running system information|LLDP information|LLDP neighbor entries|Show detailed information", sh_lldp, 0 },
    { EXEC, 0, "show login", "Show running system information|Display Secure Login Configurations and State", sh_login, 0 },
    { EXEC, RTR, "show standby", "Show running system information|HSRP information", sh_standby, 0 },
    { EXEC, RTR, "show standby brief", "Show running system information|HSRP information|Brief output", sh_standby, 0 },
    { EXEC, RTR, "show vrrp", "Show running system information|VRRP information", sh_vrrp, 0 },
    { EXEC, RTR, "show ipv6 route ospf", "Show running system information|IPv6 information|Show IPv6 route table entries|OSPF routes", sh_v6_route, 0 },
    { EXEC, RTR, "show ipv6 ospf", "Show running system information|IPv6 information|OSPF information", sh_v6_ospf, 0 },
    { EXEC, RTR, "show ipv6 ospf neighbor", "Show running system information|IPv6 information|OSPF information|Neighbor list", sh_v6_ospf_nbr, 0 },
    { EXEC, RTR, "show ipv6 ospf interface", "Show running system information|IPv6 information|OSPF information|Interface information", sh_v6_ospf_if, 0 },
    { EXEC, RTR, "show ipv6 ospf interface brief", "Show running system information|IPv6 information|OSPF information|Interface information|Brief summary of OSPF interface", sh_v6_ospf_if, 0 },
    { EXEC, RTR, "show ipv6 ospf interface IF", "Show running system information|IPv6 information|OSPF information|Interface information|", sh_v6_ospf_if, 0 },
    { PRIV, RTR, "clear ipv6 ospf process", "Reset functions|IPv6 information|OSPF information|Reset OSPF process", c_clear_v6_ospf, 0 },
    { CONF, RTR, "ipv6 router ospf <1-65535>", "IPv6 configuration subcommands|Enable an IPV6 routing process|Open Shortest Path First (OSPF)|Process ID", c_v6_router_ospf, F_NO },
    { RTR6, 0, "router-id A.B.C.D", "router-id for this OSPF process|OSPF router-id in IP address format", c_v6_router_id, F_NO },
    { RTR6, 0, "router-id", "", c_v6_router_id, F_ONLY_NO | F_HIDDEN },
    { RTR6, 0, "passive-interface IF", "Suppress routing updates on an interface|", c_v6_passive, F_NO },
    { RTR6, 0, "passive-interface default", "Suppress routing updates on an interface|Suppress routing updates on all interfaces", c_v6_passive, F_NO },
    { RTR6, 0, "exit", "Exit from routing protocol configuration mode", c_exit, 0 },
    { CONF, SWI, "ipv6 nd raguard policy WORD", "IPv6 configuration commands|IPv6 interface Neighbor Discovery subcommands|RA_Guard Configuration Commands|Configure a policy|Policy name (\"default\" reserved for the default policy)", c_ragp, F_NO },
    { RAG, 0, "device-role host", "Sets the role of the device attached to the port|Attached device is a host", c_ragp_role, F_NO },
    { RAG, 0, "device-role router", "Sets the role of the device attached to the port|Attached device is a router", c_ragp_role, F_NO },
    { RAG, 0, "device-role", "", c_ragp_role, F_ONLY_NO | F_HIDDEN },
    { RAG, 0, "exit", "Exit from RA guard policy configuration mode", c_exit, 0 },
    { IFS, SWI, "ipv6 nd raguard attach-policy", "IPv6 interface subcommands|IPv6 interface Neighbor Discovery subcommands|RA_Guard Configuration Commands|Apply a policy to feature", c_raguard_if, F_NO },
    { IFS, SWI, "ipv6 nd raguard attach-policy WORD", "IPv6 interface subcommands|IPv6 interface Neighbor Discovery subcommands|RA_Guard Configuration Commands|Apply a policy to feature|policy name for the feature", c_raguard_if, F_NO },
    { IF1, RTR, "ipv6 nd router-preference WORD", "IPv6 interface subcommands|IPv6 interface Neighbor Discovery subcommands|Set default router preference value|High, Medium or Low", c_ra_pref, F_NO },
    { IF1, RTR, "ipv6 nd router-preference", "", c_ra_pref, F_ONLY_NO | F_HIDDEN },
    { EXEC, SWI, "show ipv6 nd raguard policy", "Show running system information|IPv6 information|IPv6 Neighbor Discovery|RA guard|Policies", sh_raguard, 0 },
    { EXEC, SWI, "show ipv6 nd raguard policy WORD", "Show running system information|IPv6 information|IPv6 Neighbor Discovery|RA guard|Policies|policy name", sh_raguard, 0 },
    { IFS, RTR, "ipv6 ospf <1-65535> area <0-4294967295>", "IPv6 interface subcommands|OSPF interface commands|Process ID|Set the OSPF area ID|OSPF area ID as a decimal value", c_v6_ospf_if, F_NO },
    { IFS, RTR, "ipv6 ospf cost <1-65535>", "IPv6 interface subcommands|OSPF interface commands|Interface cost|Cost", c_v6_ospf_if, F_NO },
    { IFS, RTR, "ipv6 ospf priority <0-255>", "IPv6 interface subcommands|OSPF interface commands|Router priority|Priority", c_v6_ospf_if, F_NO },
    { EXEC, RTR, "show vrrp brief", "Show running system information|VRRP information|Brief output", sh_vrrp, 0 },
    { EXEC, SWI, "show ip dhcp snooping", "Show running system information|IP information|Show items in the DHCP database|DHCP snooping", sh_snoop, 0 },
    { EXEC, SWI, "show ip dhcp snooping binding", "Show running system information|IP information|Show items in the DHCP database|DHCP snooping|DHCP snooping binding table", sh_snoop, 0 },
    { EXEC, SWI, "show ip arp inspection", "Show running system information|IP information|ARP|Show ARP Inspection", sh_dai, 0 },
    { EXEC, RTR, "show flash:", "Show running system information|display information about flash: file system", sh_flash, 0 },
    { EXEC, SWI, "show flash:", "Show running system information|display information about flash: file system", sh_flash, 0 },

    /* global configuration */
    { CONF, 0, "hostname WORD", "Set system's network name|This system's network name", c_hostname, 0 },
    { CONF, 0, "hostname", "Set system's network name", c_no_hostname, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "interface IFNEW", "Select an interface to configure|", c_interface, F_NO },
    { CONF, 0, "interface range IFRANGE", "Select an interface to configure|interface range command|", c_if_range, 0 },
    { CONF, SWI, "vlan <1-4094>", "Vlan commands|ISL VLAN IDs 1-1005", c_vlan, F_NO },
    { CONF, RTR, "ip route A.B.C.D A.B.C.D A.B.C.D", "Global IP configuration subcommands|Establish static routes|Destination prefix|Destination prefix mask|Forwarding router's address", c_route_nh, F_NO },
    { CONF, RTR, "ip route A.B.C.D A.B.C.D A.B.C.D <1-255>", "Global IP configuration subcommands|Establish static routes|Destination prefix|Destination prefix mask|Forwarding router's address|Distance metric for this route", c_route_nh, F_NO },
    { CONF, RTR, "ip route A.B.C.D A.B.C.D IF", "Global IP configuration subcommands|Establish static routes|Destination prefix|Destination prefix mask|", c_route_if, F_NO },
    { CONF, RTR, "ip route A.B.C.D A.B.C.D IF A.B.C.D", "Global IP configuration subcommands|Establish static routes|Destination prefix|Destination prefix mask||Forwarding router's address", c_route_if, F_NO },
    { CONF, RTR, "ip route A.B.C.D A.B.C.D", "Global IP configuration subcommands|Establish static routes|Destination prefix|Destination prefix mask", c_route_no, F_ONLY_NO },
    { CONF, SWI, "ip default-gateway A.B.C.D", "Global IP configuration subcommands|Specify default gateway (if not routing IP)|IP address of default gateway", c_default_gw, F_NO },
    { CONF, SWI, "ip default-gateway", "Global IP configuration subcommands|Specify default gateway (if not routing IP)", c_default_gw, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "username WORD secret LINE", "Establish User Name Authentication|User name|Specify the secret for the user|The UNENCRYPTED (cleartext) user secret", c_username, F_NO },
    { CONF, 0, "username WORD secret <0-9> WORD", "Establish User Name Authentication|User name|Specify the secret for the user|Encryption type|The secret", c_username, F_HIDDEN },
    { CONF, 0, "username WORD password LINE", "Establish User Name Authentication|User name|Specify the password for the user|The UNENCRYPTED (cleartext) user password", c_username, F_NO },
    { CONF, 0, "username WORD password <0-7> WORD", "Establish User Name Authentication|User name|Specify the password for the user|Encryption type|The password", c_username, F_HIDDEN },
    { CONF, 0, "username WORD privilege <0-15> secret LINE", "Establish User Name Authentication|User name|Set user privilege level|User privilege level|Specify the secret for the user|The UNENCRYPTED (cleartext) user secret", c_username, F_NO },
    { CONF, 0, "username WORD privilege <0-15> password LINE", "Establish User Name Authentication|User name|Set user privilege level|User privilege level|Specify the password for the user|The UNENCRYPTED (cleartext) user password", c_username, F_NO },
    { CONF, 0, "username WORD", "Establish User Name Authentication|User name", c_username, F_NO | F_HIDDEN },
    { CONF, 0, "crypto key generate rsa", "Encryption module|Auth, Encryption and Integrity Algorithms|Generate new keys|Generate RSA keys", c_crypto_key, 0 },
    { CONF, 0, "crypto key generate rsa general-keys", "Encryption module|Auth, Encryption and Integrity Algorithms|Generate new keys|Generate RSA keys|Generate a general purpose RSA key pair for signing and encryption", c_crypto_key, 0 },
    { CONF, 0, "crypto key generate rsa general-keys modulus <360-4096>", "Encryption module|Auth, Encryption and Integrity Algorithms|Generate new keys|Generate RSA keys|Generate a general purpose RSA key pair for signing and encryption|Provide number of modulus bits on the command line|size of the key modulus [360-4096]", c_crypto_key, 0 },
    { CONF, 0, "crypto key generate rsa modulus <360-4096>", "Encryption module|Auth, Encryption and Integrity Algorithms|Generate new keys|Generate RSA keys|Provide number of modulus bits on the command line|size of the key modulus [360-4096]", c_crypto_key, 0 },
    { CONF, 0, "crypto key zeroize rsa", "Encryption module|Auth, Encryption and Integrity Algorithms|Remove keys|Remove RSA keys", c_crypto_key, 0 },
    { CONF, 0, "ip ssh version <1-2>", "Global IP configuration subcommands|Configure ssh options|Specify protocol version supported|Protocol version", c_ssh_version, F_NO },
    { CONF, 0, "ip domain-lookup", "Global IP configuration subcommands|Enable IP Domain Name System hostname translation", c_domain_lookup, F_NO },
    { CONF, 0, "ip domain lookup", "Global IP configuration subcommands|IP DNS Resolver|Enable IP Domain Name System hostname translation", c_domain_lookup, F_NO },
    { CONF, 0, "ip domain-name WORD", "Global IP configuration subcommands|Define the default domain name|Default domain name", c_domain_name, F_NO },
    { CONF, 0, "ip domain name WORD", "Global IP configuration subcommands|IP DNS Resolver|Define the default domain name|Default domain name", c_domain_name, F_NO },
    { CONF, 0, "enable secret WORD", "Modify enable password parameters|Assign the privileged level secret (MAX of 25 characters)|The UNENCRYPTED (cleartext) 'enable' secret", c_enable_secret, F_NO },
    { CONF, 0, "enable secret 0 WORD", "Modify enable password parameters|Assign the privileged level secret (MAX of 25 characters)|Specifies an UNENCRYPTED password will follow|The UNENCRYPTED (cleartext) 'enable' secret", c_enable_secret, 0 },
    { CONF, 0, "enable secret 5 WORD", "Modify enable password parameters|Assign the privileged level secret (MAX of 25 characters)|Specifies a MD5 HASHED secret will follow|The MD5 HASHED 'enable' secret string", c_enable_secret, 0 },
    { CONF, 0, "enable secret", "Modify enable password parameters|Assign the privileged level secret (MAX of 25 characters)", c_enable_secret, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "enable password WORD", "Modify enable password parameters|Assign the privileged level password (MAX of 25 characters)|The UNENCRYPTED (cleartext) 'enable' password", c_enable_password, F_NO },
    { CONF, 0, "enable password 7 WORD", "Modify enable password parameters|Assign the privileged level password (MAX of 25 characters)|Specifies a HIDDEN password will follow|The HIDDEN 'enable' password string", c_enable_password, 0 },
    { CONF, 0, "enable password", "Modify enable password parameters|Assign the privileged level password (MAX of 25 characters)", c_enable_password, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "service password-encryption", "Modify use of network based services|Encrypt system passwords", c_pw_encryption, F_NO },
    { CONF, 0, "banner motd LINE", "Define a login banner|Set Message of the Day banner|c  banner-text c, where 'c' is a delimiting character", c_banner, 0 },
    { CONF, 0, "banner motd", "Define a login banner|Set Message of the Day banner", c_banner, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "line console <0-0>", "Configure a terminal line|Primary terminal line|First Line number", c_line, 0 },
    { CONF, 0, "line vty <0-15>", "Configure a terminal line|Virtual terminal|First Line number", c_line, 0 },
    { CONF, 0, "line vty <0-15> <1-15>", "Configure a terminal line|Virtual terminal|First Line number|Last Line number", c_line, 0 },
    { CONF, 0, "logging host A.B.C.D", "Modify message logging facilities|Set syslog server IP address and parameters|IP address of the syslog server", c_logging, F_NO },
    { CONF, 0, "logging A.B.C.D", "Modify message logging facilities|IP address of the logging host", c_logging, F_NO },
    { CONF, 0, "logging buffered", "Modify message logging facilities|Set buffered logging parameters", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647>", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size", c_logging, F_NO },
    { CONF, 0, "logging console", "Modify message logging facilities|Set console logging parameters", c_logging, F_NO },
    { CONF, 0, "logging trap", "Modify message logging facilities|Set syslog server logging level", c_logging, F_NO },
    { CONF, 0, "logging trap emergencies", "Modify message logging facilities|Set syslog server logging level|System is unusable                (severity=0)", c_logging, F_NO },
    { CONF, 0, "logging console emergencies", "Modify message logging facilities|Set console logging parameters|System is unusable                (severity=0)", c_logging, F_NO },
    { CONF, 0, "logging buffered emergencies", "Modify message logging facilities|Set buffered logging parameters|System is unusable                (severity=0)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> emergencies", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|System is unusable                (severity=0)", c_logging, F_NO },
    { CONF, 0, "logging trap alerts", "Modify message logging facilities|Set syslog server logging level|Immediate action needed           (severity=1)", c_logging, F_NO },
    { CONF, 0, "logging console alerts", "Modify message logging facilities|Set console logging parameters|Immediate action needed           (severity=1)", c_logging, F_NO },
    { CONF, 0, "logging buffered alerts", "Modify message logging facilities|Set buffered logging parameters|Immediate action needed           (severity=1)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> alerts", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Immediate action needed           (severity=1)", c_logging, F_NO },
    { CONF, 0, "logging trap critical", "Modify message logging facilities|Set syslog server logging level|Critical conditions               (severity=2)", c_logging, F_NO },
    { CONF, 0, "logging console critical", "Modify message logging facilities|Set console logging parameters|Critical conditions               (severity=2)", c_logging, F_NO },
    { CONF, 0, "logging buffered critical", "Modify message logging facilities|Set buffered logging parameters|Critical conditions               (severity=2)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> critical", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Critical conditions               (severity=2)", c_logging, F_NO },
    { CONF, 0, "logging trap errors", "Modify message logging facilities|Set syslog server logging level|Error conditions                  (severity=3)", c_logging, F_NO },
    { CONF, 0, "logging console errors", "Modify message logging facilities|Set console logging parameters|Error conditions                  (severity=3)", c_logging, F_NO },
    { CONF, 0, "logging buffered errors", "Modify message logging facilities|Set buffered logging parameters|Error conditions                  (severity=3)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> errors", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Error conditions                  (severity=3)", c_logging, F_NO },
    { CONF, 0, "logging trap warnings", "Modify message logging facilities|Set syslog server logging level|Warning conditions                (severity=4)", c_logging, F_NO },
    { CONF, 0, "logging console warnings", "Modify message logging facilities|Set console logging parameters|Warning conditions                (severity=4)", c_logging, F_NO },
    { CONF, 0, "logging buffered warnings", "Modify message logging facilities|Set buffered logging parameters|Warning conditions                (severity=4)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> warnings", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Warning conditions                (severity=4)", c_logging, F_NO },
    { CONF, 0, "logging trap notifications", "Modify message logging facilities|Set syslog server logging level|Normal but significant conditions (severity=5)", c_logging, F_NO },
    { CONF, 0, "logging console notifications", "Modify message logging facilities|Set console logging parameters|Normal but significant conditions (severity=5)", c_logging, F_NO },
    { CONF, 0, "logging buffered notifications", "Modify message logging facilities|Set buffered logging parameters|Normal but significant conditions (severity=5)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> notifications", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Normal but significant conditions (severity=5)", c_logging, F_NO },
    { CONF, 0, "logging trap informational", "Modify message logging facilities|Set syslog server logging level|Informational messages            (severity=6)", c_logging, F_NO },
    { CONF, 0, "logging console informational", "Modify message logging facilities|Set console logging parameters|Informational messages            (severity=6)", c_logging, F_NO },
    { CONF, 0, "logging buffered informational", "Modify message logging facilities|Set buffered logging parameters|Informational messages            (severity=6)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> informational", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Informational messages            (severity=6)", c_logging, F_NO },
    { CONF, 0, "logging trap debugging", "Modify message logging facilities|Set syslog server logging level|Debugging messages                (severity=7)", c_logging, F_NO },
    { CONF, 0, "logging console debugging", "Modify message logging facilities|Set console logging parameters|Debugging messages                (severity=7)", c_logging, F_NO },
    { CONF, 0, "logging buffered debugging", "Modify message logging facilities|Set buffered logging parameters|Debugging messages                (severity=7)", c_logging, F_NO },
    { CONF, 0, "logging buffered <4096-2147483647> debugging", "Modify message logging facilities|Set buffered logging parameters|Logging buffer size|Debugging messages                (severity=7)", c_logging, F_NO },
    { CONF, 0, "logging trap <0-7>", "Modify message logging facilities|Set syslog server logging level|Logging severity level", c_logging, F_NO },
    { CONF, 0, "logging console <0-7>", "Modify message logging facilities|Set console logging parameters|Logging severity level", c_logging, F_NO },
    { CONF, 0, "ntp master", "Configure NTP|Act as NTP master clock", c_ntp, F_NO },
    { CONF, 0, "ntp master <1-15>", "Configure NTP|Act as NTP master clock|Stratum number", c_ntp, F_NO },
    { CONF, 0, "ntp server A.B.C.D", "Configure NTP|Configure NTP server|IP address of peer", c_ntp, F_NO },
    { CONF, 0, "clock timezone WORD WORD", "Configure time-of-day clock|Configure time zone|name of time zone|Hours offset from UTC", c_clock_tz, F_NO },
    { CONF, 0, "clock timezone WORD WORD <0-59>", "Configure time-of-day clock|Configure time zone|name of time zone|Hours offset from UTC|Minutes offset from UTC", c_clock_tz, F_NO },
    { CONF, 0, "clock timezone", "Configure time-of-day clock|Configure time zone", c_clock_tz, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "snmp-server community WORD RO", "Modify SNMP engine parameters|Enable SNMP; set community string and access privs|SNMP community string|Read-only access with this community string", c_snmp, F_NO },
    { CONF, 0, "snmp-server community WORD RW", "Modify SNMP engine parameters|Enable SNMP; set community string and access privs|SNMP community string|Read-write access with this community string", c_snmp, F_NO },
    { CONF, 0, "snmp-server community WORD RO WORD", "Modify SNMP engine parameters|Enable SNMP; set community string and access privs|SNMP community string|Read-only access with this community string|Std IP accesslist allowing access with this community string", c_snmp, F_NO },
    { CONF, 0, "snmp-server community WORD RW WORD", "Modify SNMP engine parameters|Enable SNMP; set community string and access privs|SNMP community string|Read-write access with this community string|Std IP accesslist allowing access with this community string", c_snmp, F_NO },
    { CONF, 0, "snmp-server community WORD", "Modify SNMP engine parameters|Enable SNMP; set community string and access privs|SNMP community string", c_snmp, F_NO },
    { CONF, 0, "snmp-server location LINE", "Modify SNMP engine parameters|Text for mib object sysLocation|The physical location of this node", c_snmp, F_NO },
    { CONF, 0, "snmp-server contact LINE", "Modify SNMP engine parameters|Text for mib object sysContact|identification of the contact person for this managed node", c_snmp, F_NO },
    { CONF, 0, "snmp-server host A.B.C.D version 2c WORD", "Modify SNMP engine parameters|Specify hosts to receive SNMP notifications|IP address of SNMP notification host|SNMP version to use for notification messages|Use the SNMPv2c security model|SNMPv1/v2c community string or SNMPv3 user name", c_snmp, F_NO },
    { CONF, 0, "snmp-server host A.B.C.D WORD", "Modify SNMP engine parameters|Specify hosts to receive SNMP notifications|IP address of SNMP notification host|SNMPv1/v2c community string or SNMPv3 user name", c_snmp, F_NO },
    { CONF, 0, "snmp-server enable traps", "Modify SNMP engine parameters|Enable SNMP Traps or Informs|Enable SNMP Traps", c_snmp, F_NO },
    { CONF, 0, "ip name-server A.B.C.D", "Global IP configuration subcommands|Specify address of name server to use|Domain server IP address (maximum of 6)", c_name_server, F_NO },
    { CONF, 0, "ip name-server A.B.C.D A.B.C.D", "Global IP configuration subcommands|Specify address of name server to use|Domain server IP address (maximum of 6)|Domain server IP address (maximum of 6)", c_name_server, F_NO },
    { CONF, 0, "ip name-server", "Global IP configuration subcommands|Specify address of name server to use", c_name_server, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "ip host WORD A.B.C.D", "Global IP configuration subcommands|Add an entry to the ip hostname table|Name of host|Host IP address", c_ip_host, F_NO },
    { CONF, 0, "ip host WORD", "Global IP configuration subcommands|Add an entry to the ip hostname table|Name of host", c_ip_host, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "lldp run", "LLDP configuration|Enable LLDP", c_lldp, F_NO },
    { CONF, 0, "security passwords min-length <0-16>", "Infra Security CLIs|Password security configuration|Minimum length of passwords|Minimum length of all user/enable passwords", c_pw_min, F_NO },
    { CONF, 0, "security passwords min-length", "Infra Security CLIs|Password security configuration|Minimum length of passwords", c_pw_min, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "login block-for <1-65535> attempts <1-65535> within <1-65535>", "Enable secure login checking|Set quiet-mode active time period|Quiet-mode time period in seconds|Set max number of fail attempts|Max number of fail attempts|Watch period for repeated login failures|Watch period in seconds", c_block_for, F_NO },
    { CONF, 0, "login block-for", "Enable secure login checking|Set quiet-mode active time period", c_block_for, F_ONLY_NO | F_HIDDEN },
    { CONF, SWI, "ip dhcp snooping", "Global IP configuration subcommands|Dynamic Host Configuration Protocol|DHCP Snooping", c_snoop, F_NO },
    { CONF, SWI, "ip dhcp snooping vlan WORD", "Global IP configuration subcommands|Dynamic Host Configuration Protocol|DHCP Snooping|DHCP Snooping vlan|DHCP Snooping vlan first number or vlan range,example: 1,3-5,7,9-11", c_snoop, F_NO },
    { CONF, SWI, "ip dhcp snooping information option", "Global IP configuration subcommands|Dynamic Host Configuration Protocol|DHCP Snooping|DHCP Snooping information|DHCP Snooping information option", c_snoop, F_NO },
    { CONF, SWI, "ip arp inspection vlan WORD", "Global IP configuration subcommands|Arp|Arp Inspection configuration|Enable/Disable ARP Inspection on vlans|vlan range, example: 1,3-5,7,9-11", c_dai, F_NO },
    { CONF, 0, "cdp run", "Global CDP configuration subcommands|", c_cdp, F_NO },
    /* what show running-config prints and copy start run reads back */
    { CONF, 0, "version WORD", "", c_ignore, F_HIDDEN },
    { CONF, 0, "service LINE", "", c_ignore, F_HIDDEN | F_NO },
    { CONF, 0, "boot-start-marker", "", c_ignore, F_HIDDEN },
    { CONF, 0, "boot-end-marker", "", c_ignore, F_HIDDEN },
    { CONF, 0, "aaa new-model", "Authentication, Authorization and Accounting.|Enable NEW access control commands and functions.(Disables OLD commands.)", c_aaa_new, F_NO },
    { CONF, 0, "aaa session-id common", "", c_ignore, F_HIDDEN | F_NO },
    { CONF, 0, "aaa authentication login WORD LINE", "Authentication, Authorization and Accounting.|Authentication configurations parameters.|Set authentication lists for logins.|Named authentication list (default: the default list)|group tacacs+, group radius, group NAME, local, none", c_aaa_authen, F_NO },
    { CONF, 0, "aaa authentication login WORD", "", c_aaa_authen, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "aaa authorization exec default LINE", "Authentication, Authorization and Accounting.|Authorization configurations parameters.|For starting an exec (shell).|The default authorization list.|group tacacs+, group radius, group NAME, local, none", c_aaa_author, F_NO },
    { CONF, 0, "aaa authorization exec default", "", c_aaa_author, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "aaa accounting LINE", "Authentication, Authorization and Accounting.|Accounting configurations parameters.|exec|commands LEVEL ... start-stop group tacacs+", c_aaa_acct, F_NO },
    { CONF, 0, "aaa accounting", "", c_aaa_acct, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "tacacs server WORD", "TACACS+ server configuration|Server configuration|Name for the tacacs server configuration", c_aaa_server, F_NO },
    { CONF, 0, "radius server WORD", "RADIUS server configuration|Server configuration|Name for the radius server configuration", c_aaa_server, F_NO },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "address ipv4 A.B.C.D", "Address configuration|IPv4 address|IPv4 address of the server", c_aaa_srv_addr, F_NO },
    { MODE(M_RADSRV), 0, "address ipv4 A.B.C.D auth-port <0-65535> acct-port <0-65535>", "Address configuration|IPv4 address|IPv4 address of the server|UDP port for RADIUS authentication server (default is 1812)|Port number|UDP port for RADIUS accounting server (default is 1813)|Port number", c_aaa_srv_addr, F_NO },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "address", "", c_aaa_srv_addr, F_ONLY_NO | F_HIDDEN },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "key WORD", "Per-server encryption key|The UNENCRYPTED (cleartext) server key", c_aaa_srv_key, F_NO },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "key 0 WORD", "Per-server encryption key|Specifies an UNENCRYPTED key will follow|The UNENCRYPTED (cleartext) server key", c_aaa_srv_key, F_NO },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "key 7 WORD", "Per-server encryption key|Specifies HIDDEN key will follow|The HIDDEN server key", c_aaa_srv_key, F_NO },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "key", "", c_aaa_srv_key, F_ONLY_NO | F_HIDDEN },
    { MODE(M_TACSRV) | MODE(M_RADSRV), 0, "exit", "Exit from server configuration mode", c_exit, 0 },
    { CONF, 0, "tacacs-server host A.B.C.D", "Modify TACACS query parameters|Specify a TACACS server|IP address of TACACS server", c_aaa_legacy_host, F_NO },
    { CONF, 0, "tacacs-server host A.B.C.D key WORD", "Modify TACACS query parameters|Specify a TACACS server|IP address of TACACS server|per-server encryption key (overrides default)|The UNENCRYPTED (cleartext) server key", c_aaa_legacy_host, F_NO },
    { CONF, 0, "tacacs-server key WORD", "Modify TACACS query parameters|Set TACACS+ encryption key.|The UNENCRYPTED (cleartext) server key", c_aaa_legacy_key, F_NO },
    { CONF, 0, "tacacs-server key", "", c_aaa_legacy_key, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "radius-server host A.B.C.D", "Modify RADIUS query parameters|Specify a RADIUS server|IP address of RADIUS server", c_aaa_legacy_host, F_NO },
    { CONF, 0, "radius-server host A.B.C.D key WORD", "Modify RADIUS query parameters|Specify a RADIUS server|IP address of RADIUS server|per-server encryption key (overrides default)|The UNENCRYPTED (cleartext) server key", c_aaa_legacy_host, F_NO },
    { CONF, 0, "radius-server host A.B.C.D auth-port <0-65535> acct-port <0-65535> key WORD", "Modify RADIUS query parameters|Specify a RADIUS server|IP address of RADIUS server|UDP port for RADIUS authentication server (default is 1645)|Port number|UDP port for RADIUS accounting server (default is 1646)|Port number|per-server encryption key (overrides default)|The UNENCRYPTED (cleartext) server key", c_aaa_legacy_host, F_NO },
    { CONF, 0, "radius-server key WORD", "Modify RADIUS query parameters|Encryption key shared with the radius servers|The UNENCRYPTED (cleartext) shared key", c_aaa_legacy_key, F_NO },
    { CONF, 0, "radius-server key", "", c_aaa_legacy_key, F_ONLY_NO | F_HIDDEN },
    { MODE(M_LINE), 0, "login authentication WORD", "Enable password checking|Authentication parameters.|Use an authentication list with this name (default: the default list)", c_login_authen, F_NO },
    { MODE(M_LINE), 0, "login authentication", "", c_login_authen, F_ONLY_NO | F_HIDDEN },
    { PRIV, 0, "test aaa group WORD WORD WORD", "Test subsystems|AAA subsystem|AAA server group|tacacs+, radius, or a server's name|User name|Password", c_test_aaa, 0 },
    { PRIV, 0, "test aaa group WORD WORD WORD legacy", "Test subsystems|AAA subsystem|AAA server group|tacacs+, radius, or a server's name|User name|Password|Test the legacy way", c_test_aaa, 0 },
    { PRIV, 0, "test aaa group WORD WORD WORD new-code", "Test subsystems|AAA subsystem|AAA server group|tacacs+, radius, or a server's name|User name|Password|Code path for new AAA", c_test_aaa, 0 },
    { EXEC, 0, "show aaa servers", "Show running system information|Show AAA values|All AAA servers as seen by the AAA Server MIB", sh_aaa_servers, 0 },
    { CONF, 0, "ip cef", "", c_ignore, F_HIDDEN | F_NO },
    { CONF, 0, "ipv6 cef", "", c_ignore, F_HIDDEN | F_NO },
    { CONF, RTR, "ipv6 unicast-routing", "Global IPv6 configuration commands|Enable unicast routing", c_v6_routing, F_NO },
    { CONF, RTR, "ipv6 route X:X:X:X::X/<0-128> X:X:X:X::X", "Global IPv6 configuration commands|Configure static routes|IPv6 prefix|IPv6 address of next-hop", c_v6_route, F_NO },
    { CONF, RTR, "ipv6 route X:X:X:X::X/<0-128> X:X:X:X::X <1-254>", "Global IPv6 configuration commands|Configure static routes|IPv6 prefix|IPv6 address of next-hop|Administrative distance", c_v6_route, F_NO },
    { CONF, RTR, "ipv6 route X:X:X:X::X/<0-128> IF", "Global IPv6 configuration commands|Configure static routes|IPv6 prefix|", c_v6_route, F_NO },
    { CONF, RTR, "ipv6 route X:X:X:X::X/<0-128> IF <1-254>", "Global IPv6 configuration commands|Configure static routes|IPv6 prefix||Administrative distance", c_v6_route, F_NO },
    { CONF, RTR, "ipv6 route X:X:X:X::X/<0-128> IF X:X:X:X::X", "Global IPv6 configuration commands|Configure static routes|IPv6 prefix||IPv6 address of next-hop", c_v6_route, F_NO },
    { CONF, RTR, "ipv6 route X:X:X:X::X/<0-128> IF X:X:X:X::X <1-254>", "Global IPv6 configuration commands|Configure static routes|IPv6 prefix||IPv6 address of next-hop|Administrative distance", c_v6_route, F_NO },
    { CONF, 0, "ip forward-protocol nd", "", c_ignore, F_HIDDEN },
    { CONF, 0, "ip http LINE", "", c_ignore, F_HIDDEN | F_NO },
    { CONF, 0, "control-plane", "", c_ignore, F_HIDDEN },
    { CONF, 0, "scheduler LINE", "", c_ignore, F_HIDDEN },
    { CONF, 0, "system LINE", "", c_ignore, F_HIDDEN },
    { CONF, 0, "vlan internal LINE", "", c_ignore, F_HIDDEN },
    { CONF, 0, "line aux <0-0>", "", c_ignore, F_HIDDEN },

    /* every configuration mode */
    { CFGS, 0, "end", "Exit from configure mode", c_end, 0 },
    { CONF, 0, "exit", "Exit from configure mode", c_exit, 0 },
    { IFS, 0, "exit", "Exit from interface configuration mode", c_exit, 0 },
    { MODE(M_LINE), 0, "exit", "Exit from line configuration mode", c_exit, 0 },
    { MODE(M_VLAN), 0, "exit", "Apply changes, bump revision number, and exit mode", c_exit, 0 },
    { RTRM, 0, "exit", "Exit from routing protocol configuration mode", c_exit, 0 },


    /* access lists */
    { CONF, 0, "access-list <1-99> permit LINE", "Add an access list entry|IP standard access list|Specify packets to forward|", c_access_list, F_NO },
    { CONF, 0, "access-list <1-99> deny LINE", "Add an access list entry|IP standard access list|Specify packets to reject|", c_access_list, F_NO },
    { CONF, 0, "access-list <1-99> remark LINE", "Add an access list entry|IP standard access list|Access list entry comment|Comment up to 100 characters", c_access_list, F_NO },
    { CONF, 0, "access-list <100-199> permit LINE", "Add an access list entry|IP extended access list|Specify packets to forward|", c_access_list, F_NO },
    { CONF, 0, "access-list <100-199> deny LINE", "Add an access list entry|IP extended access list|Specify packets to reject|", c_access_list, F_NO },
    { CONF, 0, "access-list <100-199> remark LINE", "Add an access list entry|IP extended access list|Access list entry comment|Comment up to 100 characters", c_access_list, F_NO },
    { CONF, 0, "access-list <1-199>", "Add an access list entry|", c_access_list, F_ONLY_NO | F_HIDDEN },
    { CONF, 0, "ip access-list standard WORD", "Global IP configuration subcommands|Named access list|Standard Access List|Access-list name", c_ip_access_list, F_NO },
    { CONF, 0, "ip access-list extended WORD", "Global IP configuration subcommands|Named access list|Extended Access List|name", c_ip_access_list, F_NO },
    { MODE(M_ACL_STD) | MODE(M_ACL_EXT), 0, "permit LINE", "Specify packets to forward|", c_acl_entry, F_NO },
    { MODE(M_ACL_STD) | MODE(M_ACL_EXT), 0, "deny LINE", "Specify packets to reject|", c_acl_entry, F_NO },
    { MODE(M_ACL_STD) | MODE(M_ACL_EXT), 0, "remark LINE", "Access list entry comment|Comment up to 100 characters", c_acl_entry, F_NO },
    { MODE(M_ACL_STD) | MODE(M_ACL_EXT), 0, "<1-2147483647> LINE", "Sequence Number|", c_acl_entry, 0 },
    { MODE(M_ACL_STD) | MODE(M_ACL_EXT), 0, "<1-2147483647>", "Sequence Number", c_acl_entry, F_ONLY_NO | F_HIDDEN },
    { MODE(M_ACL_STD) | MODE(M_ACL_EXT), 0, "exit", "Exit from access-list configuration mode", c_exit, 0 },
    { IFS, 0, "ip access-group WORD in", "Interface Internet Protocol config commands|Specify access control for packets|IP access list (standard or extended)|inbound packets", c_access_group, F_NO },
    { IFS, 0, "ip access-group WORD out", "Interface Internet Protocol config commands|Specify access control for packets|IP access list (standard or extended)|outbound packets", c_access_group, F_NO },
    { MODE(M_LINE), 0, "access-class WORD in", "Filter connections based on an IP access list|IP access list|Filter incoming connections", c_access_class, F_NO },
    { EXEC, 0, "show access-lists", "Show running system information|List access lists", sh_access_lists, 0 },
    { EXEC, 0, "show access-lists WORD", "Show running system information|List access lists|ACL name", sh_access_lists, 0 },
    { EXEC, 0, "show ip access-lists", "Show running system information|IP information|List IP access lists", sh_access_lists, 0 },
    { EXEC, 0, "show ip access-lists WORD", "Show running system information|IP information|List IP access lists|Access list name", sh_access_lists, 0 },
    { PRIV, 0, "clear access-list counters", "Reset functions|Clear access list statistical information|Clear access list counters", c_clear_acl, 0 },

    /* NAT */
    { IFS, RTR, "ip nat inside", "Interface Internet Protocol config commands|NAT interface commands|Inside interface for address translation", c_ip_nat_if, F_NO },
    { IFS, RTR, "ip nat outside", "Interface Internet Protocol config commands|NAT interface commands|Outside interface for address translation", c_ip_nat_if, F_NO },
    { CONF, RTR, "ip nat inside source static A.B.C.D A.B.C.D", "Global IP configuration subcommands|NAT configuration commands|Inside address translation|Source address translation|Specify static local->global mapping|Inside local IP address|Inside global IP address", c_nat_static, F_NO },
    { CONF, RTR, "ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535>", "Global IP configuration subcommands|NAT configuration commands|Inside address translation|Source address translation|Specify static local->global mapping|Transmission Control Protocol|Inside local IP address|Local UDP/TCP port|Inside global IP address|Global UDP/TCP port", c_nat_static, F_NO },
    { CONF, RTR, "ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535>", "Global IP configuration subcommands|NAT configuration commands|Inside address translation|Source address translation|Specify static local->global mapping|User Datagram Protocol|Inside local IP address|Local UDP/TCP port|Inside global IP address|Global UDP/TCP port", c_nat_static, F_NO },
    { CONF, RTR, "ip nat pool WORD A.B.C.D A.B.C.D netmask A.B.C.D", "Global IP configuration subcommands|NAT configuration commands|Define pool of addresses|Pool name|Start IP address|End IP address|Specify the network mask|Network mask", c_nat_pool, F_NO },
    { CONF, RTR, "ip nat pool WORD A.B.C.D A.B.C.D prefix-length <1-32>", "Global IP configuration subcommands|NAT configuration commands|Define pool of addresses|Pool name|Start IP address|End IP address|Specify the prefix length|Prefix length", c_nat_pool, F_NO },
    { CONF, RTR, "ip nat inside source list WORD pool WORD", "Global IP configuration subcommands|NAT configuration commands|Inside address translation|Source address translation|Specify access list describing local addresses|Access list number or name for local addresses|Name pool of global addresses|Pool name for global addresses", c_nat_rule, F_NO },
    { CONF, RTR, "ip nat inside source list WORD pool WORD overload", "Global IP configuration subcommands|NAT configuration commands|Inside address translation|Source address translation|Specify access list describing local addresses|Access list number or name for local addresses|Name pool of global addresses|Pool name for global addresses|Overload an address translation", c_nat_rule, F_NO },
    { CONF, RTR, "ip nat inside source list WORD interface IF overload", "Global IP configuration subcommands|NAT configuration commands|Inside address translation|Source address translation|Specify access list describing local addresses|Access list number or name for local addresses|Specify interface for global address||Overload an address translation", c_nat_rule, F_NO },
    { EXEC, RTR, "show ip nat translations", "Show running system information|IP information|IP NAT information|Translation entries", sh_nat_xlate, 0 },
    { EXEC, RTR, "show ip nat statistics", "Show running system information|IP information|IP NAT information|Translation statistics", sh_nat_stats, 0 },
    { PRIV, RTR, "clear ip nat translation *", "Reset functions|IP|Clear NAT|Clear dynamic translation|Delete all dynamic translations", c_clear_nat, 0 },


    /* DHCP */
    { CONF, RTR, "ip dhcp excluded-address A.B.C.D", "Global IP configuration subcommands|Configure DHCP server and relay parameters|Prevent DHCP from assigning certain addresses|Low IP address", c_dhcp_excluded, F_NO },
    { CONF, RTR, "ip dhcp excluded-address A.B.C.D A.B.C.D", "Global IP configuration subcommands|Configure DHCP server and relay parameters|Prevent DHCP from assigning certain addresses|Low IP address|High IP address", c_dhcp_excluded, F_NO },
    { CONF, RTR, "ip dhcp pool WORD", "Global IP configuration subcommands|Configure DHCP server and relay parameters|Configure DHCP address pools|Pool name", c_dhcp_pool, F_NO },
    { CONF, RTR, "service dhcp", "Modify use of network based services|Enable DHCP server and relay agent", c_service_dhcp, F_NO },
    { MODE(M_DHCP), 0, "network A.B.C.D A.B.C.D", "Network number and mask|Network number in dotted-decimal notation|Network mask or prefix length", c_dhcp_network, F_NO },
    { MODE(M_DHCP), 0, "network A.B.C.D WORD", "Network number and mask|Network number in dotted-decimal notation|", c_dhcp_network, F_HIDDEN },
    { MODE(M_DHCP), 0, "network", "", c_dhcp_network, F_ONLY_NO | F_HIDDEN },
    { MODE(M_DHCP), 0, "default-router A.B.C.D", "Default routers|Router's IP address", c_dhcp_router, F_NO },
    { MODE(M_DHCP), 0, "default-router A.B.C.D A.B.C.D", "Default routers|Router's IP address|Router's IP address", c_dhcp_router, F_NO },
    { MODE(M_DHCP), 0, "default-router", "", c_dhcp_router, F_ONLY_NO | F_HIDDEN },
    { MODE(M_DHCP), 0, "dns-server A.B.C.D", "DNS servers|Server's name or IP address", c_dhcp_dns, F_NO },
    { MODE(M_DHCP), 0, "dns-server A.B.C.D A.B.C.D", "DNS servers|Server's name or IP address|Server's name or IP address", c_dhcp_dns, F_NO },
    { MODE(M_DHCP), 0, "dns-server", "", c_dhcp_dns, F_ONLY_NO | F_HIDDEN },
    { MODE(M_DHCP), 0, "domain-name WORD", "Domain name|Domain name", c_dhcp_domain, F_NO },
    { MODE(M_DHCP), 0, "domain-name", "", c_dhcp_domain, F_ONLY_NO | F_HIDDEN },
    { MODE(M_DHCP), 0, "lease <0-365>", "Address lease time|Days", c_dhcp_lease, F_NO },
    { MODE(M_DHCP), 0, "lease <0-365> <0-23>", "Address lease time|Days|Hours", c_dhcp_lease, 0 },
    { MODE(M_DHCP), 0, "lease infinite", "Address lease time|Infinite lease", c_dhcp_lease, 0 },
    { MODE(M_DHCP), 0, "exit", "Exit from DHCP pool configuration mode", c_exit, 0 },
    { IFS, 0, "ip helper-address A.B.C.D", "Interface Internet Protocol config commands|Specify a destination address for UDP broadcasts|IP destination address", c_helper, F_NO },
    { IFS, RTR, "ip address dhcp", "Interface Internet Protocol config commands|Set the IP address of an interface|IP Address negotiated via DHCP", c_ip_address, 0 },
    { PRIV, RTR, "clear ip dhcp binding *", "Reset functions|IP|Delete items from the DHCP database|DHCP address bindings|Clear all automatic bindings", c_clear_dhcp, 0 },
    { EXEC, RTR, "show ip dhcp binding", "Show running system information|IP information|Show items in the DHCP database|DHCP address bindings", sh_dhcp_binding, 0 },
    { EXEC, RTR, "show ip dhcp pool", "Show running system information|IP information|Show items in the DHCP database|DHCP pools information", sh_dhcp_pool, 0 },
    { EXEC, RTR, "show ip dhcp pool WORD", "Show running system information|IP information|Show items in the DHCP database|DHCP pools information|Pool name", sh_dhcp_pool, 0 },


    /* spanning tree */
    { CONF, SWI, "spanning-tree mode pvst", "Spanning Tree Subsystem|Spanning tree operating mode|Per-Vlan spanning tree mode", c_stp_mode, F_NO },
    { CONF, SWI, "spanning-tree mode rapid-pvst", "Spanning Tree Subsystem|Spanning tree operating mode|Per-Vlan rapid spanning tree mode", c_stp_mode, F_NO },
    { CONF, SWI, "spanning-tree mode", "", c_stp_mode, F_ONLY_NO | F_HIDDEN },
    { CONF, SWI, "spanning-tree vlan WORD priority <0-61440>", "Spanning Tree Subsystem|VLAN Switch Spanning Tree|vlan range, example: 1,3-5,7,9-11|Set the bridge priority for the spanning tree|bridge priority in increments of 4096", c_stp_prio, F_NO },
    { CONF, SWI, "spanning-tree vlan WORD root primary", "Spanning Tree Subsystem|VLAN Switch Spanning Tree|vlan range, example: 1,3-5,7,9-11|Configure switch as root|Configure this switch as primary root for this spanning tree", c_stp_prio, F_NO },
    { CONF, SWI, "spanning-tree vlan WORD root secondary", "Spanning Tree Subsystem|VLAN Switch Spanning Tree|vlan range, example: 1,3-5,7,9-11|Configure switch as root|Configure switch as secondary root", c_stp_prio, F_NO },
    { CONF, SWI, "spanning-tree vlan WORD priority", "", c_stp_prio, F_ONLY_NO | F_HIDDEN },
    { CONF, SWI, "spanning-tree loopguard default", "Spanning Tree Subsystem|Spanning tree loopguard options|Enable loopguard by default on all ports", c_stp_default, F_NO },
    { CONF, SWI, "spanning-tree vlan WORD", "Spanning Tree Subsystem|VLAN Switch Spanning Tree|vlan range, example: 1,3-5,7,9-11", c_stp_vlan, F_NO },
    { CONF, SWI, "spanning-tree portfast default", "Spanning Tree Subsystem|Spanning tree portfast options|Enable portfast by default on all access ports", c_stp_default, F_NO },
    { CONF, SWI, "spanning-tree portfast bpduguard default", "Spanning Tree Subsystem|Spanning tree portfast options|Enable portfast bpdu guard on this switch|Enable bdpu guard by default on all portfast ports", c_stp_default, F_NO },
    { CONF, SWI, "spanning-tree extend system-id", "Spanning Tree Subsystem|Spanning Tree 802.1t extensions|Extend 802.1D Bridge ID with VLAN ID", c_ignore, 0 },
    { IFS, SWI, "spanning-tree portfast", "Spanning Tree Subsystem|Portfast options for the interface", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree portfast disable", "Spanning Tree Subsystem|Portfast options for the interface|Disable portfast for this interface", c_stp_if, 0 },
    { IFS, SWI, "spanning-tree bpduguard enable", "Spanning Tree Subsystem|Don't accept BPDUs on this interface|Enable BPDU guard for this interface", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree bpduguard disable", "Spanning Tree Subsystem|Don't accept BPDUs on this interface|Disable BPDU guard for this interface", c_stp_if, 0 },
    { IFS, SWI, "spanning-tree bpduguard", "", c_stp_if, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "spanning-tree guard root", "Spanning Tree Subsystem|Change an interface's spanning tree guard mode|Set guard mode to root guard on interface", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree guard loop", "Spanning Tree Subsystem|Change an interface's spanning tree guard mode|Set guard mode to loop guard on interface", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree guard none", "Spanning Tree Subsystem|Change an interface's spanning tree guard mode|Set guard mode to none", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree guard", "", c_stp_if, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "spanning-tree bpdufilter enable", "Spanning Tree Subsystem|Don't send or receive BPDUs on this interface|Enable BPDU filtering for this interface", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree bpdufilter disable", "Spanning Tree Subsystem|Don't send or receive BPDUs on this interface|Disable BPDU filtering for this interface", c_stp_if, 0 },
    { IFS, SWI, "spanning-tree bpdufilter", "", c_stp_if, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "storm-control broadcast level WORD", "storm configuration|Broadcast address storm control|Set storm suppression level on this interface|Enter rising threshold (0.00-100.00 percent)", c_storm, F_NO },
    { IFS, SWI, "storm-control broadcast", "", c_storm, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "storm-control action shutdown", "storm configuration|Action to take for storm-control|Shutdown this interface if a storm occurs", c_storm, F_NO },
    { IFS, SWI, "storm-control action trap", "storm configuration|Action to take for storm-control|Send SNMP trap if a storm occurs", c_storm, F_NO },
    { IFS, SWI, "storm-control action", "", c_storm, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "spanning-tree cost <1-200000000>", "Spanning Tree Subsystem|Change an interface's spanning tree port path cost|port path cost", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree cost", "", c_stp_if, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "spanning-tree port-priority <0-240>", "Spanning Tree Subsystem|Change an interface's spanning tree port priority|port priority in increments of 16", c_stp_if, F_NO },
    { IFS, SWI, "spanning-tree port-priority", "", c_stp_if, F_ONLY_NO | F_HIDDEN },
    { EXEC, SWI, "show spanning-tree", "Show running system information|Spanning tree topology", sh_stp, 0 },
    { EXEC, SWI, "show spanning-tree vlan <1-4094>", "Show running system information|Spanning tree topology|VLAN Switch Spanning Trees|vlan range, example: 1,3-5,7,9-11", sh_stp, 0 },
    { EXEC, SWI, "show spanning-tree inconsistentports", "Show running system information|Spanning tree topology|Show inconsistent port states", sh_stp, 0 },
    { EXEC, SWI, "show storm-control", "Show running system information|Show storm control configuration", sh_storm, 0 },
    { EXEC, SWI, "show storm-control IF", "Show running system information|Show storm control configuration|", sh_storm, 0 },
    { EXEC, SWI, "show spanning-tree summary", "Show running system information|Spanning tree topology|Summary of port states", sh_stp, 0 },

    /* EtherChannel */
    { IFS, SWI, "channel-group <1-6> mode active", "Etherchannel/port bundling configuration|Channel group number|Etherchannel Mode of the interface|Enable LACP unconditionally", c_channel_group, F_NO },
    { IFS, SWI, "channel-group <1-6> mode passive", "Etherchannel/port bundling configuration|Channel group number|Etherchannel Mode of the interface|Enable LACP only if a LACP device is detected", c_channel_group, F_NO },
    { IFS, SWI, "channel-group <1-6> mode on", "Etherchannel/port bundling configuration|Channel group number|Etherchannel Mode of the interface|Enable Etherchannel only", c_channel_group, F_NO },
    { IFS, SWI, "channel-group <1-6> mode desirable", "Etherchannel/port bundling configuration|Channel group number|Etherchannel Mode of the interface|Enable PAgP unconditionally", c_channel_group, F_NO },
    { IFS, SWI, "channel-group <1-6> mode auto", "Etherchannel/port bundling configuration|Channel group number|Etherchannel Mode of the interface|Enable PAgP only if a PAgP device is detected", c_channel_group, F_NO },
    { IFS, SWI, "channel-group", "", c_channel_group, F_ONLY_NO | F_HIDDEN },
    { EXEC, SWI, "show etherchannel summary", "Show running system information|EtherChannel information|One-line summary per channel-group", sh_ec_summary, 0 },

    /* port security */
    { IFS, SWI, "switchport port-security", "Set switching mode characteristics|Security related command", c_psec, F_NO },
    { IFS, SWI, "switchport port-security maximum <1-132>", "Set switching mode characteristics|Security related command|Max secure addresses|Maximum addresses", c_psec, F_NO },
    { IFS, SWI, "switchport port-security maximum", "", c_psec, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport port-security violation protect", "Set switching mode characteristics|Security related command|Security violation mode|Security violation protect mode", c_psec, F_NO },
    { IFS, SWI, "switchport port-security violation restrict", "Set switching mode characteristics|Security related command|Security violation mode|Security violation restrict mode", c_psec, F_NO },
    { IFS, SWI, "switchport port-security violation shutdown", "Set switching mode characteristics|Security related command|Security violation mode|Security violation shutdown mode", c_psec, F_NO },
    { IFS, SWI, "switchport port-security violation", "", c_psec, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport port-security mac-address sticky", "Set switching mode characteristics|Security related command|Secure mac address|Configure dynamic secure addresses as sticky", c_psec, F_NO },
    { IFS, SWI, "switchport port-security mac-address H.H.H", "Set switching mode characteristics|Security related command|Secure mac address|48 bit mac address", c_psec, F_NO },
    { IFS, SWI, "switchport port-security mac-address sticky H.H.H", "Set switching mode characteristics|Security related command|Secure mac address|Configure dynamic secure addresses as sticky|48 bit mac address", c_psec, F_NO },
    { EXEC, SWI, "show port-security", "Show running system information|Show secure port information", sh_psec, 0 },
    { EXEC, SWI, "show port-security interface IF", "Show running system information|Show secure port information|Show secure interface|", sh_psec, 0 },
    { EXEC, SWI, "show port-security address", "Show running system information|Show secure port information|Show secure address", sh_psec, 0 },

    /* OSPF */
    { CONF, RTR, "router ospf <1-65535>", "Enable a routing process|Open Shortest Path First (OSPF)|Process ID", c_router_ospf, F_NO },
    { RTRM, 0, "router-id A.B.C.D", "router-id for this OSPF process (in IP address format)|OSPF router-id in IP address format", c_router_id, F_NO },
    { RTRM, 0, "router-id", "router-id for this OSPF process (in IP address format)", c_router_id, F_ONLY_NO | F_HIDDEN },
    { RTRM, 0, "network A.B.C.D A.B.C.D area <0-4294967295>", "Enable routing on an IP network|Network number|OSPF wild card bits|Set the OSPF area ID|OSPF area ID as a decimal value", c_ospf_network, F_NO },
    { RTRM, 0, "network A.B.C.D A.B.C.D area A.B.C.D", "Enable routing on an IP network|Network number|OSPF wild card bits|Set the OSPF area ID|OSPF area ID in IP address format", c_ospf_network, F_NO },
    { RTRM, 0, "passive-interface IF", "Suppress routing updates on an interface|", c_passive, F_NO },
    { RTRM, 0, "passive-interface default", "Suppress routing updates on an interface|Suppress routing updates on all interfaces", c_passive, F_NO },
    { RTRM, 0, "default-information originate", "Control distribution of default information|Distribute a default route", c_def_orig, F_NO },
    { RTRM, 0, "default-information originate always", "Control distribution of default information|Distribute a default route|Always advertise default route", c_def_orig, 0 },
    { RTRM, 0, "auto-cost reference-bandwidth <1-4294967>", "Calculate OSPF interface cost according to bandwidth|Use reference bandwidth method to assign OSPF cost|The reference bandwidth in terms of Mbits per second", c_ref_bw, F_NO },
    { RTRM, 0, "auto-cost", "Calculate OSPF interface cost according to bandwidth", c_ref_bw, F_ONLY_NO | F_HIDDEN },
    { IFS, RTR, "ip ospf <1-65535> area <0-4294967295>", "Interface Internet Protocol config commands|OSPF interface commands|Process ID|Enable routing on an IP network|OSPF area ID as a decimal value", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf <1-65535> area A.B.C.D", "Interface Internet Protocol config commands|OSPF interface commands|Process ID|Enable routing on an IP network|OSPF area ID in IP address format", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf cost <1-65535>", "Interface Internet Protocol config commands|OSPF interface commands|Interface cost|Cost", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf priority <0-255>", "Interface Internet Protocol config commands|OSPF interface commands|Router priority|Priority", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf hello-interval <1-65535>", "Interface Internet Protocol config commands|OSPF interface commands|Time between HELLO packets|Seconds", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf dead-interval <1-65535>", "Interface Internet Protocol config commands|OSPF interface commands|Interval after which a neighbor is declared dead|Seconds", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf network point-to-point", "Interface Internet Protocol config commands|OSPF interface commands|Network type|Specify OSPF point-to-point network", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf network broadcast", "Interface Internet Protocol config commands|OSPF interface commands|Network type|Specify OSPF broadcast multi-access network", c_ip_ospf, F_NO },
    { IFS, RTR, "ip ospf cost", "", c_ip_ospf, F_ONLY_NO | F_HIDDEN },
    { IFS, RTR, "ip ospf priority", "", c_ip_ospf, F_ONLY_NO | F_HIDDEN },
    { IFS, RTR, "ip ospf hello-interval", "", c_ip_ospf, F_ONLY_NO | F_HIDDEN },
    { IFS, RTR, "ip ospf dead-interval", "", c_ip_ospf, F_ONLY_NO | F_HIDDEN },
    { IFS, RTR, "ip ospf network", "", c_ip_ospf, F_ONLY_NO | F_HIDDEN },
    { PRIV, RTR, "clear ip ospf process", "Reset functions|IP|OSPF|Reset OSPF process", c_clear_ospf, 0 },
    { EXEC, RTR, "show ip ospf", "Show running system information|IP information|OSPF information", sh_ospf, 0 },
    { EXEC, RTR, "show ip ospf neighbor", "Show running system information|IP information|OSPF information|Neighbor list", sh_ospf_nbr, 0 },
    { EXEC, RTR, "show ip ospf interface", "Show running system information|IP information|OSPF information|Interface information", sh_ospf_int, 0 },
    { EXEC, RTR, "show ip ospf interface brief", "Show running system information|IP information|OSPF information|Interface information|Brief summary of OSPF interface information", sh_ospf_int_brief, 0 },
    { EXEC, RTR, "show ip ospf interface IF", "Show running system information|IP information|OSPF information|Interface information|", sh_ospf_int, 0 },
    { EXEC, RTR, "show ip ospf database", "Show running system information|IP information|OSPF information|Database summary", sh_ospf_db, 0 },
    { EXEC, RTR, "show ip protocols", "Show running system information|IP information|IP routing protocol process parameters and statistics", sh_ip_protocols, 0 },
    { EXEC, RTR, "show ip route ospf", "Show running system information|IP information|IP routing table|Open Shortest Path First (OSPF)", sh_ip_route, 0 },
    { CFGS, 0, "do LINE", "To run exec commands in config mode|Exec Command", c_do, 0 },

    /* interfaces */
    { IFS, 0, "shutdown", "Shutdown the selected interface", c_shutdown, F_NO },
    { IFS, 0, "description LINE", "Interface specific description|Up to 240 characters describing this interface", c_description, F_NO },
    { IFS, 0, "description", "Interface specific description", c_description, F_ONLY_NO | F_HIDDEN },
    { IFS, RTR, "ipv6 address X:X:X:X::X/<0-128>", "IPv6 interface subcommands|Configure IPv6 address on interface|IPv6 prefix", c_v6_address, F_NO },
    { IFS, RTR, "ipv6 address X:X:X:X::X/<0-128> eui-64", "IPv6 interface subcommands|Configure IPv6 address on interface|IPv6 prefix|Use eui-64 interface identifier", c_v6_address, F_NO },
    { IFS, RTR, "ipv6 address X:X:X:X::X link-local", "IPv6 interface subcommands|Configure IPv6 address on interface|IPv6 link-local address|Use link-local address", c_v6_address, F_NO },
    { IFS, RTR, "ipv6 address autoconfig", "IPv6 interface subcommands|Configure IPv6 address on interface|Obtain address using autoconfiguration", c_v6_address, F_NO },
    { IFS, RTR, "ipv6 address", "IPv6 interface subcommands|Configure IPv6 address on interface", c_v6_address, F_NO | F_HIDDEN },
    { IFS, RTR, "ipv6 enable", "IPv6 interface subcommands|Enable IPv6 on interface", c_v6_address, F_NO },
    { IFS, SWI, "ip dhcp snooping trust", "Interface Internet Protocol config commands|Dynamic Host Configuration Protocol|DHCP Snooping configuration|DHCP Snooping trust config", c_snoop_if, F_NO },
    { IFS, SWI, "ip dhcp snooping limit rate <1-2048>", "Interface Internet Protocol config commands|Dynamic Host Configuration Protocol|DHCP Snooping configuration|DHCP Snooping limit|DHCP Snooping limit rate|DHCP snooping rate limit", c_snoop_if, F_NO },
    { IFS, SWI, "ip arp inspection trust", "Interface Internet Protocol config commands|Arp|Arp Inspection configuration|Configure Trust state", c_snoop_if, F_NO },
    { IFS, 0, "cdp enable", "CDP interface subcommands|Enable CDP on interface", c_cdp_enable, F_NO },
    { IFS, 0, "ip unreachables", "Interface Internet Protocol config commands|Enable sending ICMP Unreachable messages", c_ip_unreachables, F_NO },
    { IFS, RTR, "standby <0-4095> ip A.B.C.D", "HSRP interface configuration commands|group number|Enable HSRP IPv4 and set the virtual IP address|Virtual IP address", c_standby, F_NO },
    { IFS, RTR, "standby ip A.B.C.D", "HSRP interface configuration commands|Enable HSRP IPv4 and set the virtual IP address|Virtual IP address", c_standby, F_NO },
    { IFS, RTR, "standby <0-4095> priority <0-255>", "HSRP interface configuration commands|group number|Priority level|Priority value", c_standby, F_NO },
    { IFS, RTR, "standby priority <0-255>", "HSRP interface configuration commands|Priority level|Priority value", c_standby, F_NO },
    { IFS, RTR, "standby <0-4095> preempt", "HSRP interface configuration commands|group number|Overthrow lower priority Active routers", c_standby, F_NO },
    { IFS, RTR, "standby preempt", "HSRP interface configuration commands|Overthrow lower priority Active routers", c_standby, F_NO },
    { IFS, RTR, "standby <0-4095> track IF", "HSRP interface configuration commands|group number|Priority tracking|", c_standby, F_NO },
    { IFS, RTR, "standby <0-4095> track IF <1-255>", "HSRP interface configuration commands|group number|Priority tracking||Priority decrement", c_standby, F_NO },
    { IFS, RTR, "standby <0-4095> track IF decrement <1-255>", "HSRP interface configuration commands|group number|Priority tracking||Priority decrement|Decrement value", c_standby, F_NO },
    { IFS, RTR, "standby track IF", "HSRP interface configuration commands|Priority tracking|", c_standby, F_NO },
    { IFS, RTR, "standby track IF <1-255>", "HSRP interface configuration commands|Priority tracking||Priority decrement", c_standby, F_NO },
    { IF1, RTR, "vrrp <1-255> ip A.B.C.D", "VRRP Interface configuration commands|Group number|Enable Virtual Router Redundancy Protocol (VRRP) for IP|Virtual router IP address", c_vrrp, F_NO },
    { IF1, RTR, "vrrp <1-255> ip", "VRRP Interface configuration commands|Group number|Enable Virtual Router Redundancy Protocol (VRRP) for IP", c_vrrp, F_ONLY_NO | F_HIDDEN },
    { IF1, RTR, "vrrp <1-255> priority <1-254>", "VRRP Interface configuration commands|Group number|Priority of this VRRP group|Priority value", c_vrrp, F_NO },
    { IF1, RTR, "vrrp <1-255> preempt", "VRRP Interface configuration commands|Group number|Enable preemption of lower priority Master", c_vrrp, F_NO },
    { IF1, RTR, "vrrp <1-255> description LINE", "VRRP Interface configuration commands|Group number|Group specific description|Description", c_vrrp, F_NO },
    { IFS, RTR, "standby version <1-2>", "HSRP interface configuration commands|HSRP version|Version", c_standby, F_NO },
    { IFS, RTR, "standby <0-4095> ip", "HSRP interface configuration commands|group number|Enable HSRP IPv4 and set the virtual IP address", c_standby, F_ONLY_NO | F_HIDDEN },
    { IFS, 0, "ip address A.B.C.D A.B.C.D", "Interface Internet Protocol config commands|Set the IP address of an interface|IP address|IP subnet mask", c_ip_address, F_NO },
    { IFS, 0, "ip address", "Interface Internet Protocol config commands|Set the IP address of an interface", c_ip_address, F_ONLY_NO | F_HIDDEN },
    { IFS, 0, "speed 10", "Configure speed operation.|Force 10 Mbps operation", c_speed, F_NO },
    { IFS, 0, "speed 100", "Configure speed operation.|Force 100 Mbps operation", c_speed, F_NO },
    { IFS, 0, "speed 1000", "Configure speed operation.|Force 1000 Mbps operation", c_speed, F_NO },
    { IFS, 0, "speed auto", "Configure speed operation.|Enable AUTO speed configuration", c_speed, F_NO },
    { IFS, 0, "speed", "Configure speed operation.", c_speed, F_ONLY_NO | F_HIDDEN },
    { IFS, 0, "duplex auto", "Configure duplex operation.|Enable AUTO duplex configuration", c_duplex, F_NO },
    { IFS, 0, "duplex full", "Configure duplex operation.|Force full duplex operation", c_duplex, F_NO },
    { IFS, 0, "duplex half", "Configure duplex operation.|Force half-duplex operation", c_duplex, F_NO },
    { IFS, 0, "duplex", "Configure duplex operation.", c_duplex, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport mode access", "Set switching mode characteristics|Set trunking mode of the interface|Set trunking mode to ACCESS unconditionally", c_sw_mode, F_NO },
    { IFS, SWI, "switchport mode trunk", "Set switching mode characteristics|Set trunking mode of the interface|Set trunking mode to TRUNK unconditionally", c_sw_mode, F_NO },
    { IFS, SWI, "switchport mode dynamic auto", "Set switching mode characteristics|Set trunking mode of the interface|Set trunking mode to dynamically negotiate access or trunk mode|Set trunking mode dynamic negotiation parameter to AUTO", c_sw_mode, F_NO },
    { IFS, SWI, "switchport mode dynamic desirable", "Set switching mode characteristics|Set trunking mode of the interface|Set trunking mode to dynamically negotiate access or trunk mode|Set trunking mode dynamic negotiation parameter to DESIRABLE", c_sw_mode, F_NO },
    { IFS, SWI, "switchport mode", "Set switching mode characteristics|Set trunking mode of the interface", c_sw_mode, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport access vlan <1-4094>", "Set switching mode characteristics|Set access mode characteristics of the interface|Set VLAN when interface is in access mode|VLAN ID of the VLAN when this port is in access mode", c_sw_access_vlan, F_NO },
    { IFS, SWI, "switchport access vlan", "Set switching mode characteristics|Set access mode characteristics of the interface|Set VLAN when interface is in access mode", c_sw_access_vlan, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport trunk native vlan <1-4094>", "Set switching mode characteristics|Set trunking characteristics of the interface|Set trunking native characteristics when interface is in trunking mode|Set native VLAN when interface is in trunking mode|VLAN ID of the native VLAN when this port is in trunking mode", c_sw_native, F_NO },
    { IFS, SWI, "switchport trunk native vlan", "Set switching mode characteristics|Set trunking characteristics of the interface|Set trunking native characteristics when interface is in trunking mode|Set native VLAN when interface is in trunking mode", c_sw_native, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport trunk allowed vlan WORD", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode|VLAN IDs of the allowed VLANs when this port is in trunking mode", c_sw_allowed, F_NO },
    { IFS, SWI, "switchport trunk allowed vlan add WORD", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode|add VLANs to the current list|VLAN IDs of the allowed VLANs when this port is in trunking mode", c_sw_allowed, 0 },
    { IFS, SWI, "switchport trunk allowed vlan remove WORD", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode|remove VLANs from the current list|VLAN IDs of disallowed VLANS when this port is in trunking mode", c_sw_allowed, 0 },
    { IFS, SWI, "switchport trunk allowed vlan except WORD", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode|all VLANs except the following|VLAN IDs of disallowed VLANS when this port is in trunking mode", c_sw_allowed, 0 },
    { IFS, SWI, "switchport trunk allowed vlan all", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode|all VLANs", c_sw_allowed, 0 },
    { IFS, SWI, "switchport trunk allowed vlan none", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode|no VLANs", c_sw_allowed, 0 },
    { IFS, SWI, "switchport trunk allowed vlan", "Set switching mode characteristics|Set trunking characteristics of the interface|Set allowed VLAN characteristics when interface is in trunking mode|Set allowed VLANs when interface is in trunking mode", c_sw_allowed, F_ONLY_NO | F_HIDDEN },
    { IFS, SWI, "switchport nonegotiate", "Set switching mode characteristics|Device will not engage in negotiation protocol on this interface", c_sw_nonego, F_NO },
    { MODE(M_SUBIF), RTR, "encapsulation dot1Q <1-4094>", "Set encapsulation type for an interface|IEEE 802.1Q Virtual LAN|IEEE 802.1Q VLAN ID", c_encap, F_NO },
    { MODE(M_SUBIF), RTR, "encapsulation dot1Q <1-4094> native", "Set encapsulation type for an interface|IEEE 802.1Q Virtual LAN|IEEE 802.1Q VLAN ID|Make this as native vlan", c_encap, 0 },
    { MODE(M_SUBIF), RTR, "encapsulation dot1Q", "Set encapsulation type for an interface|IEEE 802.1Q Virtual LAN", c_encap, F_ONLY_NO | F_HIDDEN },

    /* lines */
    { MODE(M_LINE), 0, "password LINE", "Set a password|The UNENCRYPTED (cleartext) line password", c_password, F_NO },
    { MODE(M_LINE), 0, "password 7 WORD", "Set a password|Specifies a HIDDEN password will follow|The HIDDEN line password string", c_password, 0 },
    { MODE(M_LINE), 0, "password", "Set a password", c_password, F_ONLY_NO | F_HIDDEN },
    { MODE(M_LINE), 0, "login", "Enable password checking", c_login, F_NO },
    { MODE(M_LINE), 0, "login local", "Enable password checking|Local password checking", c_login, 0 },
    { MODE(M_LINE), 0, "logging synchronous", "Modify message logging facilities|Synchronized message output", c_logsync, F_NO },
    { MODE(M_LINE), 0, "exec-timeout <0-35791>", "Set the EXEC timeout|Timeout in minutes", c_exec_timeout, F_NO },
    { MODE(M_LINE), 0, "exec-timeout <0-35791> <0-2147483>", "Set the EXEC timeout|Timeout in minutes|Timeout in seconds", c_exec_timeout, 0 },
    { MODE(M_LINE), 0, "exec-timeout", "Set the EXEC timeout", c_exec_timeout, F_ONLY_NO | F_HIDDEN },
    { MODE(M_LINE), 0, "transport input all", "Define transport protocols for line|Define which protocols to use when connecting to the terminal server|All protocols", c_transport, F_NO },
    { MODE(M_LINE), 0, "transport input none", "Define transport protocols for line|Define which protocols to use when connecting to the terminal server|No protocols", c_transport, F_NO },
    { MODE(M_LINE), 0, "transport input ssh", "Define transport protocols for line|Define which protocols to use when connecting to the terminal server|TCP/IP SSH protocol", c_transport, F_NO },
    { MODE(M_LINE), 0, "transport input telnet", "Define transport protocols for line|Define which protocols to use when connecting to the terminal server|TCP/IP Telnet protocol", c_transport, F_NO },
    { MODE(M_LINE), 0, "transport input telnet ssh", "Define transport protocols for line|Define which protocols to use when connecting to the terminal server|TCP/IP Telnet protocol|TCP/IP SSH protocol", c_transport, 0 },

    /* VLANs */
    { MODE(M_VLAN), SWI, "name WORD", "Ascii name of the VLAN|The ascii name for the VLAN", c_vlan_name, F_NO },
    { MODE(M_VLAN), SWI, "name", "Ascii name of the VLAN", c_vlan_name, F_ONLY_NO | F_HIDDEN },
};

const int NCMDS = (int)(sizeof CMDS / sizeof *CMDS);

/*
 * Commands IOS has that netsim does not simulate. They are here so that
 * abbreviations and ? behave as on IOS ("s" is ambiguous, "sh" is show):
 * mode|devices|syntax|help of the last word.
 */
static const char *NOSIM[] = {
    "U||access-enable|Create a temporary Access-List entry",
    "U||access-profile|Apply user-profile to interface",
    "U||connect|Open a terminal connection",
    "U||crypto|Encryption related commands.",
    "U||disconnect|Disconnect an existing network connection",
    "U||help|Description of the interactive help system",
    "U||lock|Lock the terminal",
    "U||login|Log in as a particular user",
    "U||mrinfo|Request neighbor and version information from a multicast router",
    "U||mstat|Show statistics after multiple multicast traceroutes",
    "U||mtrace|Trace reverse multicast path from destination to source",
    "U||name-connection|Name an existing network connection",
    "U||pad|Open a X.29 PAD connection",
    "U||ppp|Start IETF Point-to-Point Protocol (PPP)",
    "U||resume|Resume an active network connection",
    "U||rlogin|Open an rlogin connection",
    "U||set|Set system parameter (not config)",
    "U||slip|Start Serial-line IP (SLIP)",
    "U||systat|Display information about terminal lines",
    "U||tclquit|Quit Tool Command Language shell",
    "U||tclsh|Tool Command Language shell",
    "U||tunnel|Open a tunnel connection",
    "U||udptn|Open an udptn connection",
    "U||where|List active connections",
    "U||x28|Become an X.28 PAD",
    "U||x3|Set X.3 parameters on PAD",
    "P||archive|manage archive files",
    "P||auto|Exec level Automation",
    "P||calendar|Manage the hardware calendar",
    "P||cd|Change current directory",
    "P||clock|Manage the system clock",
    "P||debug|Debugging functions (see also 'undebug')",
    "P|R|delete|Delete a file",
    "P||format|Format a filesystem",
    "P||fsck|Fsck a filesystem",
    "P||license|Licensing related commands",
    "P||mkdir|Create new directory",
    "P||monitor|Monitoring different system events",
    "P||more|Display the contents of a file",
    "P||no|Disable debugging informations",
    "P||pwd|Display current working directory",
    "P||release|Release a resource",
    "P||rename|Rename a file",
    "P||renew|Renew a resource",
    "P||rmdir|Remove existing directory",
    "P||send|Send a message to other tty lines",
    "P||setup|Run the SETUP command facility",
    "P||start-chat|Start a chat-script on a line",
    "P||test|Test subsystems, memory, and interfaces",
    "P||undebug|Disable debugging functions (see also 'undebug')",
    "P||verify|Verify a file",
    "P||which-route|Do OSI route table lookup and display results",
    "P||clear counters|Clear counters on one or all interfaces",
    "P||clear line|Reset a terminal line",
    "P||copy tftp:|Copy from tftp: file system",
    "U||show controllers|Interface controller status",
    "U||show debugging|State of each debugging option",
    "U||show dhcp|Dynamic Host Configuration Protocol status",
    "U||show inventory|Show the physical inventory",
    "U||show processes|Active process statistics",
    "U||show protocols|Active network routing protocols",
    "U||show sessions|Information about Telnet connections",
    "U||show ssh|Status of SSH server connections",
    "U||show tech-support|Show system information for Tech-Support",
    "U||show terminal|Display terminal configuration parameters",
    "U|S|show vtp|VTP information",
    "U||show ip bgp|BGP information",
    "U||show ip eigrp|IP-EIGRP show commands",
    "U||show ip rip|IP RIP show commands",
    "C||alias|Create command alias",
    "C||archive|Archive the configuration",
    "C||boot|Modify system boot parameters",
    "C|R|config-register|Define the configuration register",
    "C||default|Set a command to its defaults",
    "C|S|errdisable|Error disable",
    "C||file|Adjust file system parameters",
    "C||key|Key management",
    "C|S|mac|Global MAC configuration subcommands",
    "C||privilege|Command privilege parameters",
    "C|R|router eigrp|Enhanced Interior Gateway Routing Protocol (EIGRP)",
    "C|R|router rip|Routing Information Protocol (RIP)",
    "C|R|router bgp|Border Gateway Protocol (BGP)",
    "C|S|vtp|Configure global VTP state",
    "C||ip ftp|FTP configuration commands",
    "C||ip routing|Enable IP routing",
    "C||ip scp|Scp commands",
    "C||ip tftp|tftp configuration commands",
    "I||bandwidth|Set bandwidth informational parameter",
    "I||delay|Specify interface throughput delay",
    "I||keepalive|Enable keepalive",
    "I||load-interval|Specify interval for load calculation for an interface",
    "I||mac-address|Manually set interface MAC address",
    "I||mtu|Set the interface Maximum Transmission Unit (MTU)",
    "I|R|standby|HSRP interface configuration commands",
    "I|R|vrrp|VRRP Interface configuration commands",
    "I|S|mdix|Set Media Dependent Interface with Crossover",
    "I|R|ip admission|Apply Network Admission Control",
    "I||ip proxy-arp|Enable proxy ARP",
    "I||ip redirects|Enable sending ICMP Redirect messages",
    "I|S|switchport block|Disable forwarding of unknown uni/multi cast addresses",
    "I|S|switchport host|Set port host",
    "I|S|switchport priority|Set appliance 802.1p priority",
    "I|S|switchport protected|Configure an interface to be a protected port",
    "I|S|switchport voice|Voice appliance attributes",
    "I|S|switchport mode private-vlan|Set private-vlan mode",
    "L||history|Enable and control the command history function",
    "L||length|Set number of lines on a screen",
    "L||privilege|Change privilege level for line",
    "L||motd-banner|Enable the display of the MOTD banner",
};

static int c_nosim(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    out(s, "% netsim: this command is not simulated (yet).\n");
    return 0;
}

Cmd *nosim_cmds(int *count)
{
    int n = (int)(sizeof NOSIM / sizeof *NOSIM);
    Cmd *c = xcalloc((size_t)n * 2, sizeof *c);
    int k = 0;
    for (int i = 0; i < n; i++) {
        char *spec = xstrdup(NOSIM[i]);
        char *f[4] = { 0 };
        char *p = spec;
        for (int j = 0; j < 4; j++) {
            f[j] = p;
            p = strchr(p, '|');
            if (!p)
                break;
            *p++ = '\0';
        }
        unsigned modes = f[0][0] == 'U' ? EXEC : f[0][0] == 'P' ? PRIV : f[0][0] == 'C' ? CONF
                         : f[0][0] == 'I' ? IFS : MODE(M_LINE);
        unsigned devs = f[1][0] == 'R' ? RTR : f[1][0] == 'S' ? SWI : 0;
        /* help: empty for the words before the last */
        Buf h = {0};
        for (const char *w = f[2]; (w = strchr(w, ' ')); w++)
            buf_adds(&h, "|");
        buf_adds(&h, f[3]);
        char *help = buf_take(&h);
        c[k++] = (Cmd){ modes, devs, f[2], help, c_nosim, F_NO };
        Buf syn = {0};
        buf_printf(&syn, "%s LINE", f[2]);
        Buf h2 = {0};
        buf_printf(&h2, "%s|", help);
        c[k++] = (Cmd){ modes, devs, buf_take(&syn), buf_take(&h2), c_nosim, F_NO | F_HIDDEN };
        (void)spec;     /* the strings live as long as the program */
    }
    *count = k;
    return c;
}
