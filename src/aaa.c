/*
 * AAA: aaa new-model, login method lists (group tacacs+, group radius,
 * local, none), TACACS+ and RADIUS servers (named, and the older
 * tacacs-server host / radius-server host), authorization of the exec
 * level, test aaa, show aaa servers. The servers are lab PCs that serve
 * tacacs or radius, with a shared key and users from the lab file.
 *
 * What IOS does, and netsim with it: a server that answers decides, and a
 * reject is final (no falling back to local); only a server that does not
 * answer (down, unreachable, or a key that does not match) moves the login
 * on to the next method. Under aaa new-model a user's privilege level
 * counts only with aaa authorization exec.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void aaa_reset(Device *d)
{
    d->aaa = 0;
    d->naaa_login = d->naaa_author = d->naaa_srv = 0;
    free(d->aaa_acct);
    d->aaa_acct = NULL;
    d->tacacs_key[0] = d->radius_key[0] = '\0';
    d->vty.auth_list[0] = d->con.auth_list[0] = '\0';
}

/* --- configuration ------------------------------------------------------------------------------- */

int c_aaa_new(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    s->dev->aaa = !neg;
    changed(s);
    return 0;
}

/* "group tacacs+ local" -> methods; -1 and the bad word's index if one is not a method */
static int parse_methods(const char *line, char m[4][32], int *nm)
{
    char buf[256];
    snprintf(buf, sizeof buf, "%s", line);
    char *w[16];
    int nw = 0;
    for (char *sv, *t = strtok_r(buf, " ", &sv); t && nw < 16; t = strtok_r(NULL, " ", &sv))
        w[nw++] = t;
    *nm = 0;
    for (int k = 0; k < nw; k++) {
        if (*nm >= 4)
            return -1;
        if (!strcmp(w[k], "group") && k + 1 < nw) {
            snprintf(m[(*nm)++], 32, "group %s", w[k + 1]);
            k++;
        } else if (!strcmp(w[k], "local") || !strcmp(w[k], "none") || !strcmp(w[k], "enable") ||
                   !strcmp(w[k], "local-case") || !strcmp(w[k], "line"))
            snprintf(m[(*nm)++], 32, "%s", w[k]);
        else
            return -1;
    }
    return *nm ? 0 : -1;
}

static int need_aaa(Session *s)
{
    if (s->dev->aaa)
        return 1;
    /* IOS has no aaa commands until aaa new-model */
    out(s, "% AAA must be enabled first: configure 'aaa new-model'\n");
    return 0;
}

/* aaa authentication login default|NAME METHODS */
int c_aaa_authen(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (!need_aaa(s))
        return 0;
    const char *name = v[3];
    int k;
    for (k = 0; k < d->naaa_login; k++)
        if (!strcmp(d->aaa_login[k].name, name))
            break;
    if (neg) {
        if (k < d->naaa_login) {
            d->aaa_login[k] = d->aaa_login[--d->naaa_login];
            changed(s);
        }
        return 0;
    }
    char m[4][32];
    int nm;
    if (n < 5 || parse_methods(v[4], m, &nm) < 0) {
        out(s, "% Invalid input: a method is group tacacs+, group radius, group NAME, local or none\n");
        return 0;
    }
    if (k == d->naaa_login) {
        if (d->naaa_login >= 4) {
            out(s, "% netsim keeps 4 login lists\n");
            return 0;
        }
        d->naaa_login++;
    }
    snprintf(d->aaa_login[k].name, sizeof d->aaa_login[k].name, "%s", name);
    memcpy(d->aaa_login[k].m, m, sizeof m);
    d->aaa_login[k].nm = nm;
    changed(s);
    return 0;
}

/* aaa authorization exec default METHODS */
int c_aaa_author(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (!need_aaa(s))
        return 0;
    if (neg) {
        d->naaa_author = 0;
        changed(s);
        return 0;
    }
    if (n < 5 || parse_methods(v[4], d->aaa_author, &d->naaa_author) < 0) {
        d->naaa_author = 0;
        out(s, "% Invalid input: a method is group tacacs+, group radius, group NAME, local or none\n");
        return 0;
    }
    changed(s);
    return 0;
}

/* aaa accounting exec|commands ...: kept as typed */
int c_aaa_acct(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (!need_aaa(s))
        return 0;
    free(d->aaa_acct);
    d->aaa_acct = NULL;
    if (!neg) {
        Buf b = {0};
        for (int k = 0; k < n; k++)
            buf_printf(&b, "%s%s", k ? " " : "", v[k]);
        d->aaa_acct = buf_take(&b);
    }
    changed(s);
    return 0;
}

static int srv_find(Device *d, const char *name, int radius)
{
    for (int k = 0; k < d->naaa_srv; k++)
        if (d->aaa_srv[k].name[0] && !strcmp(d->aaa_srv[k].name, name) && d->aaa_srv[k].radius == radius)
            return k;
    return -1;
}

static int srv_new(Session *s, int radius)
{
    Device *d = s->dev;
    if (d->naaa_srv >= 4) {
        out(s, "% netsim keeps 4 AAA servers\n");
        return -1;
    }
    int k = d->naaa_srv++;
    memset(&d->aaa_srv[k], 0, sizeof d->aaa_srv[k]);
    d->aaa_srv[k].radius = radius;
    d->aaa_srv[k].auth_port = radius ? 1812 : 49;
    d->aaa_srv[k].acct_port = radius ? 1813 : 0;
    return k;
}

/* tacacs server NAME | radius server NAME */
int c_aaa_server(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    int radius = !strcmp(v[0], "radius");
    int k = srv_find(d, v[2], radius);
    if (neg) {
        if (k >= 0) {
            d->aaa_srv[k] = d->aaa_srv[--d->naaa_srv];
            changed(s);
        }
        return 0;
    }
    if (k < 0) {
        k = srv_new(s, radius);
        if (k < 0)
            return 0;
        snprintf(d->aaa_srv[k].name, sizeof d->aaa_srv[k].name, "%s", v[2]);
        changed(s);
    }
    s->cur_srv = k;
    s->mode = radius ? M_RADSRV : M_TACSRV;
    return 0;
}

/* (server) address ipv4 A.B.C.D [auth-port N] [acct-port N] */
int c_aaa_srv_addr(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    AaaSrv *x = &d->aaa_srv[s->cur_srv];
    if (neg) {
        x->ip = 0;
        changed(s);
        return 0;
    }
    ip_parse(v[2], &x->ip);
    for (int k = 3; k + 1 < n; k += 2) {
        if (!strcmp(v[k], "auth-port"))
            x->auth_port = atoi(v[k + 1]);
        else if (!strcmp(v[k], "acct-port"))
            x->acct_port = atoi(v[k + 1]);
    }
    changed(s);
    return 0;
}

/* (server) key [0|7] WORD */
int c_aaa_srv_key(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    char *key = d->aaa_srv[s->cur_srv].key;
    if (neg)
        key[0] = '\0';
    else if (n == 3 && !strcmp(v[1], "7"))
        type7_decode(v[2], key, 64);
    else
        snprintf(key, 64, "%s", v[n - 1]);
    changed(s);
    return 0;
}

/* tacacs-server host A.B.C.D [key WORD] | radius-server host A.B.C.D [auth-port N] [acct-port N] [key WORD] */
int c_aaa_legacy_host(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    int radius = !strcmp(v[0], "radius-server");
    uint32_t ip;
    ip_parse(v[2], &ip);
    int k;
    for (k = 0; k < d->naaa_srv; k++)
        if (!d->aaa_srv[k].name[0] && d->aaa_srv[k].ip == ip && d->aaa_srv[k].radius == radius)
            break;
    if (neg) {
        if (k < d->naaa_srv) {
            d->aaa_srv[k] = d->aaa_srv[--d->naaa_srv];
            changed(s);
        }
        return 0;
    }
    if (k == d->naaa_srv && (k = srv_new(s, radius)) < 0)
        return 0;
    d->aaa_srv[k].ip = ip;
    for (int q = 3; q + 1 < n; q += 2) {
        if (!strcmp(v[q], "key"))
            snprintf(d->aaa_srv[k].key, sizeof d->aaa_srv[k].key, "%s", v[q + 1]);
        else if (!strcmp(v[q], "auth-port"))
            d->aaa_srv[k].auth_port = atoi(v[q + 1]);
        else if (!strcmp(v[q], "acct-port"))
            d->aaa_srv[k].acct_port = atoi(v[q + 1]);
    }
    if (!radius && d->aaa)
        out(s, "Warning: The CLI will be deprecated soon 'tacacs-server host'.\n"
               "Please move to 'tacacs server <name>' CLI\n");
    changed(s);
    return 0;
}

/* tacacs-server key WORD | radius-server key WORD */
int c_aaa_legacy_key(Session *s, char **v, int n, int neg)
{
    (void)n;
    char *k = !strcmp(v[0], "radius-server") ? s->dev->radius_key : s->dev->tacacs_key;
    if (neg)
        k[0] = '\0';
    else
        snprintf(k, 64, "%s", v[2]);
    changed(s);
    return 0;
}

/* (line) login authentication default|NAME */
int c_login_authen(Session *s, char **v, int n, int neg)
{
    (void)n;
    Line *l = s->line_kind ? &s->dev->vty : &s->dev->con;
    if (!neg && !s->dev->aaa) {
        out(s, "% AAA must be enabled first: configure 'aaa new-model'\n");
        return 0;
    }
    snprintf(l->auth_list, sizeof l->auth_list, "%s", neg || !strcmp(v[2], "default") ? "" : v[2]);
    l->set = 1;
    changed(s);
    return 0;
}

void aaa_text(Buf *b, const Device *d)
{
    if (!d->aaa) {
        buf_adds(b, "no aaa new-model\n");
        return;
    }
    buf_adds(b, "aaa new-model\n!\n!\n");
    for (int k = 0; k < d->naaa_login; k++) {
        buf_printf(b, "aaa authentication login %s", d->aaa_login[k].name);
        for (int m = 0; m < d->aaa_login[k].nm; m++)
            buf_printf(b, " %s", d->aaa_login[k].m[m]);
        buf_adds(b, "\n");
    }
    if (d->naaa_author) {
        buf_adds(b, "aaa authorization exec default");
        for (int m = 0; m < d->naaa_author; m++)
            buf_printf(b, " %s", d->aaa_author[m]);
        buf_adds(b, "\n");
    }
    if (d->aaa_acct)
        buf_printf(b, "%s\n", d->aaa_acct);
    buf_adds(b, "!\n!\n!\n!\n!\n!\naaa session-id common\n");
}

/* the servers, after the interfaces, as IOS puts them */
void aaa_server_text(Buf *b, const Device *d)
{
    char ip[16];
    for (int k = 0; k < d->naaa_srv; k++) {
        const AaaSrv *x = &d->aaa_srv[k];
        if (x->name[0])
            continue;
        ip_str(x->ip, ip);
        if (x->radius) {
            buf_printf(b, "radius-server host %s", ip);
            if (x->auth_port != 1812 || x->acct_port != 1813)
                buf_printf(b, " auth-port %d acct-port %d", x->auth_port, x->acct_port);
        } else
            buf_printf(b, "tacacs-server host %s", ip);
        if (x->key[0])
            buf_printf(b, " key %s", x->key);
        buf_adds(b, "\n");
    }
    if (d->tacacs_key[0])
        buf_printf(b, "tacacs-server key %s\n", d->tacacs_key);
    if (d->radius_key[0])
        buf_printf(b, "radius-server key %s\n", d->radius_key);
    for (int pass = 0; pass < 2; pass++)
        for (int k = 0; k < d->naaa_srv; k++) {
            const AaaSrv *x = &d->aaa_srv[k];
            if (!x->name[0] || x->radius != pass)
                continue;
            buf_printf(b, "%s server %s\n", pass ? "radius" : "tacacs", x->name);
            if (x->ip) {
                ip_str(x->ip, ip);
                if (pass)
                    buf_printf(b, " address ipv4 %s auth-port %d acct-port %d\n", ip, x->auth_port, x->acct_port);
                else
                    buf_printf(b, " address ipv4 %s\n", ip);
            }
            if (x->key[0])
                buf_printf(b, " key %s\n", x->key);
            buf_adds(b, "!\n");
        }
}

/* --- logging in ---------------------------------------------------------------------------------------- */

static Device *server_dev(uint32_t ip)
{
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nif; k++)
            if (LAB.devs[i].ifs[k].ip_set && LAB.devs[i].ifs[k].ip == ip)
                return &LAB.devs[i];
    return NULL;
}

enum { A_NONE = -1, A_REJECT = 0, A_ACCEPT = 1 };

/* ask one server: A_NONE when it does not answer */
static int ask_server(Device *d, int k, const char *user, const char *pw, int *priv)
{
    AaaSrv *x = &d->aaa_srv[k];
    x->req++;
    if (!x->ip) {
        x->timeout++;
        return A_NONE;
    }
    PingResult r;
    if (net_connect(d, x->ip, x->radius ? P_UDP : P_TCP, x->auth_port, &r) != 0) {
        x->timeout++;
        return A_NONE;
    }
    Device *sv = server_dev(x->ip);
    const char *key = x->key[0] ? x->key : x->radius ? d->radius_key : d->tacacs_key;
    if (!sv || strcmp(sv->srv_key, key)) {
        /* a key that does not match: RADIUS drops it, TACACS+ cannot read it; neither answers */
        x->timeout++;
        return A_NONE;
    }
    for (int u = 0; u < sv->nsrv_users; u++)
        if (!strcmp(sv->srv_users[u].name, user) && !strcmp(sv->srv_users[u].pw, pw)) {
            x->ok++;
            *priv = sv->srv_users[u].priv;
            return A_ACCEPT;
        }
    x->rej++;
    return A_REJECT;
}

/* group tacacs+ / radius / NAME (a server's own name): the servers, in order */
static int ask_group(Device *d, const char *group, const char *user, const char *pw, int *priv)
{
    for (int k = 0; k < d->naaa_srv; k++) {
        int radius = d->aaa_srv[k].radius;
        int in = !strcmp(group, "tacacs+") ? !radius : !strcmp(group, "radius") ? radius
               : !strcmp(group, d->aaa_srv[k].name);
        if (!in)
            continue;
        int a = ask_server(d, k, user, pw, priv);
        if (a != A_NONE)
            return a;
    }
    return A_NONE;
}

static int local_user(Device *d, const char *user, const char *pw, int *priv)
{
    for (int k = 0; k < d->nusers; k++) {
        if (strcmp(d->users[k].name, user))
            continue;
        int ok = d->users[k].secret ? secret_match(d->users[k].secret, pw)
                                    : d->users[k].password && !strcmp(d->users[k].password, pw);
        *priv = d->users[k].priv;
        return ok ? A_ACCEPT : A_REJECT;
    }
    return A_REJECT;
}

static int run_methods(Device *d, char m[4][32], int nm, const char *user, const char *pw, int *priv)
{
    for (int k = 0; k < nm; k++) {
        int a;
        if (!strncmp(m[k], "group ", 6))
            a = ask_group(d, m[k] + 6, user, pw, priv);
        else if (!strcmp(m[k], "local") || !strcmp(m[k], "local-case"))
            a = local_user(d, user, pw, priv);
        else if (!strcmp(m[k], "none"))
            a = A_ACCEPT;
        else
            a = A_NONE;
        if (a != A_NONE)
            return a;
    }
    return A_REJECT;
}

/*
 * A vty login under aaa new-model: the line's list (or default; with no
 * default list, the local users). *priv: the level the session starts at.
 */
int aaa_login(Device *d, const char *list, const char *user, const char *pw, int *priv)
{
    const char *want = list && list[0] ? list : "default";
    int k;
    for (k = 0; k < d->naaa_login; k++)
        if (!strcmp(d->aaa_login[k].name, want))
            break;
    int lvl = 1, a;
    if (k < d->naaa_login)
        a = run_methods(d, d->aaa_login[k].m, d->aaa_login[k].nm, user, pw, &lvl);
    else if (!strcmp(want, "default"))
        a = local_user(d, user, pw, &lvl);
    else
        a = A_REJECT;   /* a list the line names that does not exist */
    *priv = 1;
    if (a != A_ACCEPT)
        return 0;
    /* the level counts only when exec authorization asks for it */
    if (d->naaa_author) {
        int lv = 1;
        if (run_methods(d, d->aaa_author, d->naaa_author, user, pw, &lv) == A_ACCEPT)
            *priv = lv;
    }
    return 1;
}

/* test aaa group tacacs+|radius|NAME USER PASS [legacy|new-code] */
int c_test_aaa(Session *s, char **v, int n, int neg)
{
    (void)neg, (void)n;
    Device *d = s->dev;
    const char *g = v[3];
    int has = 0;
    for (int k = 0; k < d->naaa_srv; k++) {
        int r = d->aaa_srv[k].radius;
        has |= !strcmp(g, "tacacs+") ? !r : !strcmp(g, "radius") ? r : !strcmp(g, d->aaa_srv[k].name);
    }
    if (!d->aaa) {
        out(s, "% AAA must be enabled first: configure 'aaa new-model'\n");
        return 0;
    }
    if (!has) {
        outf(s, "AAA: Warning server group %s is not defined\n", g);
        return 0;
    }
    outf(s, "Attempting authentication test to server-group %s using %s\n", g,
         !strcmp(g, "radius") ? "radius" : !strcmp(g, "tacacs+") ? "tacacs+" : "the group's servers");
    int priv;
    int a = ask_group(d, g, v[4], v[5], &priv);
    if (a == A_ACCEPT)
        out(s, "User was successfully authenticated.\n");
    else if (a == A_REJECT)
        out(s, "User authentication request was rejected by server.\n");
    else
        out(s, "No authoritative response from any server.\n");
    return 0;
}

/* show aaa servers */
int sh_aaa_servers(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    for (int k = 0; k < d->naaa_srv; k++) {
        AaaSrv *x = &d->aaa_srv[k];
        char ip[16];
        ip_str(x->ip, ip);
        PingResult r;
        cap_hold++;         /* a check for the show, not traffic */
        int up = x->ip && net_connect(d, x->ip, x->radius ? P_UDP : P_TCP, x->auth_port, &r) == 0;
        cap_hold--;
        outf(s, "\n%s: id %d, priority %d, host %s, auth-port %d, acct-port %d%s%s\n", x->radius ? "RADIUS" : "TACACS+",
             k + 1, k + 1, ip, x->auth_port, x->acct_port, x->name[0] ? ", hostname " : "", x->name);
        outf(s, "     State: current %s, duration 0s, previous duration 0s\n", up ? "UP" : "DEAD");
        outf(s, "     Dead: total time 0s, count 0\n"
                "     Quarantined: No\n"
                "     Authen: request %ld, timeouts %ld, failover 0, retransmission 0\n"
                "             Response: accept %ld, reject %ld, challenge 0\n", x->req, x->timeout, x->ok, x->rej);
    }
    if (!d->naaa_srv)
        out(s, "\n");
    return 0;
}
