/*
 * Telnet and SSH between devices: a session goes to another device's vty
 * (if it listens, its access-class allows the source, and the login
 * works) and comes back with exit. Usernames, RSA keys, ip ssh version,
 * show ip ssh, show users.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>


/* --- users and keys ------------------------------------------------------------------------------ */

static int user_find(Device *d, const char *name)
{
    for (int k = 0; k < d->nusers; k++)
        if (!strcmp(d->users[k].name, name))
            return k;
    return -1;
}

static int user_ok(Device *d, const char *name, const char *pw)
{
    int k = user_find(d, name);
    if (k < 0)
        return 0;
    if (d->users[k].secret)
        return secret_match(d->users[k].secret, pw);
    return d->users[k].password && !strcmp(d->users[k].password, pw);
}

/* username NAME [privilege N] secret|password [0|5|7] WORD */
int c_username(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    const char *name = v[1];
    int k = user_find(d, name);
    if (neg) {
        if (k >= 0) {
            free(d->users[k].secret);
            free(d->users[k].password);
            d->users[k] = d->users[--d->nusers];
            changed(s);
        }
        return 0;
    }
    if (k < 0) {
        if (d->nusers >= 8) {
            out(s, "% netsim keeps 8 usernames\n");
            return 0;
        }
        k = d->nusers++;
        memset(&d->users[k], 0, sizeof d->users[k]);
        snprintf(d->users[k].name, sizeof d->users[k].name, "%s", name);
        d->users[k].priv = 1;
    }
    int i = 2;
    if (i < n && !strcmp(v[i], "privilege")) {
        d->users[k].priv = atoi(v[i + 1]);
        i += 2;
    }
    if (i >= n)
        return 0;
    if (n - i == 2 && pw_too_short(s, v[n - 1])) {
        if (k == d->nusers - 1 && !d->users[k].secret && !d->users[k].password)
            d->nusers--;
        return 0;
    }
    const char *kind = v[i++];
    const char *type = n - i == 2 ? v[i++] : NULL;
    const char *pw = v[n - 1];
    free(d->users[k].secret);
    free(d->users[k].password);
    d->users[k].secret = d->users[k].password = NULL;
    d->users[k].pw_enc = 0;
    if (!strcmp(kind, "secret")) {
        char e[64];
        if (type && !strcmp(type, "5"))
            snprintf(e, sizeof e, "%s", pw);
        else
            secret_encode(pw, e, sizeof e);
        d->users[k].secret = xstrdup(e);
    } else {
        if (type && !strcmp(type, "7")) {
            char p[128];
            if (type7_decode(pw, p, sizeof p) < 0)
                return 0;
            d->users[k].password = xstrdup(p);
            d->users[k].pw_enc = 1;
        } else {
            d->users[k].password = xstrdup(pw);
            d->users[k].pw_enc = d->password_encryption;
        }
    }
    changed(s);
    return 0;
}

void users_config_text(Buf *b, const Device *d)
{
    for (int k = 0; k < d->nusers; k++) {
        const __typeof__(d->users[0]) *u = &d->users[k];
        buf_printf(b, "username %s", u->name);
        if (u->priv != 1)
            buf_printf(b, " privilege %d", u->priv);
        if (u->secret)
            buf_printf(b, " secret 5 %s\n", u->secret);
        else if (u->pw_enc || d->password_encryption) {
            char e[256];
            type7_encode(u->password ? u->password : "", e, sizeof e);
            buf_printf(b, " password 7 %s\n", e);
        } else
            buf_printf(b, " password 0 %s\n", u->password ? u->password : "");
    }
    if (d->ssh_ver)
        buf_printf(b, "!\nip ssh version %d\n", d->ssh_ver);
}

static void keys_made(Session *s, int bits)
{
    Device *d = s->dev;
    outf(s, "%% Generating %d bit RSA keys, keys will be non-exportable...\n[OK] (elapsed time was %d seconds)\n\n",
         bits, bits >= 2048 ? 3 : 1);
    d->ssh_keys = bits;
    if (s->script != 2)
        dev_log_later(d, 500, "%%SSH-5-ENABLED: SSH %s has been enabled", d->ssh_ver == 2 && bits >= 768 ? "2.0" : "1.99");
    lab_changed();
}

int c_crypto_key(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (!strcmp(d->hostname, "Router") || !strcmp(d->hostname, "Switch")) {
        outf(s, "%% Please define a hostname other than %s.\n", d->hostname);
        return 0;
    }
    if (!d->domain_name) {
        out(s, "% Please define a domain-name first.\n");
        return 0;
    }
    if (n >= 3 && !strcmp(v[2], "zeroize")) {
        if (d->ssh_keys && s->script != 2)
            dev_log_later(d, 300, "%%SSH-5-DISABLED: SSH 1.99 has been disabled");
        d->ssh_keys = 0;
        lab_changed();
        return 0;
    }
    if (d->ssh_keys)
        outf(s, "%% You already have RSA keys defined named %s.%s.\n%% They will be replaced.\n\n", d->hostname,
             d->domain_name);
    outf(s, "The name for the keys will be: %s.%s\n", d->hostname, d->domain_name);
    if (n >= 6) {
        keys_made(s, atoi(v[n - 1]));
        return 0;
    }
    ask(s, ASK_MODULUS, "Choose the size of the key modulus in the range of 360 to 4096 for your\n"
                        "  General Purpose Keys. Choosing a key modulus greater than 512 may take\n"
                        "  a few minutes.\n\nHow many bits in the modulus [512]: ");
    return 0;
}

void modulus_answer(Session *s, const char *a)
{
    int bits = *a ? atoi(a) : 512;
    if (bits < 360 || bits > 4096) {
        out(s, "% A decimal number between 360 and 4096.\n");
        ask(s, ASK_MODULUS, "How many bits in the modulus [512]: ");
        return;
    }
    keys_made(s, bits);
}

int c_ssh_version(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    if (neg) {
        d->ssh_ver = 0;
        changed(s);
        return 0;
    }
    int ver = atoi(v[3]);
    if (ver == 2 && d->ssh_keys < 768 && s->script != 2) {
        out(s, "Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).\n");
        return 0;
    }
    d->ssh_ver = ver;
    changed(s);
    return 0;
}

int sh_ip_ssh(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    const char *ver = d->ssh_ver == 2 ? "2.0" : d->ssh_ver == 1 ? "1.5" : "1.99";
    if (!d->ssh_keys) {
        outf(s, "SSH Disabled - version %s\n%%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).\n",
             ver);
    } else
        outf(s, "SSH Enabled - version %s\n", ver);
    out(s, "Authentication methods:publickey,keyboard-interactive,password\n"
           "Authentication Publickey Algorithms:x509v3-ssh-rsa,ssh-rsa\n"
           "Hostkey Algorithms:x509v3-ssh-rsa,ssh-rsa\n"
           "Encryption Algorithms:aes128-ctr,aes192-ctr,aes256-ctr\n"
           "MAC Algorithms:hmac-sha2-256,hmac-sha2-512,hmac-sha1,hmac-sha1-96\n"
           "Authentication timeout: 120 secs; Authentication retries: 3\n"
           "Minimum expected Diffie Hellman key size : 2048 bits\n");
    return 0;
}

/* --- who is on a device -------------------------------------------------------------------------- */

typedef struct {
    Device *dev;
    Session *s;
    char user[32];
    uint32_t from;
    int line;
} Vty;

static Vty vtys[32];
static int nvty;

static int vty_add(Device *d, Session *s, const char *user, uint32_t from)
{
    int used[16] = { 0 };
    for (int k = 0; k < nvty; k++)
        if (vtys[k].dev == d && vtys[k].line < 16)
            used[vtys[k].line] = 1;
    int line = 0;
    while (line < 16 && used[line])
        line++;
    if (line >= 5 && d->type == DEV_ROUTER)
        return -1;
    if (nvty >= 32)
        return -1;
    vtys[nvty++] = (Vty){ d, s, "", from, line };
    snprintf(vtys[nvty - 1].user, sizeof vtys[0].user, "%s", user);
    return line;
}

static void vty_drop(Session *s, Device *d)
{
    for (int k = 0; k < nvty; k++)
        if (vtys[k].s == s && (!d || vtys[k].dev == d)) {
            vtys[k] = vtys[--nvty];
            k--;
        }
}

void vty_forget_session(Session *s)
{
    vty_drop(s, NULL);
}

int sh_privilege(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    outf(s, "Current privilege level is %d\n", s->mode == M_USER ? 1 : 15);
    return 0;
}

int sh_users(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "    Line       User       Host(s)              Idle       Location\n");
    if (!s->depth)
        out(s, "*  0 con 0                idle                 00:00:00   \n");
    for (int k = 0; k < nvty; k++) {
        if (vtys[k].dev != d)
            continue;
        char ip[16];
        ip_str(vtys[k].from, ip);
        outf(s, "%c%3d vty %-5d %-10s idle                 00:00:00 %s\n", vtys[k].s == s ? '*' : ' ',
             vtys[k].line + (d->type == DEV_ROUTER ? 2 : 1), vtys[k].line, vtys[k].user, ip);
    }
    out(s, "\n  Interface    User               Mode         Idle     Peer Address\n\n");
    return 0;
}

/* --- going there and back ------------------------------------------------------------------------------ */

int vty_login(const Line *l)
{
    return l->login ? l->login : l->no_login ? 0 : 1;
}

/* how a device's vty asks: under aaa new-model always a username, as login local does */
static int dev_login(Device *d)
{
    return d->aaa ? 2 : vty_login(&d->vty);
}

/* the password check: AAA's method list, or the local users, or the line's password */
static int check_pw(Session *s, Device *rd, const char *pw)
{
    if (rd->aaa)
        return aaa_login(rd, rd->vty.auth_list, s->user, pw, &s->aaa_priv);
    if (vty_login(&rd->vty) == 2)
        return user_ok(rd, s->user, pw);
    return rd->vty.password && !strcmp(rd->vty.password, pw);
}

static Device *owner_of(uint32_t ip)
{
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nif; k++)
            if (LAB.devs[i].ifs[k].ip_set && LAB.devs[i].ifs[k].ip == ip && if_up(&LAB.devs[i], k))
                return &LAB.devs[i];
    return NULL;
}

static uint32_t source_toward(Device *d, uint32_t dst)
{
    int ifidx, code;
    uint32_t nh;
    if (route_lookup(d, dst, &ifidx, &nh, &code) < 0)
        return 0;
    return d->ifs[ifidx].ip;
}

/* into the device: the session is now on it */
/* what crosses the wire during a login, for a capture: Telnet's text, SSH's (encrypted) packets */
static void wire(Session *s, int from_server, const char *text)
{
    if (s->conn.open && cap_on())
        net_tcp_send(&s->conn, from_server, TH_PSH | TH_ACK, text, (int)strlen(text));
}

static uint32_t noise_x = 0x9e3779b9;

static void noise(uint8_t *b, int n)
{
    for (int i = 0; i < n; i++) {
        noise_x ^= noise_x << 13, noise_x ^= noise_x >> 17, noise_x ^= noise_x << 5;
        b[i] = (uint8_t)noise_x;
    }
}

/* after the keys: nothing a capture can read, not even the length */
static void wire_sealed(Session *s, int from_server, int len)
{
    if (!s->conn.open || !cap_on())
        return;
    uint8_t b[256];
    noise(b, len);
    b[0] |= 0x80;           /* (an encrypted length, never a believable one) */
    net_tcp_send(&s->conn, from_server, TH_PSH | TH_ACK, b, len);
}

/* an SSH binary packet before the keys: length, padding length, the message, padding */
static int ssh_pkt(uint8_t *b, const uint8_t *msg, int mlen)
{
    int pad = 8 - (5 + mlen) % 8;
    if (pad < 4)
        pad += 8;
    uint32_t len = (uint32_t)(1 + mlen + pad);
    b[0] = (uint8_t)(len >> 24), b[1] = (uint8_t)(len >> 16), b[2] = (uint8_t)(len >> 8), b[3] = (uint8_t)len;
    b[4] = (uint8_t)pad;
    memcpy(b + 5, msg, (size_t)mlen);
    memset(b + 5 + mlen, 0, (size_t)pad);
    return 5 + mlen + pad;
}

static int put_str(uint8_t *b, const void *s, int n)
{
    b[0] = (uint8_t)(n >> 24), b[1] = (uint8_t)(n >> 16), b[2] = (uint8_t)(n >> 8), b[3] = (uint8_t)n;
    memcpy(b + 4, s, (size_t)n);
    return 4 + n;
}

/* the key exchange: each side's algorithms (in the clear), curve25519, then New Keys */
static void wire_kex(Session *s)
{
    if (!s->conn.open || !cap_on())
        return;
    static const char *L[10] = { "curve25519-sha256", "rsa-sha2-256", "aes128-ctr", "aes128-ctr", "hmac-sha2-256",
                                 "hmac-sha2-256", "none", "none", "", "" };
    uint8_t m[900], p[1000];
    for (int side = 0; side < 2; side++) {
        int n = 0;
        m[n++] = 20;                        /* SSH_MSG_KEXINIT */
        noise(m + n, 16);
        n += 16;
        for (int k = 0; k < 10; k++)
            n += put_str(m + n, L[k], (int)strlen(L[k]));
        m[n++] = 0;
        memset(m + n, 0, 4);
        n += 4;
        net_tcp_send(&s->conn, side, TH_PSH | TH_ACK, p, ssh_pkt(p, m, n));
    }
    uint8_t q[32];
    int n = 0;
    m[n++] = 30;                            /* SSH_MSG_KEX_ECDH_INIT */
    noise(q, 32);
    n += put_str(m + n, q, 32);
    net_tcp_send(&s->conn, 0, TH_PSH | TH_ACK, p, ssh_pkt(p, m, n));
    n = 0;
    m[n++] = 31;                            /* SSH_MSG_KEX_ECDH_REPLY: host key, Q_S, signature */
    uint8_t key[300], mod[257], sig[300], blob[256];
    int kn = put_str(key, "ssh-rsa", 7);
    kn += put_str(key + kn, (const uint8_t[]){ 1, 0, 1 }, 3);    /* e = 65537 */
    mod[0] = 0;
    noise(mod + 1, 256);
    mod[1] |= 0x80;
    kn += put_str(key + kn, mod, 257);                          /* n: 2048 bits */
    n += put_str(m + n, key, kn);
    noise(q, 32);
    n += put_str(m + n, q, 32);
    int sn = put_str(sig, "rsa-sha2-256", 12);
    noise(blob, sizeof blob);
    sn += put_str(sig + sn, blob, sizeof blob);
    n += put_str(m + n, sig, sn);
    int len = ssh_pkt(p, m, n);
    uint8_t nk = 21;                        /* SSH_MSG_NEWKEYS, in the same segment */
    len += ssh_pkt(p + len, &nk, 1);
    net_tcp_send(&s->conn, 1, TH_PSH | TH_ACK, p, len);
    net_tcp_send(&s->conn, 0, TH_PSH | TH_ACK, p, ssh_pkt(p, &nk, 1));
}

static void wire_prompt(Session *s, const char *before)
{
    if (!s->conn.open || !cap_on())
        return;
    char t[300];        /* after enter(): the device it is now on, in the mode it is in */
    snprintf(t, sizeof t, "%s%s%s", before, s->dev->hostname, s->mode == M_PRIV ? "#" : ">");
    wire(s, 1, t);
}

static void enter(Session *s)
{
    Device *r = s->rdev;
    if (s->depth >= 4)
        return;
    s->hop[s->depth].dev = s->dev;
    s->hop[s->depth].mode = s->mode;
    s->hop[s->depth].pc = s->pc;
    s->hop[s->depth].logged_in = s->logged_in;
    s->hop[s->depth].to = s->pending_to;
    s->hop[s->depth].ssh = s->pending_ssh;
    s->depth++;
    s->dev = r;
    s->pc = 0;
    s->mode = M_USER;
    int u = user_find(r, s->user);
    if (r->aaa ? s->aaa_priv == 15 : u >= 0 && r->users[u].priv == 15 && vty_login(&r->vty) == 2)
        s->mode = M_PRIV;
    s->logged_in = 1;
    s->from = s->pending_from;
    s->rdev = NULL;
    vty_add(r, s, s->user, s->from);
}

void remote_end(Session *s, const char *why)
{
    if (!s->depth)
        return;
    if (s->conn.open && cap_on())
        net_tcp_close(&s->conn);
    s->conn.open = 0;
    vty_drop(s, s->dev);
    s->depth--;
    uint32_t to = s->hop[s->depth].to;
    int ssh = s->hop[s->depth].ssh;
    s->dev = s->hop[s->depth].dev;
    s->mode = s->hop[s->depth].mode;
    s->pc = s->hop[s->depth].pc;
    s->logged_in = s->hop[s->depth].logged_in;
    s->user[0] = '\0';
    char ip[16];
    ip_str(to, ip);
    if (why) {
        out(s, why);
    } else if (s->pc) {
        if (ssh)
            outf(s, "Connection to %s closed.\n", ip);
        else
            out(s, "\nConnection to host lost.\n");
    } else
        outf(s, "\n[Connection to %s closed by foreign host]\n", ip);
}

/*
 * Connect from the session's device to ip. Prints what the client prints;
 * on success asks for the login (or goes straight in).
 */
static void connect_to(Session *s, uint32_t ip, int ssh, const char *user)
{
    Device *d = s->dev;
    char ips[16];
    ip_str(ip, ips);
    int pc = s->pc;
    if (!pc && !ssh)
        outf(s, "Trying %s ... ", ips);
    PingResult r;
    int st = net_connect(d, ip, P_TCP, ssh ? 22 : 23, &r);
    Device *rd = owner_of(st == 0 && r.from ? r.from : ip);
    if (st == 0 && rd && login_blocked(rd))
        st = 1;     /* quiet mode: every login refused */
    uint32_t from = source_toward(d, ip);
    if (st == 0 && rd && rd->vty.access_class[0]) {
        Packet p = { from, ip, P_TCP, 49152, ssh ? 22 : 23, 0, 0 };
        if (acl_match(rd, rd->vty.access_class, &p, 1) == 0)
            st = 1;
    }
    if (st != 0) {
        int refused = st == 1 || st == 2;
        if (pc && ssh)
            outf(s, "ssh: connect to host %s port 22: %s\n", ips, refused ? "Connection refused" : "Connection timed out");
        else if (pc)
            out(s, "Could not open connection to the host, on port 23: Connect failed\n");
        else
            out(s, refused ? "\n% Connection refused by remote host\n\n"
                           : "\n% Connection timed out; remote host not responding\n\n");
        return;
    }
    if (!rd || rd->type == DEV_PC) {
        out(s, "\n(netsim: connected; this host's own login is not simulated)\n");
        return;
    }
    s->conn = net_last_conn;
    if (ssh) {              /* the versions in the clear, then the key exchange */
        wire(s, 1, "SSH-2.0-Cisco-1.25\r\n");
        wire(s, 0, pc ? "SSH-2.0-OpenSSH_9.6\r\n" : "SSH-2.0-Cisco-1.25\r\n");
        wire_kex(s);
        wire_sealed(s, 0, 52);      /* asking for the user-auth service, sealed already */
        wire_sealed(s, 1, 52);
    }
    s->rdev = rd;
    s->pending_to = ip;
    s->pending_from = from;
    s->pending_ssh = ssh;
    s->pw_tries = 0;
    snprintf(s->user, sizeof s->user, "%s", user ? user : "");
    if (!pc && !ssh)
        out(s, "Open\n");
    Line *l = &rd->vty;
    int login = dev_login(rd);
    if (ssh && login != 2) {
        /* SSH with no local users: the server takes no password */
        if (pc)
            outf(s, "%s@%s: Permission denied (password,keyboard-interactive).\n", user, ips);
        else
            out(s, "% Authentication failed.\n");
        s->rdev = NULL;
        return;
    }
    if (ssh) {
        /* SSH: always a username, checked against the local ones */
        if (pc) {
            char q[200];
            snprintf(q, sizeof q, "%s@%s's password: ", user, ips);
            ask(s, ASK_SSH_PASS, q);
        } else
            ask(s, ASK_SSH_PASS, "Password: ");
        return;
    }
    if (pc)
        out(s, "\n");
    if (rd->banner_motd)
        outf(s, "%s\n", rd->banner_motd);
    if (login == 0) {
        enter(s);
        return;
    }
    if (login == 1 && !l->password) {
        out(s, "\n\nPassword required, but none set\n\n");
        s->rdev = NULL;
        outf(s, pc ? "\nConnection to host lost.\n" : "\n[Connection to %s closed by foreign host]\n", ips);
        return;
    }
    out(s, "\n\nUser Access Verification\n\n");
    if (s->conn.open && cap_on()) {
        char t[600];
        snprintf(t, sizeof t, "%s%s\r\n\r\nUser Access Verification\r\n\r\n%s", rd->banner_motd ? rd->banner_motd : "",
                 rd->banner_motd ? "\r\n" : "", login == 2 ? "Username: " : "Password: ");
        wire(s, 1, t);
    }
    if (login == 2)
        ask(s, ASK_VTY_USER, "Username: ");
    else
        ask(s, ASK_VTY_PASS, "Password: ");
}

void remote_answer(Session *s, int what, const char *a)
{
    Device *rd = s->rdev;
    if (!rd)
        return;
    char ips[16];
    ip_str(s->pending_to, ips);
    switch (what) {
    case ASK_VTY_USER: {
        snprintf(s->user, sizeof s->user, "%s", a);
        char t[300];
        snprintf(t, sizeof t, "%s\r\n", a);
        wire(s, 0, t);
        wire(s, 1, "Password: ");
        ask(s, ASK_VTY_PASS, "Password: ");
        return;
    }
    case ASK_VTY_PASS: {
        char t[300];
        snprintf(t, sizeof t, "%s\r\n", a);      /* Telnet: the password, as typed */
        wire(s, 0, t);
        int ok = check_pw(s, rd, a);
        if (ok) {
            out(s, "\n");
            enter(s);
            wire_prompt(s, "\r\n");
            return;
        }
        wire(s, 1, dev_login(rd) == 2 ? "% Login invalid\r\n\r\nUsername: " : "Password: ");
        login_failed(rd, s->user, s->pending_from, s->pending_ssh ? 22 : 23);
        if (login_blocked(rd)) {
            s->rdev = NULL;
            outf(s, s->pc ? "\nConnection to host lost.\n" : "\n[Connection to %s closed by foreign host]\n", ips);
            return;
        }
        if (++s->pw_tries < 3) {
            if (dev_login(rd) == 2) {
                out(s, "% Login invalid\n\n");
                ask(s, ASK_VTY_USER, "Username: ");
            } else
                ask(s, ASK_VTY_PASS, "Password: ");
            return;
        }
        out(s, "% Bad passwords\n\n");
        s->rdev = NULL;
        outf(s, s->pc ? "\nConnection to host lost.\n" : "\n[Connection to %s closed by foreign host]\n", ips);
        return;
    }
    case ASK_SSH_PASS: {
        wire_sealed(s, 0, 84);      /* the password, inside SSH's encryption */
        int ok = check_pw(s, rd, a);
        wire_sealed(s, 1, ok ? 28 : 44);
        if (!ok) {
            login_failed(rd, s->user, s->pending_from, 22);
            if (login_blocked(rd)) {
                s->rdev = NULL;
                outf(s, s->pc ? "Connection to %s closed by remote host.\n" : "%% Connection to %s closed by remote host\n", ips);
                return;
            }
        }
        if (ok) {
            out(s, "\n");
            if (rd->banner_motd)
                outf(s, "%s\n", rd->banner_motd);
            enter(s);
            return;
        }
        if (++s->pw_tries < 3) {
            if (s->pc) {
                out(s, "Permission denied, please try again.\n");
                char q[200];
                snprintf(q, sizeof q, "%s@%s's password: ", s->user, ips);
                ask(s, ASK_SSH_PASS, q);
            } else {
                ask(s, ASK_SSH_PASS, "Password: ");
            }
            return;
        }
        s->rdev = NULL;
        if (s->pc)
            outf(s, "%s@%s: Permission denied (password,keyboard-interactive).\n", s->user, ips);
        else
            out(s, "% Authentication failed.\n");
        return;
    }
    }
}

/* telnet A.B.C.D (IOS) */
int c_telnet(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    uint32_t ip;
    if (ip_parse(v[1], &ip) < 0 && resolve_name(s, v[1], &ip) < 0)
        return 0;
    connect_to(s, ip, 0, NULL);
    return 0;
}

/* ssh -l USER A.B.C.D, ssh -v 2 -l USER A.B.C.D */
int c_ssh(Session *s, char **v, int n, int neg)
{
    (void)neg;
    uint32_t ip;
    if (ip_parse(v[n - 1], &ip) < 0 && resolve_name(s, v[n - 1], &ip) < 0)
        return 0;
    const char *user = NULL;
    for (int k = 1; k < n - 1; k++)
        if (!strcmp(v[k], "-l"))
            user = v[k + 1];
    connect_to(s, ip, 1, user);
    return 0;
}

/* a PC: telnet IP, ssh user@IP, ssh -l user IP */
int pc_remote(Session *s, char **t, int n)
{
    if (!strcasecmp(t[0], "telnet")) {
        uint32_t ip;
        if (n < 2 || ip_parse(t[1], &ip) < 0) {
            outf(s, "Connecting To %s...Could not open connection to the host, on port 23: Connect failed\n",
                 n > 1 ? t[1] : "");
            return 1;
        }
        if (n > 2 && atoi(t[2]) != 23)
            return 0;       /* another port: the PC's connection test */
        outf(s, "Connecting To %s...", t[1]);
        connect_to(s, ip, 0, NULL);
        return 1;
    }
    if (!strcasecmp(t[0], "ssh")) {
        const char *user = NULL, *host = NULL;
        char buf[64];
        for (int k = 1; k < n; k++) {
            if (!strcmp(t[k], "-l") && k + 1 < n)
                user = t[++k];
            else
                host = t[k];
        }
        if (host && strchr(host, '@')) {
            snprintf(buf, sizeof buf, "%.*s", (int)(strchr(host, '@') - host), host);
            user = buf;
            host = strchr(host, '@') + 1;
        }
        uint32_t ip;
        if (!host || ip_parse(host, &ip) < 0) {
            outf(s, "ssh: Could not resolve hostname %s: No such host is known.\n", host ? host : "");
            return 1;
        }
        connect_to(s, ip, 1, user ? user : "admin");
        return 1;
    }
    return 0;
}
