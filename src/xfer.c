/*
 * SCP and SFTP: copy running-config|startup-config|flash: scp:|sftp: and
 * back (IOS asks for the host, the username, the file names and the
 * password), ip scp server enable (a router takes files from a PC's scp),
 * and the files themselves: a PC's folder (dir, type) and a device's flash.
 *
 * A server is a PC that serves ssh, scp or sftp (TCP 22) with account lines
 * in the lab file, or a router with ip scp server enable: that needs SSH
 * (RSA keys), aaa new-model, and a login whose exec authorization gives
 * privilege 15, as IOS requires.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* --- files ------------------------------------------------------------------------------------------- */

static int file_find(const Device *d, const char *name)
{
    for (int k = 0; k < d->nfiles; k++)
        if (!strcmp(d->files[k].name, name))
            return k;
    return -1;
}

int file_put(Device *d, const char *name, const char *data)
{
    int k = file_find(d, name);
    if (k < 0) {
        if (d->nfiles >= 16)
            return -1;
        k = d->nfiles++;
        snprintf(d->files[k].name, sizeof d->files[k].name, "%s", name);
        d->files[k].data = NULL;
    }
    free(d->files[k].data);
    d->files[k].data = xstrdup(data);
    lab_changed();
    return 0;
}

void files_free(Device *d)
{
    for (int k = 0; k < d->nfiles; k++)
        free(d->files[k].data);
    d->nfiles = 0;
}

/* "flash:/x", "flash:x", "x" -> "x" */
static const char *bare(const char *f)
{
    if (!strncasecmp(f, "flash:", 6))
        f += 6;
    while (*f == '/')
        f++;
    return f;
}

/* PC: dir */
int pc_dir(Session *s)
{
    Device *d = s->dev;
    long total = 0;
    out(s, " Volume in drive C has no label.\n Volume Serial Number is 1A2B-3C4D\n\n Directory of C:\\Users\\netsim\n\n");
    for (int k = 0; k < d->nfiles; k++) {
        size_t l = strlen(d->files[k].data);
        total += (long)l;
        outf(s, "03/01/2026  09:00 AM %17zu %s\n", l, d->files[k].name);
    }
    outf(s, "%15d File(s) %14ld bytes\n", d->nfiles, total);
    out(s, "               0 Dir(s)  52,428,800,000 bytes free\n");
    return 0;
}

/* PC: type FILE */
int pc_type_file(Session *s, const char *name)
{
    int k = file_find(s->dev, name);
    if (k < 0)
        return 0;
    out(s, s->dev->files[k].data);
    if (s->dev->files[k].data[0] && s->dev->files[k].data[strlen(s->dev->files[k].data) - 1] != '\n')
        out(s, "\n");
    return 1;
}

/* the flash files show flash: and dir add after their fixed ones */
void flash_files(Session *s, int first)
{
    Device *d = s->dev;
    for (int k = 0; k < d->nfiles; k++)
        outf(s, "%5d  -rwx     %4zu   Mar 1 1993 00:09:%02d +00:00  %s\n", first + k, strlen(d->files[k].data),
             10 + k, d->files[k].name);
}

/* ip scp server enable */
int c_scp_server(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    s->dev->scp_server = !neg;
    changed(s);
    return 0;
}

/* --- reaching a server -------------------------------------------------------------------------------- */

static Device *owner(uint32_t ip)
{
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nif; k++)
            if (LAB.devs[i].ifs[k].ip_set && LAB.devs[i].ifs[k].ip == ip && if_up(&LAB.devs[i], k))
                return &LAB.devs[i];
    return NULL;
}

enum { X_OK, X_TIMEOUT, X_REFUSED, X_DENIED, X_NOFILE, X_CLOSED };

/* a login on the server for scp/sftp: X_OK, or why not */
static int server_login(Device *from, uint32_t ip, int sftp, const char *user, const char *pw, Device **srv)
{
    PingResult r;
    int c = net_connect(from, ip, P_TCP, 22, &r);
    if (c != 0)
        return c == 1 ? X_REFUSED : X_TIMEOUT;
    Device *sv = owner(ip);
    if (!sv)
        return X_TIMEOUT;
    *srv = sv;
    if (sv->type == DEV_PC) {
        for (int k = 0; k < sv->naccts; k++)
            if (!strcmp(sv->accts[k].name, user))
                return strcmp(sv->accts[k].pw, pw) ? X_DENIED : X_OK;
        return X_DENIED;
    }
    /* a router or switch: SCP only, and only as IOS allows it */
    if (sftp || !sv->scp_server || !sv->ssh_keys)
        return X_CLOSED;
    int priv = 1;
    if (!sv->aaa || !aaa_login(sv, "", user, pw, &priv))
        return X_DENIED;
    return priv == 15 ? X_OK : X_CLOSED;
}

static const char *why(int x)
{
    switch (x) {
    case X_TIMEOUT: return "Timed out";
    case X_REFUSED: return "Connection refused by remote host";
    case X_DENIED: return "Permission denied";
    case X_NOFILE: return "No such file or directory";
    default: return "Connection closed by remote host";
    }
}

/* --- copy ... scp:|sftp: (IOS) ------------------------------------------------------------------------- */

static void lower(char *o, const char *i, size_t n)
{
    size_t k = 0;
    for (; i[k] && k + 1 < n; k++)
        o[k] = (char)tolower((unsigned char)i[k]);
    o[k] = '\0';
}

/*
 * copy running-config|startup-config scp:|sftp:   copy flash: scp:|sftp:
 * copy scp:|sftp: running-config|startup-config|flash:
 */
int c_copy_xfer(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    const char *a = v[1], *b = v[2];
    s->xf_up = !strncmp(b, "scp", 3) || !strncmp(b, "sftp", 4);
    const char *proto = s->xf_up ? b : a, *local = s->xf_up ? a : b;
    s->xf_sftp = !strncmp(proto, "sftp", 4);
    s->xf_what = !strncmp(local, "running", 7) ? 0 : !strncmp(local, "startup", 7) ? 1 : 2;
    s->xf_host[0] = s->xf_user[0] = s->xf_rfile[0] = s->xf_lfile[0] = '\0';
    if (!strncmp(a, "flash", 5) && strncmp(b, "scp", 3) && strncmp(b, "sftp", 4)) {
        /* copy flash: running-config|startup-config */
        s->xf_what = !strncmp(b, "running", 7) ? 0 : 1;
        ask(s, ASK_XF_LOCALSRC, "Source filename []? ");
        return 0;
    }
    if (s->xf_up && s->xf_what == 2) {
        ask(s, ASK_XF_FLASHSRC, "Source filename []? ");
        return 0;
    }
    ask(s, ASK_XF_HOST, "Address or name of remote host []? ");
    return 0;
}

static void say_url(Session *s, char *u, size_t n)
{
    snprintf(u, n, "%s://%s@%s/%s", s->xf_sftp ? "sftp" : "scp", s->xf_user, s->xf_host, s->xf_rfile);
}

static void transfer(Session *s, const char *pw)
{
    Device *d = s->dev;
    uint32_t ip;
    char url[256];
    say_url(s, url, sizeof url);
    if (ip_parse(s->xf_host, &ip) < 0 && dns_resolve(d, s->xf_host, &ip, &(uint32_t){0}) != 0) {
        outf(s, "%%Error parsing filename (Bad host name: %s)\n", s->xf_host);
        return;
    }
    Device *sv = NULL;
    int x = server_login(d, ip, s->xf_sftp, s->xf_user, pw, &sv);
    if (x != X_OK) {
        outf(s, "%%Error opening %s (%s)\n", url, why(x));
        return;
    }
    if (s->xf_up) {
        char *text;
        if (s->xf_what == 0)
            text = config_text(d);
        else if (s->xf_what == 1)
            text = xstrdup(d->startup ? d->startup : "");
        else {
            int k = file_find(d, s->xf_lfile);
            text = xstrdup(k >= 0 ? d->files[k].data : "");
        }
        const char *dest = sv->type == DEV_PC ? s->xf_rfile : bare(s->xf_rfile);
        if (file_put(sv, dest, text) < 0) {
            outf(s, "%%Error opening %s (No space left on device)\n", url);
            free(text);
            return;
        }
        if (!s->xf_sftp)
            outf(s, " Sink: C0644 %zu %s\n", strlen(text), s->xf_rfile);
        outf(s, "!\n%zu bytes copied in 0.512 secs (%zu bytes/sec)\n", strlen(text), strlen(text) * 2);
        free(text);
        return;
    }
    int k = file_find(sv, sv->type == DEV_PC ? s->xf_rfile : bare(s->xf_rfile));
    if (k < 0) {
        outf(s, "%%Error opening %s (%s)\n", url, why(X_NOFILE));
        return;
    }
    const char *data = sv->files[k].data;
    size_t len = strlen(data);
    if (s->xf_what == 0) {
        cli_apply_config(d, data);
        d->config_changed = 1;
        lab_changed();
    } else if (s->xf_what == 1) {
        free(d->startup);
        d->startup = xstrdup(data);
        lab_changed();
    } else if (file_put(d, bare(s->xf_lfile), data) < 0) {
        out(s, "%Error copying (No space left on device)\n");
        return;
    }
    if (!s->xf_sftp)
        outf(s, " Sending file modes: C0644 %zu %s\n", len, s->xf_rfile);
    outf(s, "!\n%zu bytes copied in 0.402 secs (%zu bytes/sec)\n", len, len * 2);
}

void xfer_answer(Session *s, int what, const char *a)
{
    Device *d = s->dev;
    char def[128];
    switch (what) {
    case ASK_XF_FLASHSRC:
        if (!*a || file_find(d, bare(a)) < 0) {
            outf(s, "%%Error opening flash:%s (No such file or directory)\n", bare(a));
            return;
        }
        snprintf(s->xf_lfile, sizeof s->xf_lfile, "%s", bare(a));
        ask(s, ASK_XF_HOST, "Address or name of remote host []? ");
        return;
    case ASK_XF_HOST:
        if (!*a) {
            out(s, "%Error parsing filename (Bad host name)\n");
            return;
        }
        snprintf(s->xf_host, sizeof s->xf_host, "%s", a);
        snprintf(def, sizeof def, "%s username [%s]? ", s->xf_up ? "Destination" : "Source", d->hostname);
        ask(s, ASK_XF_USER, def);
        return;
    case ASK_XF_USER:
        snprintf(s->xf_user, sizeof s->xf_user, "%s", *a ? a : d->hostname);
        if (s->xf_up) {
            char low[64];
            lower(low, d->hostname, sizeof low);
            if (s->xf_what == 2)
                snprintf(s->xf_rfile, sizeof s->xf_rfile, "%s", s->xf_lfile);
            else
                snprintf(s->xf_rfile, sizeof s->xf_rfile, "%s-confg", low);
            snprintf(def, sizeof def, "Destination filename [%s]? ", s->xf_rfile);
            ask(s, ASK_XF_DST, def);
        } else
            ask(s, ASK_XF_SRC, "Source filename []? ");
        return;
    case ASK_XF_SRC:
        if (!*a) {
            out(s, "%Error parsing filename (No such file or directory)\n");
            return;
        }
        snprintf(s->xf_rfile, sizeof s->xf_rfile, "%s", a);
        snprintf(def, sizeof def, "Destination filename [%s]? ",
                 s->xf_what == 0 ? "running-config" : s->xf_what == 1 ? "startup-config" : bare(a));
        ask(s, ASK_XF_DST, def);
        return;
    case ASK_XF_DST:
        if (s->xf_up) {
            if (*a)
                snprintf(s->xf_rfile, sizeof s->xf_rfile, "%s", a);
            if (!s->xf_sftp)
                outf(s, "Writing %s ", s->xf_rfile);
        } else if (s->xf_what == 2)
            snprintf(s->xf_lfile, sizeof s->xf_lfile, "%s", *a ? bare(a) : bare(s->xf_rfile));
        ask(s, ASK_XF_PASS, "Password: ");
        return;
    case ASK_XF_PASS:
        out(s, "\n");
        transfer(s, a);
        return;
    case ASK_XF_PCPASS:
        pc_scp_finish(s, a);
        return;
    case ASK_XF_LOCALSRC:
        if (!*a || file_find(d, bare(a)) < 0) {
            outf(s, "%%Error opening flash:%s (No such file or directory)\n", bare(a));
            return;
        }
        snprintf(s->xf_lfile, sizeof s->xf_lfile, "%s", bare(a));
        snprintf(def, sizeof def, "Destination filename [%s]? ", s->xf_what ? "startup-config" : "running-config");
        ask(s, ASK_XF_LOCALDST, def);
        return;
    case ASK_XF_LOCALDST: {
        const char *data = d->files[file_find(d, s->xf_lfile)].data;
        if (s->xf_what == 0) {
            cli_apply_config(d, data);
            d->config_changed = 1;
        } else {
            free(d->startup);
            d->startup = xstrdup(data);
        }
        lab_changed();
        outf(s, "%zu bytes copied in 0.124 secs (%zu bytes/sec)\n", strlen(data), strlen(data) * 8);
        return;
    }
    }
}

/* --- a PC's scp: scp FILE user@host:PATH | scp user@host:PATH FILE --------------------------------------- */

/* user@host:path -> its parts; 0 if it is not remote */
static int remote_spec(const char *t, char *user, char *host, char *path)
{
    const char *at = strchr(t, '@'), *colon = at ? strchr(at, ':') : NULL;
    if (!at || !colon)
        return 0;
    snprintf(user, 64, "%.*s", (int)(at - t), t);
    snprintf(host, 64, "%.*s", (int)(colon - at - 1), at + 1);
    snprintf(path, 80, "%s", colon + 1);
    return 1;
}

int pc_scp(Session *s, char **t, int n)
{
    char user[64], host[64], path[80];
    if (n != 3) {
        out(s, "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n"
               "           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n"
               "           [-P port] [-S program] [-X sftp_option] source ... target\n");
        return 0;
    }
    int up = remote_spec(t[2], user, host, path);
    if (!up && !remote_spec(t[1], user, host, path)) {
        outf(s, "%s: No such file or directory\n", t[1]);
        return 0;
    }
    if (up && file_find(s->dev, t[1]) < 0) {
        outf(s, "CreateFile %s failed with error code 2\n", t[1]);
        return 0;
    }
    s->xf_up = up;
    s->xf_sftp = 0;
    snprintf(s->xf_user, sizeof s->xf_user, "%s", user);
    snprintf(s->xf_host, sizeof s->xf_host, "%s", host);
    snprintf(s->xf_rfile, sizeof s->xf_rfile, "%s", path);
    snprintf(s->xf_lfile, sizeof s->xf_lfile, "%s", up ? t[1] : t[2]);
    uint32_t ip;
    if (ip_parse(host, &ip) < 0 && dns_resolve(s->dev, host, &ip, &(uint32_t){0}) != 0) {
        outf(s, "ssh: Could not resolve hostname %s: No such host is known.\nlost connection\n", host);
        return 0;
    }
    PingResult r;
    int c = net_connect(s->dev, ip, P_TCP, 22, &r);
    if (c != 0) {
        outf(s, "ssh: connect to host %s port 22: %s\nlost connection\n", host,
             c == 1 ? "Connection refused" : "Connection timed out");
        return 0;
    }
    char q[160];
    snprintf(q, sizeof q, "%s@%s's password: ", user, host);
    ask(s, ASK_XF_PCPASS, q);
    return 0;
}

static int is_running(const char *p)
{
    return !strcasecmp(p, "running-config") || !strcasecmp(p, "system:running-config") ||
           !strcasecmp(p, "system:/running-config");
}

void pc_scp_finish(Session *s, const char *pw)
{
    uint32_t ip;
    if (ip_parse(s->xf_host, &ip) < 0)
        dns_resolve(s->dev, s->xf_host, &ip, &(uint32_t){0});
    Device *sv = NULL;
    int x = server_login(s->dev, ip, 0, s->xf_user, pw, &sv);
    if (x == X_DENIED) {
        outf(s, "%s@%s: Permission denied (password,keyboard-interactive).\nlost connection\n", s->xf_user, s->xf_host);
        return;
    }
    if (x != X_OK) {
        out(s, "lost connection\n");
        return;
    }
    const char *rpath = sv->type == DEV_PC ? s->xf_rfile : bare(s->xf_rfile);
    if (s->xf_up) {
        int k = file_find(s->dev, s->xf_lfile);
        const char *data = s->dev->files[k].data;
        if (sv->type != DEV_PC && is_running(s->xf_rfile)) {
            cli_apply_config(sv, data);
            sv->config_changed = 1;
            lab_changed();
        } else if (file_put(sv, rpath, data) < 0) {
            out(s, "scp: write failed\n");
            return;
        }
        outf(s, "%-40s 100%% %5zu     1.2KB/s   00:00\n", s->xf_lfile, strlen(data));
        return;
    }
    char *data;
    if (sv->type != DEV_PC && is_running(s->xf_rfile))
        data = config_text(sv);
    else {
        int k = file_find(sv, rpath);
        if (k < 0) {
            outf(s, "scp: %s: No such file or directory\n", s->xf_rfile);
            return;
        }
        data = xstrdup(sv->files[k].data);
    }
    file_put(s->dev, s->xf_lfile, data);
    outf(s, "%-40s 100%% %5zu     1.2KB/s   00:00\n", s->xf_lfile, strlen(data));
    free(data);
}
