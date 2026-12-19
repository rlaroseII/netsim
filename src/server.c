/*
 * The daemon: one per user, holding the lab. Clients connect to a Unix
 * socket and say what they want in their first line:
 *
 *   CONSOLE dev      a console: raw keys in, terminal output back
 *   EXEC dev         the rest of what they send (until EOF) is typed in
 *                    privileged mode; the output comes back
 *   LOAD path        load a lab file (every console is closed)
 *   RESET [dev]      back to the lab file's state
 *   STATUS           the lab and its devices
 *   DIAGRAM w color  the lab drawn
 *   PATH             the last ping's path
 *   STOP             save and quit
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

extern int net_quiet;

enum { C_NEW, C_CONSOLE, C_EXEC };

typedef struct {
    int fd;
    int kind;
    Buf in;                 /* C_NEW: the first line; C_EXEC: the commands */
    Session *s;
    int dev;
    int done;
} Client;

#define MAX_CLIENTS 64
static Client clients[MAX_CLIENTS];
static int nclients;
static int listen_fd = -1;
static int stopping;
static int dirty;
static long long dirty_at;

typedef struct {
    long long due;
    int dev;
    char *msg;
} Pending;

static Pending *pend;
static int npend;

static long long now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

const char *sock_path(void)
{
    static char p[256];
    const char *rt = getenv("NETSIM_SOCKET");
    if (rt && *rt) {
        snprintf(p, sizeof p, "%s", rt);
        return p;
    }
    rt = getenv("XDG_RUNTIME_DIR");
    if (rt && *rt)
        snprintf(p, sizeof p, "%s/netsim.sock", rt);
    else
        snprintf(p, sizeof p, "/tmp/netsim-%d.sock", (int)getuid());
    return p;
}

void lab_changed(void)
{
    stp_changed();
    if (!dirty)
        dirty_at = now_ms();
    dirty = 1;
}

/* --- device messages ------------------------------------------------------------------------- */

void dev_log_later(Device *d, int ms, const char *fmt, ...)
{
    if (net_quiet)
        return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    server_after(d, ms, msg);
}

void dev_log(Device *d, const char *fmt, ...)
{
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    server_after(d, 0, msg);
}

void server_after(Device *d, int ms, const char *msg)
{
    long long due = now_ms() + ms;
    /* keep a device's messages in order */
    for (int i = 0; i < npend; i++)
        if (pend[i].dev == dev_index(d) && pend[i].due > due)
            due = pend[i].due;
    pend = xrealloc(pend, (size_t)(npend + 1) * sizeof *pend);
    pend[npend++] = (Pending){ due, dev_index(d), xstrdup(msg) };
}

static void flush_client(Client *c);

/* a message on every console of d, as IOS prints it */
void server_broadcast(Device *d, const char *msg)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    localtime_r(&tv.tv_sec, &tm);
    char ts[64];
    strftime(ts, sizeof ts, "*%b %e %H:%M:%S", &tm);
    {
        char stamped[700];
        snprintf(stamped, sizeof stamped, "%s.%03ld: %s", ts, (long)tv.tv_usec / 1000, msg);
        log_deliver(d, stamped, msg);
    }
    if (!log_console_ok(d, msg))
        return;
    for (int i = 0; i < nclients; i++) {
        Client *c = &clients[i];
        if (c->kind != C_CONSOLE || c->dev != dev_index(d) || !c->s || c->s->pc)
            continue;
        Session *s = c->s;
        if (!s->col0)
            sess_out(s, "\n");
        sess_printf(s, "%s.%03ld: %s\n", ts, (long)tv.tv_usec / 1000, msg);
        /* logging synchronous: the prompt and what was typed, again */
        if (d->con.logging_sync && s->logged_in && !s->waiting_return && !s->more && !s->asking) {
            cli_prompt(s);
            char tmp[512];
            snprintf(tmp, sizeof tmp, "%.*s", s->len, s->line);
            sess_out(s, tmp);
            for (int k = s->pos; k < s->len; k++)
                sess_out(s, "\b");
        }
        flush_client(c);
    }
}

/* --- reload ------------------------------------------------------------------------------------- */

static void boot_text(Session *s, Device *d)
{
    if (d->type == DEV_ROUTER)
        sess_out(s, "\n%SYS-5-RELOAD: Reload requested by console. Reload Reason: Reload Command.\n"
                    "System Bootstrap, Version 15.0(1r)M15, RELEASE SOFTWARE (fc1)\n\n"
                    "Initializing memory for ECC\n..\nc2911 platform with 524288 Kbytes of main memory\n"
                    "Main memory is configured to 72 bit mode with ECC enabled\n\n"
                    "Readonly ROMMON initialized\n"
                    "program load complete, entry point: 0x80803000, size: 0x1b340\n"
                    "Self decompressing the image : ##########################################"
                    "################################# [OK]\n\n"
                    "Cisco CISCO2911/K9 (revision 1.0) with 491520K/32768K bytes of memory.\n"
                    "3 Gigabit Ethernet interfaces\n\n");
    else
        sess_out(s, "\n%SYS-5-RELOAD: Reload requested by console. Reload Reason: Reload command.\n"
                    "C2960 Boot Loader (C2960-HBOOT-M) Version 12.2(53r)SEY3, RELEASE SOFTWARE (fc1)\n"
                    "Initializing flashfs...\nflashfs[0]: 600 files, 19 directories\n"
                    "Loading \"flash:/c2960-lanbasek9-mz.150-2.SE4.bin\"...@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
                    "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nFile \"flash:/c2960-lanbasek9-mz.150-2.SE4.bin\" uncompressed "
                    "and installed, entry point: 0x3000\nexecuting...\n\n"
                    "cisco WS-C2960-24TT-L (PowerPC405) processor (revision B0) with 65536K bytes of memory.\n"
                    "24 FastEthernet interfaces\n2 Gigabit Ethernet interfaces\n\n");
}

void do_reload(Device *d)
{
    net_quiet = 1;
    boot_apply(d, d->startup);
    net_quiet = 0;
    d->config_changed = 0;
    d->booted = time(NULL);
    d->narp = d->nmacs = 0;
    for (int i = 0; i < npend; i++)
        if (pend[i].dev == dev_index(d))
            pend[i].due = -1;       /* dropped: the box restarted */
    lab_changed();
    for (int i = 0; i < nclients; i++) {
        Client *c = &clients[i];
        if (c->kind != C_CONSOLE || c->dev != dev_index(d) || !c->s)
            continue;
        Session *s = c->s;
        s->mode = M_USER;
        s->logged_in = 0;
        s->len = s->pos = 0;
        s->more = 0;
        buf_free(&s->pending);
        boot_text(s, d);
        if (!d->startup) {
            sess_out(s, "\n         --- System Configuration Dialog ---\n\n"
                        "Would you like to enter the initial configuration dialog? [yes/no]: ");
            s->asking = ASK_SETUP;
        } else {
            sess_out(s, "\nPress RETURN to get started!\n\n");
            s->waiting_return = 1;
        }
        flush_client(c);
    }
}

void cli_setup_answer(Session *s, const char *a)
{
    if (!strncasecmp(a, "yes", strlen(a)) && *a) {
        sess_out(s, "\n% netsim does not simulate the setup dialog: configure by hand.\n");
    } else if (*a && strncasecmp(a, "no", strlen(a))) {
        sess_out(s, "% Please answer 'yes' or 'no'.\n"
                    "Would you like to enter the initial configuration dialog? [yes/no]: ");
        s->asking = ASK_SETUP;
        return;
    }
    sess_out(s, "\n\nPress RETURN to get started!\n\n");
    s->waiting_return = 1;
}

/* --- clients ------------------------------------------------------------------------------------- */

static void flush_client(Client *c)
{
    if (!c->s || !c->s->out.len)
        return;
    const char *p = c->s->out.s;
    size_t left = c->s->out.len;
    while (left) {
        ssize_t w = write(c->fd, p, left);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN) {
                /* the client is slow: wait for it */
                struct pollfd pf = { c->fd, POLLOUT, 0 };
                if (poll(&pf, 1, 2000) <= 0)
                    break;
                continue;
            }
            c->done = 1;
            break;
        }
        p += w;
        left -= (size_t)w;
    }
    buf_free(&c->s->out);
}

static void write_all(int fd, const char *s, size_t n)
{
    while (n) {
        ssize_t w = write(fd, s, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN) {
                struct pollfd pf = { fd, POLLOUT, 0 };
                poll(&pf, 1, 2000);
                continue;
            }
            return;
        }
        s += w;
        n -= (size_t)w;
    }
}

static void reply(Client *c, const char *fmt, ...)
{
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    write_all(c->fd, buf, strlen(buf));
}

static Session *session_new(int fd, Device *d, int script)
{
    Session *s = xcalloc(1, sizeof *s);
    s->fd = fd;
    s->dev = d;
    s->script = script;
    s->pc = d->type == DEV_PC;
    s->term_length = 24;
    s->term_width = 80;
    s->col0 = 1;
    s->mode = script ? M_PRIV : M_USER;
    return s;
}

static void session_free(Session *s)
{
    vty_forget_session(s);
    if (!s)
        return;
    cap_session_gone(s);
    for (int i = 0; i < s->nhist; i++)
        free(s->hist[i]);
    buf_free(&s->out);
    buf_free(&s->pending);
    buf_free(&s->cmdout);
    free(s);
}

static void close_client(int i)
{
    Client *c = &clients[i];
    close(c->fd);
    buf_free(&c->in);
    session_free(c->s);
    clients[i] = clients[--nclients];
}

static void close_consoles(const char *why)
{
    for (int i = 0; i < nclients; i++)
        if (clients[i].kind == C_CONSOLE) {
            reply(&clients[i], "\r\n[netsim: %s]\r\n", why);
            clients[i].done = 1;
        }
}

char *diagram_text(int width, int color);

static void status(Client *c)
{
    if (!LAB.name) {
        reply(c, "no lab loaded\n");
        return;
    }
    reply(c, "lab %s\nfile %s\n", LAB.name, LAB.file ? LAB.file : "-");
    for (int i = 0; i < LAB.ndev; i++) {
        Device *d = &LAB.devs[i];
        int consoles = 0;
        for (int k = 0; k < nclients; k++)
            if (clients[k].kind == C_CONSOLE && clients[k].dev == i)
                consoles++;
        reply(c, "device %s %s hostname %s%s%s\n", d->name,
              d->type == DEV_ROUTER ? "router" : d->type == DEV_SWITCH ? "switch" : "pc", d->hostname,
              d->config_changed ? " unsaved" : "", consoles ? " console" : "");
    }
}

static void run_exec(Client *c)
{
    Device *d = &LAB.devs[c->dev];
    Session *s = session_new(c->fd, d, 1);
    c->s = s;
    char *text = c->in.s ? c->in.s : (char *)"";
    for (char *line = text, *next; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next)
            *next++ = '\0';
        size_t l = strlen(line);
        if (l && line[l - 1] == '\r')
            line[--l] = '\0';
        if (s->asking) {
            cli_answer(s, line);
        } else if (s->pc) {
            pc_run_line(s, line);
        } else {
            cli_exec_line(s, line);
        }
        sess_out(s, s->cmdout.s ? s->cmdout.s : "");
        buf_free(&s->cmdout);
        if (s->closing)
            break;
    }
    /* a question nobody answered: the default, as Enter would */
    for (int guard = 0; s->asking && guard < 5; guard++) {
        cli_answer(s, "");
        sess_out(s, s->cmdout.s ? s->cmdout.s : "");
        buf_free(&s->cmdout);
    }
    flush_client(c);
    c->done = 1;
}

static void first_line(Client *c, char *line)
{
    char cmd[16] = "", arg[1200] = "";
    sscanf(line, "%15s %1199[^\n]", cmd, arg);
    if (!strcmp(cmd, "CONSOLE") || !strcmp(cmd, "EXEC")) {
        Device *d = dev_find(arg);
        if (!d) {
            reply(c, "ERR %s\n", LAB.ndev ? "no such device" : "no lab loaded");
            c->done = 1;
            return;
        }
        c->dev = dev_index(d);
        reply(c, "OK\n");
        if (!strcmp(cmd, "EXEC")) {
            c->kind = C_EXEC;
            buf_free(&c->in);
            return;
        }
        c->kind = C_CONSOLE;
        c->s = session_new(c->fd, d, 0);
        if (d->type == DEV_PC) {
            pc_begin(c->s);
        } else {
            c->s->waiting_return = 1;
            sess_printf(c->s, "\n%s con0 is now available\n\n\n\n\n\nPress RETURN to get started.\n\n", d->hostname);
        }
        flush_client(c);
    } else if (!strcmp(cmd, "LOAD")) {
        char err[400];
        close_consoles("the lab was replaced");
        cap_reset();
        net_quiet = 1;
        int rc = lab_load(arg, err, sizeof err);
        net_quiet = 0;
        npend = 0;
        if (rc < 0)
            reply(c, "ERR %s\n", err);
        else {
            reply(c, "OK %s\n", LAB.name);
            lab_changed();
        }
        c->done = 1;
    } else if (!strcmp(cmd, "RESET")) {
        if (!LAB.file) {
            reply(c, "ERR no lab loaded\n");
        } else {
            char path[1024], err[400];
            snprintf(path, sizeof path, "%s", LAB.file);
            close_consoles("the lab was reset");
            cap_reset();
            net_quiet = 1;
            int rc = lab_load(path, err, sizeof err);
            net_quiet = 0;
            npend = 0;
            reply(c, rc < 0 ? "ERR %s\n" : "OK\n", err);
            lab_changed();
        }
        c->done = 1;
    } else if (!strcmp(cmd, "STATUS")) {
        status(c);
        c->done = 1;
    } else if (!strcmp(cmd, "DIAGRAM")) {
        int w = 80, color = 0;
        sscanf(arg, "%d %d", &w, &color);
        char *t = diagram_text(w, color);
        write_all(c->fd, t, strlen(t));
        free(t);
        c->done = 1;
    } else if (!strcmp(cmd, "PLUG") || !strcmp(cmd, "UNPLUG")) {
        char a[64] = "", ia[32] = "", b[64] = "", ib[32] = "", err[200] = "";
        int got = sscanf(arg, "%63s %31s %63s %31s", a, ia, b, ib);
        unsigned char *before = xmalloc((size_t)(LAB.ndev ? LAB.ndev : 1) * MAX_IF);
        if_snapshot(before);
        void *ob = ospf_snapshot();
        hsrp_snapshot();
        int rc = !strcmp(cmd, "PLUG") ? (got == 4 ? lab_cable(a, ia, b, ib, err, sizeof err)
                                                  : (snprintf(err, sizeof err, "plug DEV PORT DEV PORT"), -1))
                                      : (got >= 2 ? lab_cable(a, ia, NULL, NULL, err, sizeof err)
                                                  : (snprintf(err, sizeof err, "unplug DEV PORT"), -1));
        lab_changed();
        if_report(before);
        ospf_report(ob);
        stp_guards();
        hsrp_report();
        free(before);
        reply(c, rc < 0 ? "ERR %s\n" : "OK\n", err);
        c->done = 1;
    } else if (!strcmp(cmd, "CAPTURE")) {
        Buf o = { 0 };
        cap_host(arg, &o);
        write_all(c->fd, o.s ? o.s : "", o.len);
        buf_free(&o);
        c->done = 1;
    } else if (!strcmp(cmd, "PATH")) {
        reply(c, "%s\n", LAB.last_path ? LAB.last_path : "");
        c->done = 1;
    } else if (!strcmp(cmd, "STOP")) {
        reply(c, "OK\n");
        c->done = 1;
        stopping = 1;
    } else {
        reply(c, "ERR what?\n");
        c->done = 1;
    }
}

static void client_input(Client *c, const char *data, size_t n)
{
    if (c->kind == C_CONSOLE) {
        for (size_t i = 0; i < n && !c->done; i++) {
            Session *s = c->s;
            if (s->asking == ASK_SETUP) {
                /* the setup dialog: a line, typed */
                unsigned char ch = (unsigned char)data[i];
                if (ch == '\r' || ch == '\n') {
                    if (ch == '\n' && s->escbuf[0] == '\r') {
                        s->escbuf[0] = 0;
                        continue;
                    }
                    s->escbuf[0] = (char)ch;
                    s->line[s->len] = '\0';
                    sess_out(s, "\n");
                    s->asking = 0;
                    char a[512];
                    snprintf(a, sizeof a, "%s", s->line);
                    s->len = s->pos = 0;
                    cli_setup_answer(s, a);
                } else if ((ch == 0x7f || ch == 8) && s->len) {
                    s->len--;
                    sess_out(s, "\b \b");
                } else if (ch >= 0x20 && s->len < 500) {
                    s->line[s->len++] = (char)ch;
                    char e[2] = { (char)ch, 0 };
                    sess_out(s, e);
                }
                continue;
            }
            cli_key(s, (unsigned char)data[i]);
            if (s->closing)
                c->done = 1;
        }
        flush_client(c);
        return;
    }
    buf_add(&c->in, data, n);
    if (c->kind == C_NEW) {
        char *nl = memchr(c->in.s, '\n', c->in.len);
        if (!nl)
            return;
        *nl = '\0';
        char *line = xstrdup(c->in.s);
        size_t rest = c->in.len - (size_t)(nl + 1 - c->in.s);
        char *more = xstrndup(nl + 1, rest);
        buf_free(&c->in);
        first_line(c, line);
        free(line);
        if (rest && !c->done)
            client_input(c, more, rest);
        free(more);
    }
}

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

int server_run(int foreground)
{
    const char *path = sock_path();
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("netsim: socket");
        return 1;
    }
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    unlink(path);
    if (bind(listen_fd, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(listen_fd, 16) < 0) {
        fprintf(stderr, "netsim: %s: %s\n", path, strerror(errno));
        return 1;
    }
    chmod(path, 0600);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    (void)foreground;
    srand((unsigned)time(NULL));
    while (!stopping) {
        struct pollfd pf[MAX_CLIENTS + 1];
        pf[0] = (struct pollfd){ listen_fd, POLLIN, 0 };
        for (int i = 0; i < nclients; i++)
            pf[i + 1] = (struct pollfd){ clients[i].fd, POLLIN, 0 };
        long long now = now_ms();
        int timeout = 1000;
        for (int i = 0; i < npend; i++)
            if (pend[i].due >= 0 && pend[i].due - now < timeout)
                timeout = (int)(pend[i].due - now);
        if (timeout < 0)
            timeout = 0;
        int r = poll(pf, (nfds_t)nclients + 1, timeout);
        if (r < 0 && errno != EINTR)
            break;
        if (r > 0 && (pf[0].revents & POLLIN)) {
            int fd = accept(listen_fd, NULL, NULL);
            if (fd >= 0) {
                if (nclients == MAX_CLIENTS) {
                    close(fd);
                } else {
                    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
                    clients[nclients++] = (Client){ .fd = fd, .kind = C_NEW };
                }
            }
        }
        int n = nclients;
        for (int i = 0; i < n && i < nclients; i++) {
            if (!(pf[i + 1].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            Client *c = &clients[i];
            char buf[4096];
            ssize_t got = read(c->fd, buf, sizeof buf);
            if (got > 0) {
                client_input(c, buf, (size_t)got);
            } else if (got == 0 || (errno != EAGAIN && errno != EINTR)) {
                if (c->kind == C_EXEC && !c->done)
                    run_exec(c);
                c->done = 1;
            }
        }
        /* messages that are due */
        now = now_ms();
        for (int i = 0; i < npend;) {
            if (pend[i].due < 0 || pend[i].due <= now) {
                Pending p = pend[i];
                memmove(pend + i, pend + i + 1, (size_t)(npend - i - 1) * sizeof *pend);
                npend--;
                if (p.due >= 0 && p.dev < LAB.ndev)
                    server_broadcast(&LAB.devs[p.dev], p.msg);
                free(p.msg);
            } else
                i++;
        }
        for (int i = 0; i < nclients;) {
            if (clients[i].done)
                close_client(i);
            else
                i++;
        }
        if (dirty && now_ms() - dirty_at > 500) {
            lab_save_state();
            dirty = 0;
        }
    }
    lab_save_state();
    close_consoles("netsim stopped");
    while (nclients)
        close_client(0);
    close(listen_fd);
    unlink(path);
    return 0;
}
