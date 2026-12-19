/*
 * netsim: the command.
 *
 *   netsim start [LAB]      start the daemon (and load LAB)
 *   netsim load LAB         load a lab file
 *   netsim console DEV      a console on DEV (Ctrl-] leaves)
 *   netsim exec DEV [CMDS]  type CMDS (or stdin) in privileged mode, print the output
 *   netsim diagram [-w] [--color]
 *   netsim status | reset | stop | serve
 */
#define _DEFAULT_SOURCE
#include "cli.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

extern int net_quiet;

static void usage(void)
{
    fputs("usage: netsim start [LAB] | load LAB | console DEV | exec [-e] DEV [COMMANDS]\n"
          "              plug DEV PORT DEV PORT | unplug DEV PORT\n"
          "              diagram [--watch] [--color] | status | reset | stop | serve\n"
          "              capture start DEV PORT [in|out|both] | stop [DEV PORT] | list | clear [DEV PORT]\n"
          "              capture show [DEV PORT] [-V] [-x] [-c N] [-Y FILTER] | save FILE.pcap [DEV PORT]\n"
          "              capture save FILE.pcap PC:FILE    (a file a PC's tcpdump -w wrote)\n",
          stderr);
}

static int connect_sock(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", sock_path());
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int must_connect(void)
{
    int fd = connect_sock();
    if (fd < 0) {
        fprintf(stderr, "netsim: not running (start it with: netsim start LAB)\n");
        exit(2);
    }
    return fd;
}

static void send_all(int fd, const char *s, size_t n)
{
    while (n) {
        ssize_t w = write(fd, s, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        s += w;
        n -= (size_t)w;
    }
}

static int last_reply_had_error;

/* IOS saying a line was wrong */
static int ios_error(const char *t)
{
    static const char *marks[] = { "% Invalid input", "% Incomplete command", "% Ambiguous command",
                                   "% Unknown command", "% Unrecognized", "is not recognized as an internal",
                                   ": command not found", "zsh: command not found", NULL };
    for (int i = 0; marks[i]; i++)
        if (strstr(t, marks[i]))
            return 1;
    return 0;
}

/* send a request, print what comes back; returns 0 unless it starts with ERR */
static int request(const char *line, const char *body, int quiet_ok)
{
    int fd = must_connect();
    send_all(fd, line, strlen(line));
    if (body)
        send_all(fd, body, strlen(body));
    shutdown(fd, SHUT_WR);
    Buf b = {0};
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0)
        buf_add(&b, buf, (size_t)n);
    close(fd);
    const char *t = b.s ? b.s : "";
    int rc = 0;
    last_reply_had_error = ios_error(t);
    if (!strncmp(t, "ERR ", 4)) {
        fprintf(stderr, "netsim: %s", t + 4);
        rc = 1;
    } else if (!strncmp(t, "OK", 2) && quiet_ok) {
        const char *nl = strchr(t, '\n');
        fputs(nl ? nl + 1 : "", stdout);
    } else {
        fputs(t, stdout);
    }
    buf_free(&b);
    return rc;
}

/* netsim capture ...: the server keeps the frames; a file to save is named from here */
static int capture(int argc, char **argv)
{
    Buf l = {0};
    buf_adds(&l, "CAPTURE");
    for (int i = 0; i < argc; i++) {
        if (i == 1 && !strcmp(argv[0], "save") && argv[1][0] != '/') {
            char cwd[1024];
            if (!getcwd(cwd, sizeof cwd)) {
                perror("netsim: getcwd");
                buf_free(&l);
                return 1;
            }
            buf_printf(&l, " %s/%s", cwd, argv[1]);
        } else
            buf_printf(&l, " %s", argv[i]);
    }
    buf_adds(&l, "\n");
    int fd = must_connect();
    send_all(fd, l.s, l.len);
    buf_free(&l);
    shutdown(fd, SHUT_WR);
    Buf b = {0};
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0)
        buf_add(&b, buf, (size_t)n);
    close(fd);
    const char *t = b.s ? b.s : "";
    int rc = 0;
    if (!strncmp(t, "ERR ", 4)) {
        fprintf(stderr, "netsim: %s", t + 4);
        rc = 1;
    } else
        fputs(!strncmp(t, "OK ", 3) ? t + 3 : !strncmp(t, "OK\n", 3) ? t + 3 : t, stdout);
    buf_free(&b);
    return rc;
}

static int start(const char *lab)
{
    int fd = connect_sock();
    if (fd < 0) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("netsim: fork");
            return 1;
        }
        if (pid == 0) {
            setsid();
            if (fork() > 0)
                _exit(0);
            int nul = open("/dev/null", O_RDWR);
            dup2(nul, 0);
            dup2(nul, 1);
            dup2(nul, 2);
            if (!lab) {
                net_quiet = 1;
                lab_restore_state();
                net_quiet = 0;
            }
            _exit(server_run(0));
        }
        waitpid(pid, NULL, 0);
        for (int i = 0; i < 100 && (fd = connect_sock()) < 0; i++) {
            struct timespec ts = { 0, 20000000 };
            nanosleep(&ts, NULL);
        }
        if (fd < 0) {
            fprintf(stderr, "netsim: the daemon did not start\n");
            return 1;
        }
    }
    close(fd);
    if (lab) {
        char *real = realpath(lab, NULL);
        if (!real) {
            fprintf(stderr, "netsim: %s: %s\n", lab, strerror(errno));
            return 1;
        }
        Buf l = {0};
        buf_printf(&l, "LOAD %s\n", real);
        free(real);
        int rc = request(l.s, NULL, 0);
        buf_free(&l);
        return rc;
    }
    return 0;
}

static struct termios saved;
static int raw_on;

static void restore_tty(void)
{
    if (raw_on)
        tcsetattr(0, TCSANOW, &saved);
    raw_on = 0;
}

static int console(const char *dev)
{
    int fd = must_connect();
    Buf l = {0};
    buf_printf(&l, "CONSOLE %s\n", dev);
    send_all(fd, l.s, l.len);
    buf_free(&l);
    /* the answer line */
    char ans[256];
    size_t got = 0;
    while (got < sizeof ans - 1) {
        ssize_t n = read(fd, ans + got, 1);
        if (n <= 0)
            break;
        if (ans[got++] == '\n')
            break;
    }
    ans[got] = '\0';
    if (strncmp(ans, "OK", 2)) {
        fprintf(stderr, "netsim: %s", !strncmp(ans, "ERR ", 4) ? ans + 4 : "no answer\n");
        return 1;
    }
    if (isatty(0)) {
        tcgetattr(0, &saved);
        struct termios t = saved;
        cfmakeraw(&t);
        tcsetattr(0, TCSANOW, &t);
        raw_on = 1;
        atexit(restore_tty);
        fprintf(stdout, "Connected to %s (Ctrl-] to leave)\r\n", dev);
        fflush(stdout);
    }
    struct pollfd pf[2] = { { 0, POLLIN, 0 }, { fd, POLLIN, 0 } };
    int eof_in = 0;
    for (;;) {
        pf[0].fd = eof_in ? -1 : 0;
        if (poll(pf, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pf[1].revents & (POLLIN | POLLHUP)) {
            char buf[4096];
            ssize_t n = read(fd, buf, sizeof buf);
            if (n <= 0)
                break;
            send_all(1, buf, (size_t)n);
        }
        if (pf[0].revents & (POLLIN | POLLHUP)) {
            char buf[1024];
            ssize_t n = read(0, buf, sizeof buf);
            if (n <= 0) {
                eof_in = 1;
                shutdown(fd, SHUT_WR);
                continue;
            }
            char *esc = memchr(buf, 0x1d, (size_t)n);
            if (esc) {
                send_all(fd, buf, (size_t)(esc - buf));
                restore_tty();
                printf("\nnetsim: left %s\n", dev);
                close(fd);
                return 0;
            }
            send_all(fd, buf, (size_t)n);
        }
    }
    restore_tty();
    close(fd);
    return 0;
}

static int diagram(int argc, char **argv)
{
    int watch = 0, color = isatty(1);
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--watch") || !strcmp(argv[i], "-w"))
            watch = 1;
        else if (!strcmp(argv[i], "--color"))
            color = 1;
        else if (!strcmp(argv[i], "--no-color"))
            color = 0;
    }
    char line[64];
    snprintf(line, sizeof line, "DIAGRAM 80 %d\n", color);
    if (!watch)
        return request(line, NULL, 0);
    for (;;) {
        fputs("\033[H\033[2J", stdout);
        request(line, NULL, 0);
        fflush(stdout);
        sleep(1);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
        return 2;
    }
    const char *c = argv[1];
    if (!strcmp(c, "start"))
        return start(argc > 2 ? argv[2] : NULL);
    if (!strcmp(c, "serve")) {
        if (argc > 2) {
            char err[400];
            if (lab_load(argv[2], err, sizeof err) < 0) {
                fprintf(stderr, "netsim: %s\n", err);
                return 1;
            }
        } else {
            lab_restore_state();
        }
        return server_run(1);
    }
    if (!strcmp(c, "load") && argc == 3) {
        char *real = realpath(argv[2], NULL);
        if (!real) {
            fprintf(stderr, "netsim: %s: %s\n", argv[2], strerror(errno));
            return 1;
        }
        Buf l = {0};
        buf_printf(&l, "LOAD %s\n", real);
        free(real);
        int rc = request(l.s, NULL, 0);
        buf_free(&l);
        return rc;
    }
    if ((!strcmp(c, "console") || !strcmp(c, "con")) && argc == 3)
        return console(argv[2]);
    if (!strcmp(c, "exec") && argc >= 3) {
        int strict = 0;
        if (!strcmp(argv[2], "-e")) {
            strict = 1;
            argv++;
            argc--;
        }
        if (argc < 3) {
            usage();
            return 2;
        }
        Buf body = {0};
        if (argc > 3) {
            for (int i = 3; i < argc; i++) {
                buf_adds(&body, argv[i]);
                buf_adds(&body, "\n");
            }
        } else {
            char buf[4096];
            ssize_t n;
            while ((n = read(0, buf, sizeof buf)) > 0)
                buf_add(&body, buf, (size_t)n);
            if (body.len && body.s[body.len - 1] != '\n')
                buf_adds(&body, "\n");
        }
        Buf l = {0};
        buf_printf(&l, "EXEC %s\n", argv[2]);
        int rc = request(l.s, body.s ? body.s : "", 1);
        buf_free(&l);
        buf_free(&body);
        if (strict && rc == 0 && last_reply_had_error)
            rc = 1;
        return rc;
    }
    if (!strcmp(c, "diagram"))
        return diagram(argc - 2, argv + 2);
    if (!strcmp(c, "status"))
        return request("STATUS\n", NULL, 0);
    if ((!strcmp(c, "plug") && argc == 6) || (!strcmp(c, "unplug") && argc == 4)) {
        Buf l = {0};
        buf_printf(&l, "%s", !strcmp(c, "plug") ? "PLUG" : "UNPLUG");
        for (int i = 2; i < argc; i++)
            buf_printf(&l, " %s", argv[i]);
        buf_adds(&l, "\n");
        int rc = request(l.s, NULL, 0);
        buf_free(&l);
        return rc;
    }
    if (!strcmp(c, "path"))
        return request("PATH\n", NULL, 0);
    if (!strcmp(c, "capture"))
        return capture(argc - 2, argv + 2);
    if (!strcmp(c, "reset"))
        return request("RESET\n", NULL, 0);
    if (!strcmp(c, "stop")) {
        int fd = connect_sock();
        if (fd < 0)
            return 0;
        close(fd);
        return request("STOP\n", NULL, 0);
    }
    usage();
    return 2;
}
