/*
 * Device services the CCNA configures and verifies: logging (console,
 * buffer, syslog servers), NTP and the clock, SNMP (and the Net-SNMP tools
 * on PCs), DNS (name servers, the host table, PCs' nslookup), LLDP, and
 * login protections (security passwords min-length, login block-for).
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char *LEVELS[] = { "emergencies", "alerts", "critical", "errors", "warnings", "notifications",
                                "informational", "debugging" };
static const char *SEV[] = { "Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug" };

static Device *owner4(uint32_t ip)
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

static int level_of(const char *w)
{
    for (int k = 0; k < 8; k++)
        if (!strcasecmp(w, LEVELS[k]))
            return k;
    if (isdigit((unsigned char)w[0]) && !w[1])
        return w[0] - '0';
    return -2;
}

/* --- logging ------------------------------------------------------------------------------------- */

/* %FAC-N-MNEMONIC: the severity; messages without one count as informational */
static int severity(const char *msg)
{
    const char *p = strchr(msg, '%');
    if (!p)
        return 6;
    const char *dash = strchr(p, '-');
    if (dash && isdigit((unsigned char)dash[1]) && dash[2] == '-')
        return dash[1] - '0';
    return 6;
}

int log_console_ok(const Device *d, const char *msg)
{
    return d->log_console >= 0 && severity(msg) <= d->log_console;
}

void log_deliver(Device *d, const char *stamped, const char *msg)
{
    int sev = severity(msg);
    d->log_count++;
    if (d->log_buffered >= 0 && sev <= d->log_buffered) {
        if (d->nlog_buf == 64) {
            free(d->log_buf[0]);
            memmove(d->log_buf, d->log_buf + 1, 63 * sizeof *d->log_buf);
            d->nlog_buf--;
        }
        d->log_buf[d->nlog_buf++] = xstrdup(stamped);
    }
    if (sev > d->log_trap)
        return;
    d->log_trap_count++;
    char wire[600];         /* what goes to the server: <PRI> then the message (facility local7) */
    snprintf(wire, sizeof wire, "<%d>%d: %s", 23 * 8 + sev, d->log_trap_count, stamped);
    for (int k = 0; k < d->nlog_host; k++) {
        PingResult r;
        capx.req = (const uint8_t *)wire;
        capx.req_len = (int)strlen(wire);
        int st = net_connect(d, d->log_host[k], P_UDP, 514, &r);
        cap_payload_clear();
        if (st != 0)
            continue;
        Device *srv = owner4(r.from ? r.from : d->log_host[k]);
        if (!srv || srv->type != DEV_PC)
            continue;
        d->log_host_count[k]++;
        char src[16];
        ip_str(source_toward(d, d->log_host[k]), src);
        char line[700];
        snprintf(line, sizeof line, "Local7.%-7s %-15s %d: %s", SEV[sev], src, d->log_count, stamped);
        if (srv->nsyslog_rx >= 200) {
            free(srv->syslog_rx[0]);
            memmove(srv->syslog_rx, srv->syslog_rx + 1, 199 * sizeof *srv->syslog_rx);
            srv->nsyslog_rx--;
        }
        srv->syslog_rx = xrealloc(srv->syslog_rx, (size_t)(srv->nsyslog_rx + 1) * sizeof *srv->syslog_rx);
        srv->syslog_rx[srv->nsyslog_rx++] = xstrdup(line);
    }
}

/* logging host A.B.C.D | logging A.B.C.D | logging trap L | logging console L | logging buffered [N] [L] */
int c_logging(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    uint32_t ip;
    const char *what = v[1];
    if (!strcmp(what, "host") || ip_parse(what, &ip) == 0) {
        ip_parse(v[n - 1], &ip);
        int at = -1;
        for (int k = 0; k < d->nlog_host; k++)
            if (d->log_host[k] == ip)
                at = k;
        if (neg) {
            if (at >= 0) {
                d->log_host[at] = d->log_host[d->nlog_host - 1];
                d->log_host_count[at] = d->log_host_count[--d->nlog_host];
            }
        } else if (at < 0 && d->nlog_host < 4) {
            d->log_host_count[d->nlog_host] = 0;
            d->log_host[d->nlog_host++] = ip;
        }
    } else if (!strcmp(what, "trap")) {
        d->log_trap = neg || n < 3 ? 6 : level_of(v[2]);
    } else if (!strcmp(what, "console")) {
        d->log_console = neg ? -1 : n < 3 ? 7 : level_of(v[2]);
    } else if (!strcmp(what, "buffered")) {
        if (neg) {
            d->log_buffered = -1;
        } else {
            d->log_buffered = 7;
            for (int k = 2; k < n; k++) {
                int l = level_of(v[k]);
                if (l >= 0 && !(isdigit((unsigned char)v[k][0]) && v[k][1]))
                    d->log_buffered = l;
                else
                    d->log_buf_size = atoi(v[k]);
            }
        }
    }
    changed(s);
    return 0;
}

static void level_text(Buf *b, const char *what, int l, int def)
{
    if (l == def)
        return;
    if (l < 0)
        buf_printf(b, "no logging %s\n", what);
    else
        buf_printf(b, "logging %s %s\n", what, LEVELS[l]);
}

void logging_top_text(Buf *b, const Device *d)
{
    if (d->log_buffered >= 0 && (d->log_buf_size != 4096 || d->log_buffered != 7)) {
        buf_adds(b, "logging buffered");
        if (d->log_buf_size != 4096)
            buf_printf(b, " %d", d->log_buf_size);
        if (d->log_buffered != 7)
            buf_printf(b, " %s", LEVELS[d->log_buffered]);
        buf_adds(b, "\n");
    } else if (d->log_buffered < 0)
        buf_adds(b, "no logging buffered\n");
    level_text(b, "console", d->log_console, 7);
}

void logging_host_text(Buf *b, const Device *d)
{
    if (d->log_trap != 6)
        buf_printf(b, "logging trap %s\n", LEVELS[d->log_trap]);
    for (int k = 0; k < d->nlog_host; k++) {
        char ip[16];
        ip_str(d->log_host[k], ip);
        buf_printf(b, "logging host %s\n", ip);
    }
}

int sh_logging(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "Syslog logging: enabled (0 messages dropped, 0 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)\n\n"
           "No Active Message Discriminator.\n\n\n\nNo Inactive Message Discriminator.\n\n\n");
    if (d->log_console >= 0)
        outf(s, "    Console logging: level %s, %d messages logged, xml disabled,\n                     filtering disabled\n",
             LEVELS[d->log_console], d->log_count);
    else
        out(s, "    Console logging: disabled\n");
    out(s, "    Monitor logging: level debugging, 0 messages logged, xml disabled,\n                     filtering disabled\n");
    if (d->log_buffered >= 0)
        outf(s, "    Buffer logging:  level %s, %d messages logged, xml disabled,\n                    filtering disabled\n",
             LEVELS[d->log_buffered], d->log_count);
    else
        out(s, "    Buffer logging:  disabled, xml disabled,\n                    filtering disabled\n");
    out(s, "    Exception Logging: size (4096 bytes)\n"
           "    Count and timestamp logging messages: disabled\n"
           "    Persistent logging: disabled\n\nNo active filter modules.\n\n");
    outf(s, "    Trap logging: level %s, %d message lines logged\n", LEVELS[d->log_trap], d->log_trap_count);
    for (int k = 0; k < d->nlog_host; k++) {
        char ip[16];
        ip_str(d->log_host[k], ip);
        PingResult r;
        int up = source_toward(d, d->log_host[k]) != 0;
        (void)r;
        outf(s, "        Logging to %s  (udp port 514, audit disabled,\n              link %s),\n"
                "              %d message lines logged, \n              0 message lines rate-limited, \n"
                "              0 message lines dropped-by-MD, \n              xml disabled, sequence number disabled\n"
                "              filtering disabled\n", ip, up ? "up" : "down", d->log_host_count[k]);
    }
    out(s, "        Logging Source-Interface:       VRF Name:\n\n");
    if (d->log_buffered >= 0) {
        outf(s, "Log Buffer (%d bytes):\n\n", d->log_buf_size);
        for (int k = 0; k < d->nlog_buf; k++)
            outf(s, "%s\n", d->log_buf[k]);
    }
    return 0;
}

/* a PC that serves syslog: type syslog.txt shows what came in */
void pc_type_syslog(Session *s)
{
    Device *d = s->dev;
    int serves = dev_listens(d, P_UDP, 514);
    if (!serves) {
        out(s, "The system cannot find the file specified.\n");
        return;
    }
    for (int k = 0; k < d->nsyslog_rx; k++)
        outf(s, "%s\n", d->syslog_rx[k]);
}

/* --- NTP and the clock ---------------------------------------------------------------------------- */

static int ntp_depth;

static int ntp_state_x(const Device *dd, int *stratum, uint32_t *ref, int depth);

int ntp_state(const Device *dd, int *stratum, uint32_t *ref, int depth)
{
    cap_hold++;             /* worked out when asked: not packets a capture sees */
    int r = ntp_state_x(dd, stratum, ref, depth);
    cap_hold--;
    return r;
}

static int ntp_state_x(const Device *dd, int *stratum, uint32_t *ref, int depth)
{
    Device *d = (Device *)dd;
    (void)depth;
    *stratum = 16;
    *ref = 0;
    if (d->type == DEV_PC) {
        if (dev_listens(d, P_UDP, 123)) {
            *stratum = 1;
            return 1;
        }
        return 0;
    }
    if (d->ntp_master) {
        *stratum = d->ntp_master;
        *ref = 0x7f7f0101u;
        return 1;
    }
    if (ntp_depth > 4)
        return 0;
    ntp_depth++;
    int best = 16;
    for (int k = 0; k < d->nntp_server; k++) {
        Device *srv = owner4(d->ntp_server[k]);
        int st;
        uint32_t r;
        if (!srv || srv == d || !ntp_state(srv, &st, &r, depth + 1))
            continue;
        PingResult pr;
        if (net_connect(d, d->ntp_server[k], P_UDP, 123, &pr) != 0)
            continue;
        if (st + 1 < best) {
            best = st + 1;
            *ref = d->ntp_server[k];
        }
    }
    ntp_depth--;
    if (best < 16) {
        *stratum = best;
        return 1;
    }
    return 0;
}

int c_ntp(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (!strcmp(v[1], "master")) {
        d->ntp_master = neg ? 0 : n > 2 ? atoi(v[2]) : 8;
    } else {
        uint32_t ip;
        ip_parse(v[2], &ip);
        int at = -1;
        for (int k = 0; k < d->nntp_server; k++)
            if (d->ntp_server[k] == ip)
                at = k;
        if (neg) {
            if (at >= 0)
                d->ntp_server[at] = d->ntp_server[--d->nntp_server];
        } else if (at < 0 && d->nntp_server < 4)
            d->ntp_server[d->nntp_server++] = ip;
    }
    changed(s);
    return 0;
}

int c_clock_tz(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (neg) {
        d->tz_name[0] = '\0';
        d->tz_hours = d->tz_mins = 0;
        changed(s);
        return 0;
    }
    char *end;
    long h = strtol(v[3], &end, 10);
    if (*end || h < -23 || h > 23) {
        out(s, "% Invalid input detected.\n");
        return 0;
    }
    snprintf(d->tz_name, sizeof d->tz_name, "%s", v[2]);
    d->tz_hours = (int)h;
    d->tz_mins = n > 4 ? atoi(v[4]) : 0;
    changed(s);
    return 0;
}

void clock_text(Buf *b, const Device *d)
{
    if (d->tz_name[0])
        buf_printf(b, "clock timezone %s %d %d\n", d->tz_name, d->tz_hours, d->tz_mins);
}

void ntp_text(Buf *b, const Device *d)
{
    if (d->ntp_master)
        buf_printf(b, d->ntp_master == 8 ? "ntp master\n" : "ntp master %d\n", d->ntp_master);
    for (int k = 0; k < d->nntp_server; k++) {
        char ip[16];
        ip_str(d->ntp_server[k], ip);
        buf_printf(b, "ntp server %s\n", ip);
    }
}

/* the time as the device shows it: its time zone */
static void local_time(const Device *d, struct tm *tm, long *ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    time_t t = ts.tv_sec + d->tz_hours * 3600 + (d->tz_hours < 0 ? -1 : 1) * d->tz_mins * 60;
    gmtime_r(&t, tm);
    *ms = ts.tv_nsec / 1000000;
}

int sh_clock_tz(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    struct tm tm;
    long ms;
    local_time(d, &tm, &ms);
    char b[64], d2[64];
    strftime(b, sizeof b, "%H:%M:%S", &tm);
    strftime(d2, sizeof d2, "%a %b %e %Y", &tm);
    int st;
    uint32_t ref;
    int synced = ntp_state(d, &st, &ref, 0);
    /* * : the time is not authoritative (not set by NTP) */
    outf(s, "%s%s.%03ld %s %s\n", synced ? "" : "*", b, ms, d->tz_name[0] ? d->tz_name : "UTC", d2);
    return 0;
}

int sh_ntp_assoc(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "\n  address         ref clock       st   when   poll reach  delay  offset   disp\n");
    int st;
    uint32_t sysref;
    ntp_state(d, &st, &sysref, 0);
    if (d->ntp_master)
        outf(s, "*~127.127.1.1     .LOCL.          %2d     %2d     16   377  0.000   0.000  0.236\n",
             d->ntp_master - 1, 5);
    for (int k = 0; k < d->nntp_server; k++) {
        char ip[16], rc[20];
        ip_str(d->ntp_server[k], ip);
        Device *srv = owner4(d->ntp_server[k]);
        int sst = 16;
        uint32_t sref = 0;
        PingResult pr;
        cap_hold++;
        int ok = srv && ntp_state(srv, &sst, &sref, 1) && net_connect(d, d->ntp_server[k], P_UDP, 123, &pr) == 0;
        cap_hold--;
        if (!ok)
            snprintf(rc, sizeof rc, ".INIT.");
        else if (srv->type == DEV_PC)
            snprintf(rc, sizeof rc, ".GPS.");
        else if (sref == 0x7f7f0101u)
            snprintf(rc, sizeof rc, "127.127.1.1");
        else
            ip_str(sref, rc);
        char mark = ok && d->ntp_server[k] == sysref && !d->ntp_master ? '*' : ok ? '+' : ' ';
        outf(s, "%c~%-15s %-15s %2d %6s     64   %3s  %s   %s  %s\n", mark, ip, rc, ok ? sst : 16, ok ? "12" : "-",
             ok ? "377" : "0", ok ? "1.204" : "0.000", ok ? "0.513" : "0.000", ok ? "1.900" : "15937.");
    }
    out(s, " * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured\n");
    return 0;
}

int sh_ntp_status(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    int st;
    uint32_t ref;
    if (!ntp_state(d, &st, &ref, 0)) {
        out(s, "Clock is unsynchronized, stratum 16, no reference clock\n"
               "nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz, precision is 2**10\n"
               "ntp uptime is 1500 (1/100 of seconds), resolution is 4000\n"
               "reference time is 00000000.00000000 (00:00:00.000 UTC Mon Jan 1 1900)\n"
               "clock offset is 0.0000 msec, root delay is 0.00 msec\n"
               "root dispersion is 0.00 msec, peer dispersion is 0.00 msec\n"
               "loopfilter state is 'FSET' (Drift set from file), drift is 0.000000000 s/s\n"
               "system poll interval is 64, never updated.\n");
        return 0;
    }
    char r[16];
    if (ref == 0x7f7f0101u || !ref)
        snprintf(r, sizeof r, "127.127.1.1");
    else
        ip_str(ref, r);
    struct tm tm;
    long ms;
    local_time(d, &tm, &ms);
    char tb[80];
    strftime(tb, sizeof tb, "%H:%M:%S", &tm);
    char db[40];
    strftime(db, sizeof db, "%a %b %e %Y", &tm);
    outf(s, "Clock is synchronized, stratum %d, reference is %-15s\n", st, r);
    out(s, "nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz, precision is 2**10\n"
           "ntp uptime is 1500 (1/100 of seconds), resolution is 4000\n");
    outf(s, "reference time is E4B9A2C1.8D4FDF3B (%s.%03ld %s %s)\n", tb, ms, d->tz_name[0] ? d->tz_name : "UTC", db);
    out(s, "clock offset is 0.5130 msec, root delay is 1.20 msec\n"
           "root dispersion is 3.78 msec, peer dispersion is 1.90 msec\n"
           "loopfilter state is 'CTRL' (Normal Controlled Loop), drift is 0.000000000 s/s\n"
           "system poll interval is 64, last update was 12 sec ago.\n");
    return 0;
}

/* --- SNMP --------------------------------------------------------------------------------------------- */

int c_snmp(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    const char *what = v[1];
    if (!strcmp(what, "community")) {
        int at = -1;
        for (int k = 0; k < d->nsnmp_comm; k++)
            if (!strcmp(d->snmp_comm[k].name, v[2]))
                at = k;
        if (neg) {
            if (at >= 0)
                d->snmp_comm[at] = d->snmp_comm[--d->nsnmp_comm];
        } else {
            if (at < 0) {
                if (d->nsnmp_comm >= 4)
                    return 0;
                at = d->nsnmp_comm++;
            }
            memset(&d->snmp_comm[at], 0, sizeof d->snmp_comm[at]);
            snprintf(d->snmp_comm[at].name, sizeof d->snmp_comm[at].name, "%s", v[2]);
            d->snmp_comm[at].rw = n > 3 && !strcasecmp(v[3], "rw");
            if (n > 4)
                snprintf(d->snmp_comm[at].acl, sizeof d->snmp_comm[at].acl, "%s", v[4]);
        }
    } else if (!strcmp(what, "location") || !strcmp(what, "contact")) {
        char **f = !strcmp(what, "location") ? &d->snmp_location : &d->snmp_contact;
        free(*f);
        *f = NULL;
        if (!neg) {
            Buf b = {0};
            for (int k = 2; k < n; k++)
                buf_printf(&b, "%s%s", k > 2 ? " " : "", v[k]);
            *f = buf_take(&b);
        }
    } else if (!strcmp(what, "host")) {
        uint32_t ip;
        ip_parse(v[2], &ip);
        int at = -1;
        for (int k = 0; k < d->nsnmp_host; k++)
            if (d->snmp_host[k] == ip)
                at = k;
        if (neg) {
            if (at >= 0) {
                d->snmp_host[at] = d->snmp_host[d->nsnmp_host - 1];
                memcpy(d->snmp_host_comm[at], d->snmp_host_comm[--d->nsnmp_host], 32);
            }
        } else {
            if (at < 0) {
                if (d->nsnmp_host >= 4)
                    return 0;
                at = d->nsnmp_host++;
            }
            d->snmp_host[at] = ip;
            snprintf(d->snmp_host_comm[at], 32, "%s", v[n - 1]);
        }
    } else if (!strcmp(what, "enable")) {
        d->snmp_traps = !neg;
    }
    changed(s);
    return 0;
}

void snmp_text(Buf *b, const Device *d)
{
    for (int k = 0; k < d->nsnmp_comm; k++)
        buf_printf(b, "snmp-server community %s %s%s%s\n", d->snmp_comm[k].name, d->snmp_comm[k].rw ? "RW" : "RO",
                   d->snmp_comm[k].acl[0] ? " " : "", d->snmp_comm[k].acl);
    if (d->snmp_location)
        buf_printf(b, "snmp-server location %s\n", d->snmp_location);
    if (d->snmp_contact)
        buf_printf(b, "snmp-server contact %s\n", d->snmp_contact);
    if (d->snmp_traps)
        buf_adds(b, "snmp-server enable traps\n");
    for (int k = 0; k < d->nsnmp_host; k++) {
        char ip[16];
        ip_str(d->snmp_host[k], ip);
        buf_printf(b, "snmp-server host %s version 2c %s \n", ip, d->snmp_host_comm[k]);
    }
}

int sh_snmp(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    const char *what = n > 2 ? v[2] : "";
    if (!strcmp(what, "community")) {
        for (int k = 0; k < d->nsnmp_comm; k++)
            outf(s, "\nCommunity name: %s\nCommunity Index: %s\nCommunity SecurityName: %s\n"
                    "storage-type: nonvolatile\t active\n%s%s%s\n",
                 d->snmp_comm[k].name, d->snmp_comm[k].name, d->snmp_comm[k].name,
                 d->snmp_comm[k].acl[0] ? "access-list: " : "", d->snmp_comm[k].acl, d->snmp_comm[k].acl[0] ? "\n" : "");
        return 0;
    }
    if (!strcmp(what, "location")) {
        outf(s, "%s\n", d->snmp_location ? d->snmp_location : "");
        return 0;
    }
    if (!strcmp(what, "contact")) {
        outf(s, "%s\n", d->snmp_contact ? d->snmp_contact : "");
        return 0;
    }
    if (!d->nsnmp_comm) {
        out(s, "%SNMP agent not enabled\n");
        return 0;
    }
    outf(s, "Chassis: FTX1840AL2K\n%s%s%s%s",
         d->snmp_contact ? "Contact: " : "", d->snmp_contact ? d->snmp_contact : "", d->snmp_contact ? "\n" : "",
         d->snmp_location ? "Location: " : "");
    if (d->snmp_location)
        outf(s, "%s\n", d->snmp_location);
    out(s, "0 SNMP packets input\n    0 Bad SNMP version errors\n    0 Unknown community name\n"
           "    0 Illegal operation for community name supplied\n    0 Encoding errors\n"
           "    0 Number of requested variables\n    0 Number of altered variables\n"
           "    0 Get-request PDUs\n    0 Get-next PDUs\n    0 Set-request PDUs\n    0 Input queue packet drops (Maximum queue size 1000)\n"
           "0 SNMP packets output\n    0 Too big errors (Maximum packet size 1500)\n    0 No such name errors\n"
           "    0 Bad values errors\n    0 General errors\n    0 Response PDUs\n    0 Trap PDUs\n");
    outf(s, "SNMP Dispatcher:\n   queue 0/75 (current/max), 0 dropped\nSNMP Engine:\n   queue 0/1000 (current/max), 0 dropped\n\n"
            "SNMP logging: %s\n", d->nsnmp_host ? "enabled" : "disabled");
    for (int k = 0; k < d->nsnmp_host; k++) {
        char ip[16];
        ip_str(d->snmp_host[k], ip);
        outf(s, "    Logging to %s.162, 0/10, 0 sent, 0 dropped.\n", ip);
    }
    return 0;
}

/* the PC's Net-SNMP tools: snmpget/snmpwalk/snmpset -v2c -c COMMUNITY HOST [OID [s VALUE]] */
static const struct {
    const char *name, *num;
} OIDS[] = { { "sysDescr.0", "1.3.6.1.2.1.1.1.0" },    { "sysObjectID.0", "1.3.6.1.2.1.1.2.0" },
             { "sysUpTime.0", "1.3.6.1.2.1.1.3.0" },   { "sysContact.0", "1.3.6.1.2.1.1.4.0" },
             { "sysName.0", "1.3.6.1.2.1.1.5.0" },     { "sysLocation.0", "1.3.6.1.2.1.1.6.0" } };

static int oid_index(const char *o)
{
    if (!strncmp(o, "SNMPv2-MIB::", 12))
        o += 12;
    if (o[0] == '.')
        o++;
    for (size_t k = 0; k < sizeof OIDS / sizeof *OIDS; k++)
        if (!strcmp(o, OIDS[k].name) || !strcmp(o, OIDS[k].num) ||
            (!strncmp(o, OIDS[k].name, strlen(OIDS[k].name) - 2) && !o[strlen(OIDS[k].name) - 2]))
            return (int)k;
    return -1;
}

static void snmp_value(Session *s, Device *d, int k)
{
    outf(s, "SNMPv2-MIB::%s = ", OIDS[k].name);
    switch (k) {
    case 0:
        if (d->type == DEV_ROUTER)
            out(s, "STRING: Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M8, RELEASE SOFTWARE (fc1)\n");
        else
            out(s, "STRING: Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE4, RELEASE SOFTWARE (fc1)\n");
        break;
    case 1:
        out(s, d->type == DEV_ROUTER ? "OID: SNMPv2-SMI::enterprises.9.1.1045\n" : "OID: SNMPv2-SMI::enterprises.9.1.716\n");
        break;
    case 2: {
        long t = (long)(time(NULL) - d->booted) * 100;
        outf(s, "Timeticks: (%ld) %ld:%02ld:%02ld.%02ld\n", t, t / 360000, t / 6000 % 60, t / 100 % 60, t % 100);
        break;
    }
    case 3:
        outf(s, "STRING: %s\n", d->snmp_contact ? d->snmp_contact : "");
        break;
    case 4:
        outf(s, "STRING: %s%s%s\n", d->hostname, d->domain_name ? "." : "", d->domain_name ? d->domain_name : "");
        break;
    case 5:
        outf(s, "STRING: %s\n", d->snmp_location ? d->snmp_location : "");
        break;
    }
}

void pc_snmp(Session *s, char **t, int n)
{
    Device *me = s->dev;
    const char *comm = NULL, *host = NULL, *oid = NULL, *val = NULL;
    int walk = !strcasecmp(t[0], "snmpwalk"), set = !strcasecmp(t[0], "snmpset");
    for (int k = 1; k < n; k++) {
        if (!strcmp(t[k], "-c") && k + 1 < n)
            comm = t[++k];
        else if (!strcmp(t[k], "-v") && k + 1 < n)
            k++;
        else if (!strncmp(t[k], "-v", 2))
            ;
        else if (!host)
            host = t[k];
        else if (!oid)
            oid = t[k];
        else if (set && strlen(t[k]) == 1)
            ;
        else if (set)
            val = t[k];
    }
    if (!comm || !host || (!walk && !oid)) {
        outf(s, "USAGE: %s [OPTIONS] AGENT OID%s\n  -v 1|2c|3\t\tspecifies SNMP version to use\n"
                "  -c COMMUNITY\t\tset the community string\n", t[0], set ? " TYPE VALUE" : walk ? "" : " [OID]...");
        return;
    }
    uint32_t ip;
    if (ip_parse(host, &ip) < 0) {
        outf(s, "%s: Unknown host (%s)\n", t[0], host);
        return;
    }
    int k = oid ? oid_index(oid) : -1;
    if (oid && k < 0 && !(walk && (!strcmp(oid, "system") || !strcmp(oid, "1.3.6.1.2.1.1")))) {
        outf(s, "%s: Unknown Object Identifier (Sub-id not found: (top) -> %s)\n", oid, oid);
        return;
    }
    PingResult r;
    Device *d = owner4(ip);
    int c = -1;
    if (d && d->type != DEV_PC)
        for (int q = 0; q < d->nsnmp_comm; q++)
            if (!strcmp(d->snmp_comm[q].name, comm))
                c = q;
    int ok = d && c >= 0 && net_connect(me, ip, P_UDP, 161, &r) == 0;
    if (ok && d->snmp_comm[c].acl[0]) {
        Packet p = { me->ifs[0].ip, ip, P_UDP, 49152, 161, 0, 0 };
        if (acl_match(d, d->snmp_comm[c].acl, &p, 1) == 0)
            ok = 0;
    }
    if (ok && set && !d->snmp_comm[c].rw)
        ok = 0;     /* a read-only community: the agent does not answer a set */
    if (!ok) {
        outf(s, "Timeout: No Response from %s.\n", host);
        return;
    }
    if (set) {
        if (k != 3 && k != 4 && k != 5) {
            out(s, "Error in packet.\nReason: notWritable (That object does not support modification)\n");
            return;
        }
        char *v = xstrdup(val ? val : "");
        size_t L = strlen(v);
        if (L >= 2 && v[0] == '"' && v[L - 1] == '"') {
            memmove(v, v + 1, L - 2);
            v[L - 2] = '\0';
        }
        if (k == 4)
            snprintf(d->hostname, sizeof d->hostname, "%s", v);
        else {
            char **f = k == 3 ? &d->snmp_contact : &d->snmp_location;
            free(*f);
            *f = xstrdup(v);
        }
        free(v);
        d->config_changed = 1;
        lab_changed();
        snmp_value(s, d, k);
        return;
    }
    if (walk) {
        for (size_t q = 0; q < sizeof OIDS / sizeof *OIDS; q++)
            snmp_value(s, d, (int)q);
        return;
    }
    snmp_value(s, d, k);
}

/* --- DNS ------------------------------------------------------------------------------------------- */

/*
 * What a lab's DNS server knows: every device by its lab name or hostname
 * (A from its first IPv4 address, AAAA from its first global IPv6 one, PTR
 * back from those), plus the lab file's record lines.
 */
static int name_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la && a[la - 1] == '.')
        la--;
    if (lb && b[lb - 1] == '.')
        lb--;
    return la == lb && !strncasecmp(a, b, la);
}

static Device *zone_dev(const char *name)
{
    char n[64];
    snprintf(n, sizeof n, "%s", name);
    char *dot = strchr(n, '.');
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < LAB.ndev; i++) {
            Device *x = &LAB.devs[i];
            if (!strcasecmp(x->name, n) || !strcasecmp(x->hostname, n))
                return x;
        }
        if (!dot)
            break;
        *dot = '\0';
    }
    return NULL;
}

static int dev_v4(Device *x, uint32_t *ip)
{
    for (int k = 0; k < x->nif; k++)
        if (x->ifs[k].ip_set && if_up(x, k)) {
            *ip = x->ifs[k].ip;
            return 0;
        }
    return -1;
}

static int dev_v6(Device *x, uint8_t a[16])
{
    for (int k = 0; k < x->nif; k++) {
        uint8_t l[4][16];
        int pl[4];
        if (!if_up(x, k) || v6_addrs(x, k, l, pl, 4) < 1)
            continue;
        memcpy(a, l[0], 16);
        return 0;
    }
    return -1;
}

static const Record *rec(const char *name, int type, int nth)
{
    for (int k = 0; k < LAB.nrec; k++)
        if (LAB.recs[k].type == type && name_eq(LAB.recs[k].name, name) && nth-- == 0)
            return &LAB.recs[k];
    return NULL;
}

/* where a name's CNAME chain ends (name itself if it has none) */
static const char *canonical(const char *name)
{
    for (int hop = 0; hop < 8; hop++) {
        const Record *c = rec(name, RR_CNAME, 0);
        if (!c)
            break;
        name = c->value;
    }
    return name;
}

static int zone_a(const char *name, uint32_t *ip)
{
    name = canonical(name);
    const Record *r = rec(name, RR_A, 0);
    if (r)
        return ip_parse(r->value, ip);
    Device *x = zone_dev(name);
    return x ? dev_v4(x, ip) : -1;
}

static int zone_aaaa(const char *name, uint8_t a[16])
{
    name = canonical(name);
    const Record *r = rec(name, RR_AAAA, 0);
    if (r)
        return ip6_parse(r->value, a);
    Device *x = zone_dev(name);
    return x ? dev_v6(x, a) : -1;
}

/* the name an IPv4 address goes back to */
static int zone_ptr(uint32_t ip, char *out, size_t n)
{
    char arpa[48];
    snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255, ip >> 24);
    const Record *r = rec(arpa, RR_PTR, 0);
    if (r) {
        snprintf(out, n, "%s", r->value);
        return 0;
    }
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nif; k++)
            if (LAB.devs[i].ifs[k].ip_set && LAB.devs[i].ifs[k].ip == ip) {
                snprintf(out, n, "%s", LAB.devs[i].name);
                return 0;
            }
    for (int k = 0; k < LAB.nrec; k++) {
        uint32_t a;
        if (LAB.recs[k].type == RR_A && ip_parse(LAB.recs[k].value, &a) == 0 && a == ip) {
            snprintf(out, n, "%s", LAB.recs[k].name);
            return 0;
        }
    }
    return -1;
}

static int zone_lookup(const char *name, uint32_t *ip)
{
    return zone_a(name, ip);
}

static void dns_wire(const char *name, int type);

int dns_resolve(Device *d, const char *name, uint32_t *ip, uint32_t *server)
{
    *server = 0;
    for (int k = 0; k < d->nhosts; k++)
        if (!strcasecmp(d->hosts[k].name, name)) {
            *ip = d->hosts[k].ip;
            return 0;
        }
    uint32_t list[8];
    int n = 0;
    if (d->type == DEV_PC) {
        uint32_t a;
        if (d->dhcp && d->dhcp_dns)
            list[n++] = d->dhcp_dns;
        else if (d->pc_dns && ip_parse(d->pc_dns, &a) == 0)
            list[n++] = a;
    } else {
        if (!d->domain_lookup)
            return -1;
        for (int k = 0; k < d->nname_server; k++)
            list[n++] = d->name_server[k];
    }
    if (!n)
        return -1;
    if (!name[0])
        cap_hold++;     /* only finding the server (Windows' nslookup) */
    else if (cap_on())
        dns_wire(name, RR_A);
    int rc = -3;        /* no server answered */
    for (int k = 0; k < n; k++) {
        *server = list[k];
        PingResult r;
        if (net_connect(d, list[k], P_UDP, 53, &r) != 0)
            continue;
        rc = zone_lookup(name, ip) == 0 ? 0 : -2;
        break;
    }
    if (!name[0])
        cap_hold--;
    cap_payload_clear();
    return rc;
}

/* a.b.c.d.in-addr.arpa -> the address */
static int arpa_ip(const char *name, uint32_t *ip)
{
    unsigned o[4];
    char rest[32];
    if (sscanf(name, "%u.%u.%u.%u.%31s", &o[0], &o[1], &o[2], &o[3], rest) != 5 ||
        (strcasecmp(rest, "in-addr.arpa") && strcasecmp(rest, "in-addr.arpa.")))
        return -1;
    for (int k = 0; k < 4; k++)
        if (o[k] > 255)
            return -1;
    *ip = o[3] << 24 | o[2] << 16 | o[1] << 8 | o[0];
    return 0;
}

/* the records that answer a question, a line each (see dns_query); *nx: no such name */
static void dns_answer(const char *name, int type, Buf *ans, int *nx)
{
    static const char *T[] = { "", "A", "AAAA", "CNAME", "MX", "NS", "PTR" };
    *nx = 0;
    if (!type)
        type = RR_A;
    uint32_t ip;
    char line[400];
    if (type == RR_PTR) {
        char host[64];
        if ((arpa_ip(name, &ip) == 0 || ip_parse(name, &ip) == 0) && zone_ptr(ip, host, sizeof host) == 0) {
            char arpa[48];
            snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255,
                     (ip >> 16) & 255, ip >> 24);
            snprintf(line, sizeof line, "%s\tPTR\t%s\n", arpa, host);
            buf_adds(ans, line);
        } else
            *nx = 1;
        return;
    }
    const char *canon = canonical(name);
    int exists = zone_dev(name) || rec(name, RR_A, 0) || rec(name, RR_AAAA, 0) ||
                 rec(name, RR_CNAME, 0) || rec(name, RR_MX, 0) || rec(name, RR_NS, 0);
    if (strcmp(canon, name)) {              /* the alias first, then what it names */
        snprintf(line, sizeof line, "%s\tCNAME\t%s\n", name, rec(name, RR_CNAME, 0)->value);
        buf_adds(ans, line);
        if (type == RR_CNAME)
            return;
    }
    if (type == RR_A && zone_a(canon, &ip) == 0) {
        char a[16];
        ip_str(ip, a);
        snprintf(line, sizeof line, "%s\tA\t%s\n", canon, a);
        buf_adds(ans, line);
    } else if (type == RR_AAAA) {
        uint8_t a6[16];
        if (zone_aaaa(canon, a6) == 0) {
            char a[48];
            ip6_str(a6, a, 0);
            snprintf(line, sizeof line, "%s\tAAAA\t%s\n", canon, a);
            buf_adds(ans, line);
        }
    } else if (type == RR_MX || type == RR_NS || type == RR_CNAME) {
        for (int k = 0;; k++) {
            const Record *r = rec(canon, type, k);
            if (!r)
                break;
            if (type == RR_MX)
                snprintf(line, sizeof line, "%s\tMX\t%d %s\n", canon, r->pref, r->value);
            else
                snprintf(line, sizeof line, "%s\t%s\t%s\n", canon, T[type], r->value);
            buf_adds(ans, line);
        }
    }
    *nx = !exists;
}

/* a question on the wire, for a capture: its query and the answer */
static void dns_wire(const char *name, int type)
{
    Buf a = { 0 };
    int nx;
    dns_answer(name, type ? type : RR_A, &a, &nx);
    cap_dns_payload(name, type ? type : RR_A, a.s, nx);
    buf_free(&a);
}

/*
 * A DNS question from d: to `server`, or else d's own servers. The answer's
 * records in `ans`, a line each, "NAME\tTYPE\tVALUE" (an MX's value: "PREF
 * HOST"; names without their final dot); *nx: the name does not exist.
 * Returns 0 (answered), -1 (no server to ask), -3 (no server answered); *srv:
 * the server asked last.
 */
int dns_query(Device *d, uint32_t server, const char *name, int type, Buf *ans, int *nx,
              uint32_t *srv)
{
    uint32_t list[8];
    int n = 0;
    *nx = 0;
    *srv = 0;
    if (server) {
        list[n++] = server;
    } else if (d->type == DEV_PC) {
        uint32_t a;
        if (d->dhcp && d->dhcp_dns)
            list[n++] = d->dhcp_dns;
        else if (d->pc_dns && ip_parse(d->pc_dns, &a) == 0)
            list[n++] = a;
    } else {
        for (int k = 0; k < d->nname_server; k++)
            list[n++] = d->name_server[k];
    }
    if (!n)
        return -1;
    if (cap_on())
        dns_wire(name, type);
    int got = -1;
    for (int k = 0; k < n && got < 0; k++) {
        *srv = list[k];
        PingResult r;
        if (net_connect(d, list[k], P_UDP, 53, &r) == 0)
            got = k;
    }
    if (got < 0) {
        cap_payload_clear();
        return -3;
    }
    dns_answer(name, type, ans, nx);
    cap_payload_clear();
    return 0;
}

int c_name_server(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (neg && n == 2) {
        d->nname_server = 0;
        changed(s);
        return 0;
    }
    for (int k = 2; k < n; k++) {
        uint32_t ip;
        if (ip_parse(v[k], &ip) < 0)
            continue;
        int at = -1;
        for (int q = 0; q < d->nname_server; q++)
            if (d->name_server[q] == ip)
                at = q;
        if (neg && at >= 0) {
            memmove(&d->name_server[at], &d->name_server[at + 1], (size_t)(d->nname_server - at - 1) * sizeof(uint32_t));
            d->nname_server--;
        } else if (!neg && at < 0 && d->nname_server < 6)
            d->name_server[d->nname_server++] = ip;
    }
    changed(s);
    return 0;
}

int c_ip_host(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    int at = -1;
    for (int k = 0; k < d->nhosts; k++)
        if (!strcasecmp(d->hosts[k].name, v[2]))
            at = k;
    if (neg) {
        if (at >= 0)
            d->hosts[at] = d->hosts[--d->nhosts];
    } else {
        uint32_t ip;
        if (ip_parse(v[n - 1], &ip) < 0)
            return 0;
        if (at < 0) {
            if (d->nhosts >= 16)
                return 0;
            at = d->nhosts++;
        }
        snprintf(d->hosts[at].name, sizeof d->hosts[at].name, "%s", v[2]);
        d->hosts[at].ip = ip;
    }
    changed(s);
    return 0;
}

void dns_text(Buf *b, const Device *d)
{
    for (int k = 0; k < d->nhosts; k++) {
        char ip[16];
        ip_str(d->hosts[k].ip, ip);
        buf_printf(b, "ip host %s %s\n", d->hosts[k].name, ip);
    }
    if (d->nname_server) {
        buf_adds(b, "ip name-server");
        for (int k = 0; k < d->nname_server; k++) {
            char ip[16];
            ip_str(d->name_server[k], ip);
            buf_printf(b, " %s", ip);
        }
        buf_adds(b, "\n");
    }
}

int sh_hosts(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (d->domain_name)
        outf(s, "Default domain is %s\n", d->domain_name);
    else
        out(s, "Default domain is not set\n");
    outf(s, "Name/address lookup uses %s\n", d->domain_lookup ? "domain service" : "static mappings");
    if (d->nname_server) {
        out(s, "Name servers are");
        for (int k = 0; k < d->nname_server; k++) {
            char ip[16];
            ip_str(d->name_server[k], ip);
            outf(s, "%s %s", k ? "," : "", ip);
        }
        out(s, "\n");
    } else
        out(s, "Name servers are 255.255.255.255\n");
    out(s, "\nCodes: UN - unknown, EX - expired, OK - OK, ?? - revalidate\n"
           "       temp - temporary, perm - permanent\n"
           "       NA - Not Applicable None - Not defined\n\n"
           "Host                      Port  Flags      Age Type   Address(es)\n");
    for (int k = 0; k < d->nhosts; k++) {
        char ip[16];
        ip_str(d->hosts[k].ip, ip);
        outf(s, "%-25s None  (perm, OK)  0   IP    %s\n", d->hosts[k].name, ip);
    }
    return 0;
}


/*
 * nslookup [-type=A|AAAA|CNAME|MX|NS|PTR|ANY] NAME [SERVER], as Windows
 * prints it. An address for NAME asks for its PTR record.
 */
void pc_nslookup(Session *s, int n, char **t)
{
    Device *d = s->dev;
    static const char *T[] = { "", "A", "AAAA", "CNAME", "MX", "NS", "PTR" };
    int type = 0;           /* 0: Windows' default, A and AAAA */
    const char *name = NULL, *server = NULL;
    for (int k = 1; k < n; k++) {
        if (!strncasecmp(t[k], "-type=", 6) || !strncasecmp(t[k], "-q=", 3) || !strncasecmp(t[k], "-querytype=", 11)) {
            const char *v = strchr(t[k], '=') + 1;
            int found = -1;
            for (int z = 1; z < 7; z++)
                if (!strcasecmp(v, T[z]))
                    found = z;
            if (!strcasecmp(v, "any"))
                found = 0;
            if (found < 0) {
                outf(s, "unknown query type: %s\n", v);
                return;
            }
            type = found;
        } else if (!name)
            name = t[k];
        else if (!server)
            server = t[k];
    }
    if (!name) {
        out(s, "Usage: nslookup [-type=A|AAAA|CNAME|MX|NS|PTR] NAME [SERVER]\n");
        return;
    }
    /* the server: the one named, or the PC's own */
    uint32_t srv = 0;
    int rc;
    if (server) {
        if (ip_parse(server, &srv) < 0) {
            outf(s, "*** Can't find address for server %s: Non-existent domain\n", server);
            return;
        }
        PingResult r;
        cap_hold++;         /* finding it: the question goes on the wire below */
        rc = net_connect(d, srv, P_UDP, 53, &r) == 0 ? 0 : -3;
        cap_hold--;
    } else {
        uint32_t dummy;
        rc = dns_resolve(d, "", &dummy, &srv);
        rc = rc == -2 || rc == 0 ? 0 : rc;
    }
    char sv[16];
    ip_str(srv, sv);
    if (rc == -1) {
        out(s, "*** Default servers are not available\nServer:  UnKnown\nAddress:  127.0.0.1\n\n"
               "*** UnKnown can't find ");
        outf(s, "%s: No response from server\n", name);
        return;
    }
    if (rc == -3) {
        outf(s, "DNS request timed out.\n    timeout was 2 seconds.\nServer:  UnKnown\nAddress:  %s\n\n"
                "*** Request to UnKnown timed-out\n", sv);
        return;
    }
    char sname[64];
    if (zone_ptr(srv, sname, sizeof sname) < 0)
        snprintf(sname, sizeof sname, "UnKnown");
    outf(s, "Server:  %s\nAddress:  %s\n\n", sname, sv);
    uint32_t ip;
    char a[48];
    if (cap_on()) {         /* the question, and AAAA after A when no type was asked */
        static int sport = 50000;
        char arpa[48];
        const char *q = name;
        int qt = type;
        if (ip_parse(name, &ip) == 0) {
            snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255,
                     ip >> 24);
            q = arpa;
            qt = RR_PTR;
        }
        for (int pass = 0; pass < (qt ? 1 : 2); pass++) {
            dns_wire(q, qt ? qt : pass ? RR_AAAA : RR_A);
            sport = sport >= 60000 ? 50000 : sport + 1;
            net_udp_exchange(d, srv, sport, 53, capx.req, capx.req_len, capx.rep, capx.rep_len);
        }
        cap_payload_clear();
    }
    /* an address: the PTR lookup Windows does for it */
    if (ip_parse(name, &ip) == 0 || ((type == RR_PTR || !type) && arpa_ip(name, &ip) == 0)) {
        char host[64];
        if (zone_ptr(ip, host, sizeof host) < 0) {
            outf(s, "*** %s can't find %s: Non-existent domain\n", sname, name);
            return;
        }
        ip_str(ip, a);
        if (type == RR_PTR || arpa_ip(name, &ip) == 0) {
            char arpa[48];
            snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255,
                     ip >> 24);
            outf(s, "%s\tname = %s\n", arpa, host);
        } else
            outf(s, "Name:    %s\nAddress:  %s\n\n", host, a);
        return;
    }
    int any = 0;
    switch (type) {
    case RR_CNAME:
    case RR_MX:
    case RR_NS: {
        /* a CNAME answers any of these with what it points at */
        const Record *c = rec(name, RR_CNAME, 0);
        if (c && type != RR_CNAME) {
            outf(s, "%s\tcanonical name = %s\n", name, c->value);
            name = canonical(name);
            any = 1;
        }
        for (int k = 0;; k++) {
            const Record *r = rec(name, type, k);
            if (!r)
                break;
            any = 1;
            if (type == RR_CNAME)
                outf(s, "%s\tcanonical name = %s\n", name, r->value);
            else if (type == RR_MX)
                outf(s, "%s\tMX preference = %d, mail exchanger = %s\n", name, r->pref, r->value);
            else
                outf(s, "%s\tnameserver = %s\n", name, r->value);
        }
        if (!any) {
            if (zone_dev(name) || rec(name, RR_A, 0) || rec(name, RR_AAAA, 0))
                outf(s, "%s\n\tprimary name server = %s\n\tresponsible mail addr = hostmaster\n", name, sname);
            else
                outf(s, "*** %s can't find %s: Non-existent domain\n", sname, name);
        }
        return;
    }
    case RR_PTR:
        outf(s, "*** %s can't find %s: Non-existent domain\n", sname, name);
        return;
    }
    uint8_t a6[16];
    int has4 = type != RR_AAAA && zone_a(name, &ip) == 0;
    int has6 = type != RR_A && zone_aaaa(name, a6) == 0;
    if (!has4 && !has6) {
        if (zone_dev(name) || rec(canonical(name), RR_MX, 0) || rec(canonical(name), RR_NS, 0))
            outf(s, "Name:    %s\n\n", canonical(name));      /* it exists, with no address of that kind */
        else
            outf(s, "*** %s can't find %s: Non-existent domain\n", sname, name);
        return;
    }
    outf(s, "Name:    %s\n", canonical(name));
    char b6[48] = "";
    if (has6)
        ip6_str(a6, b6, 0);
    if (has4)
        ip_str(ip, a);
    if (has4 && has6)
        outf(s, "Addresses:  %s\n          %s\n", b6, a);
    else
        outf(s, "Address:  %s\n", has4 ? a : b6);
    if (strcmp(canonical(name), name))
        outf(s, "Aliases:  %s\n", name);
    out(s, "\n");
}

/* --- LLDP ---------------------------------------------------------------------------------------------- */

int lldp_neighbor(const Device *d, int i, const Device **nd, int *nif)
{
    const Iface *f = &d->ifs[i];
    if (!d->lldp || f->kind != IF_PHYS || !if_up(d, i) || f->peer_dev < 0)
        return 0;
    const Device *p = &LAB.devs[f->peer_dev];
    if (p->type == DEV_PC || !p->lldp)
        return 0;
    *nd = p;
    *nif = f->peer_if;
    return 1;
}

int c_lldp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    s->dev->lldp = !neg;
    changed(s);
    return 0;
}

int c_cdp_enable(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    int l[MAX_IF], nl;
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        nl = s->nrange;
    } else {
        l[0] = s->cur_if;
        nl = 1;
    }
    for (int k = 0; k < nl; k++)
        s->dev->ifs[l[k]].cdp_off = neg;
    changed(s);
    return 0;
}

int c_ip_unreachables(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n;
    int l[MAX_IF], nl;
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        nl = s->nrange;
    } else {
        l[0] = s->cur_if;
        nl = 1;
    }
    for (int k = 0; k < nl; k++)
        s->dev->ifs[l[k]].unreach_off = neg;
    changed(s);
    return 0;
}

int sh_lldp(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (!d->lldp) {
        out(s, "% LLDP is not enabled\n");
        return 0;
    }
    if (n < 3) {
        out(s, "\nGlobal LLDP Information:\n    Status: ACTIVE\n    LLDP advertisements are sent every 30 seconds\n"
               "    LLDP hold time advertised is 120 seconds\n    LLDP interface reinitialisation delay is 2 seconds\n");
        return 0;
    }
    int detail = n > 3 && !strcmp(v[3], "detail");
    if (!detail)
        out(s, "Capability codes:\n    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device\n"
               "    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other\n\n"
               "Device ID           Local Intf     Hold-time  Capability      Port ID\n");
    int cnt = 0;
    for (int i = 0; i < d->nif; i++) {
        const Device *p;
        int pi;
        if (!lldp_neighbor(d, i, &p, &pi))
            continue;
        cnt++;
        const char *cap = p->type == DEV_ROUTER ? "R" : "B";
        if (!detail) {
            outf(s, "%-20s%-15s%-11d%-16s%s\n", p->hostname, d->ifs[i].shortname, 120, cap, p->ifs[pi].shortname);
            continue;
        }
        char ip[16] = "";
        for (int k = 0; k < p->nif; k++)
            if (p->ifs[k].ip_set && if_up(p, k)) {
                ip_str(p->ifs[k].ip, ip);
                break;
            }
        outf(s, "------------------------------------------------\nLocal Intf: %s\nChassis id: %02x%02x.%02x%02x.%02x%02x\n"
                "Port id: %s\nPort Description: %s\nSystem Name: %s\n\nSystem Description: \n%s\n\n"
                "Time remaining: 105 seconds\nSystem Capabilities: %s\nEnabled Capabilities: %s\n"
                "Management Addresses:\n    IP: %s\nAuto Negotiation - not supported\n"
                "Physical media capabilities - not advertised\nMedia Attachment Unit type - not advertised\nVlan ID: - not advertised\n\n",
             d->ifs[i].shortname, p->ifs[0].mac[0], p->ifs[0].mac[1], p->ifs[0].mac[2], p->ifs[0].mac[3], p->ifs[0].mac[4],
             p->ifs[0].mac[5], p->ifs[pi].shortname, p->ifs[pi].name, p->hostname,
             p->type == DEV_ROUTER ? "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M8, RELEASE SOFTWARE (fc1)"
                                   : "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE4, RELEASE SOFTWARE (fc1)",
             p->type == DEV_ROUTER ? "B,R" : "B", cap, ip[0] ? ip : "not advertised");
    }
    outf(s, "\nTotal entries displayed: %d\n", cnt);
    return 0;
}

/* --- logins and passwords --------------------------------------------------------------------------- */

int pw_too_short(Session *s, const char *pw)
{
    Device *d = s->dev;
    if (!d->pw_min_len || (int)strlen(pw) >= d->pw_min_len || s->script == 2)
        return 0;
    outf(s, "%% Password too short - must be at least %d characters. Password configuration failed\n", d->pw_min_len);
    return 1;
}

int c_pw_min(Session *s, char **v, int n, int neg)
{
    (void)n;
    s->dev->pw_min_len = neg ? 0 : atoi(v[3]);
    changed(s);
    return 0;
}

int c_block_for(Session *s, char **v, int n, int neg)
{
    (void)n;
    Device *d = s->dev;
    if (neg) {
        d->block_for = 0;
        d->quiet_until = 0;
    } else {
        d->block_for = atoi(v[2]);
        d->block_attempts = atoi(v[4]);
        d->block_within = atoi(v[6]);
    }
    changed(s);
    return 0;
}

void login_text(Buf *b, const Device *d)
{
    if (d->pw_min_len)
        buf_printf(b, "security passwords min-length %d\n", d->pw_min_len);
    if (d->block_for)
        buf_printf(b, "login block-for %d attempts %d within %d\n", d->block_for, d->block_attempts, d->block_within);
}

int login_blocked(Device *d)
{
    return d->block_for && d->quiet_until > time(NULL);
}

void login_failed(Device *d, const char *user, uint32_t from, int port)
{
    d->fails_total++;
    if (!d->block_for)
        return;
    time_t now = time(NULL);
    int w = 0;
    for (int k = 0; k < d->nfails; k++)
        if (now - d->fails[k] < d->block_within)
            d->fails[w++] = d->fails[k];
    d->nfails = w;
    if (d->nfails < 16)
        d->fails[d->nfails++] = now;
    if (d->nfails >= d->block_attempts && !login_blocked(d)) {
        d->quiet_until = now + d->block_for;
        d->nfails = 0;
        char ip[16], tb[64];
        ip_str(from, ip);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(tb, sizeof tb, "%H:%M:%S UTC %a %b %e %Y", &tm);
        dev_log_later(d, 100,
                      "%%SEC_LOGIN-1-QUIET_MODE_ON: Still timeleft for watching failures is %d secs, [user: %s] [Source: %s] "
                      "[localport: %d] [Reason: Login Authentication Failed] [ACL: sl_def_acl] at %s",
                      d->block_within, user && *user ? user : "", ip, port, tb);
    }
}

int sh_login(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->block_for) {
        out(s, "     No login delay has been applied.\n     No Quiet-Mode access list has been configured.\n\n"
               "     Router NOT enabled to watch for login Attacks\n");
        return 0;
    }
    outf(s, "     A login delay of 1 seconds is applied.\n     No Quiet-Mode access list has been configured.\n\n"
            "     Router enabled to watch for login Attacks.\n     If more than %d login failures occur in %d seconds or less,\n"
            "     logins will be disabled for %d seconds.\n\n",
         d->block_attempts, d->block_within, d->block_for);
    if (login_blocked(d))
        outf(s, "     Router presently in Quiet-Mode.\n     Will remain in Quiet-Mode for %ld seconds.\n"
                "     Denying logins from all sources.\n",
             (long)(d->quiet_until - time(NULL)));
    else
        outf(s, "     Router presently in Normal-Mode.\n     Current Watch Window\n         Time remaining: %d seconds.\n"
                "         Login failures for current window: %d.\n",
             d->block_within, d->nfails);
    outf(s, "     Total login failures: %ld.\n", d->fails_total);
    return 0;
}

/* --- DHCP snooping and dynamic ARP inspection: commands and shows ----------------------------------- */

static int iface_targets(Session *s, int *l)
{
    if (s->mode == M_RANGE) {
        memcpy(l, s->range_if, (size_t)s->nrange * sizeof *l);
        return s->nrange;
    }
    l[0] = s->cur_if;
    return 1;
}

/* "1,3-5" into a list */
static int vlan_words(const char *w, int *out, int max)
{
    int n = 0;
    char buf[128];
    snprintf(buf, sizeof buf, "%s", w);
    char *save;
    for (char *t = strtok_r(buf, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        int a, b;
        if (sscanf(t, "%d-%d", &a, &b) == 2)
            for (int v = a; v <= b && n < max; v++)
                out[n++] = v;
        else if (sscanf(t, "%d", &a) == 1 && n < max)
            out[n++] = a;
    }
    return n;
}

static void list_set(int *list, int *n, const int *add, int na, int neg)
{
    for (int k = 0; k < na; k++) {
        int at = -1;
        for (int q = 0; q < *n; q++)
            if (list[q] == add[k])
                at = q;
        if (neg && at >= 0)
            list[at] = list[--*n];
        else if (!neg && at < 0 && *n < 16)
            list[(*n)++] = add[k];
    }
}

/* ip dhcp snooping | ip dhcp snooping vlan L | ip dhcp snooping information option */
int c_snoop(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (n == 3)
        d->snoop = !neg;
    else if (!strcmp(v[3], "vlan")) {
        int l[64];
        int nl = vlan_words(v[4], l, 64);
        list_set(d->snoop_vlans, &d->nsnoop_vlans, l, nl, neg);
    } else if (!strcmp(v[3], "information"))
        d->snoop_opt82_off = neg;
    changed(s);
    return 0;
}

/* (interface) ip dhcp snooping trust | ip dhcp snooping limit rate N | ip arp inspection trust */
int c_snoop_if(Session *s, char **v, int n, int neg)
{
    int l[MAX_IF], nl = iface_targets(s, l);
    for (int k = 0; k < nl; k++) {
        Iface *f = &s->dev->ifs[l[k]];
        if (!strcmp(v[1], "arp"))
            f->dai_trust = !neg;
        else if (!strcmp(v[3], "trust"))
            f->snoop_trust = !neg;
        else
            f->snoop_rate = neg ? 0 : atoi(v[n - 1]);
    }
    changed(s);
    return 0;
}

int c_dai(Session *s, char **v, int n, int neg)
{
    (void)n;
    int l[64];
    int nl = vlan_words(v[4], l, 64);
    list_set(s->dev->dai_vlans, &s->dev->ndai_vlans, l, nl, neg);
    changed(s);
    return 0;
}

static void list_text(Buf *b, const int *l, int n)
{
    int c[16];
    memcpy(c, l, (size_t)n * sizeof *c);
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (c[j] < c[i]) {
                int t = c[i];
                c[i] = c[j];
                c[j] = t;
            }
    for (int i = 0; i < n;) {
        int j = i;
        while (j + 1 < n && c[j + 1] == c[j] + 1)
            j++;
        buf_printf(b, "%s%d", i ? "," : "", c[i]);
        if (j > i)
            buf_printf(b, "-%d", c[j]);
        i = j + 1;
    }
}

void snoop_text(Buf *b, const Device *d)
{
    if (d->nsnoop_vlans) {
        buf_adds(b, "ip dhcp snooping vlan ");
        list_text(b, d->snoop_vlans, d->nsnoop_vlans);
        buf_adds(b, "\n");
    }
    if (d->snoop_opt82_off)
        buf_adds(b, "no ip dhcp snooping information option\n");
    if (d->snoop)
        buf_adds(b, "ip dhcp snooping\n");
    if (d->ndai_vlans) {
        buf_adds(b, "ip arp inspection vlan ");
        list_text(b, d->dai_vlans, d->ndai_vlans);
        buf_adds(b, "\n");
    }
}

void snoop_if_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    if (f->dai_trust)
        buf_adds(b, " ip arp inspection trust\n");
    if (f->snoop_trust)
        buf_adds(b, " ip dhcp snooping trust\n");
    if (f->snoop_rate)
        buf_printf(b, " ip dhcp snooping limit rate %d\n", f->snoop_rate);
    if (f->cdp_off)
        buf_adds(b, " no cdp enable\n");
}

int sh_snoop(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (n > 4 && !strcmp(v[4], "binding")) {
        out(s, "MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface\n"
               "------------------  ---------------  ----------  -------------  ----  --------------------\n");
        for (int k = 0; k < d->nsbind; k++) {
            const uint8_t *m = d->sbind[k].mac;
            char ms[20], ip[16];
            snprintf(ms, sizeof ms, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
            ip_str(d->sbind[k].ip, ip);
            long left = 86400 - (long)(time(NULL) - d->sbind[k].when);
            outf(s, "%-19s %-16s %-11ld %-14s %-5d %s\n", ms, ip, left, "dhcp-snooping", d->sbind[k].vlan,
                 d->ifs[d->sbind[k].ifidx].name);
        }
        outf(s, "Total number of bindings: %d\n\n", d->nsbind);
        return 0;
    }
    Buf b = {0};
    list_text(&b, d->snoop_vlans, d->nsnoop_vlans);
    outf(s, "Switch DHCP snooping is %s\nSwitch DHCP gleaning is disabled\n"
            "DHCP snooping is configured on following VLANs:\n%s\n"
            "DHCP snooping is operational on following VLANs:\n%s\n"
            "DHCP snooping is configured on the following L3 Interfaces:\n\n"
            "Insertion of option 82 is %s\n",
         d->snoop ? "enabled" : "disabled", d->nsnoop_vlans ? b.s : "none", d->snoop && d->nsnoop_vlans ? b.s : "none",
         d->snoop_opt82_off ? "disabled" : "enabled");
    buf_free(&b);
    const uint8_t *m = d->ifs[0].mac;
    outf(s, "   circuit-id default format: vlan-mod-port\n   remote-id: %02x%02x.%02x%02x.%02x%02x (MAC)\n",
         m[0], m[1], m[2], m[3], m[4], 0);
    out(s, "Option 82 on untrusted port is not allowed\n"
           "Verification of hwaddr field is enabled\n"
           "Verification of giaddr field is enabled\n"
           "DHCP snooping trust/rate is configured on the following Interfaces:\n\n"
           "Interface                  Trusted    Allow option    Rate limit (pps)\n"
           "-----------------------    -------    ------------    ----------------   \n");
    for (int i = 0; i < d->nif; i++) {
        const Iface *f = &d->ifs[i];
        if (!f->snoop_trust && !f->snoop_rate)
            continue;
        char rate[16];
        if (f->snoop_rate)
            snprintf(rate, sizeof rate, "%d", f->snoop_rate);
        else
            snprintf(rate, sizeof rate, "unlimited");
        outf(s, "%-26s %-10s %-15s %s\n  Custom circuit-ids:\n", f->name, f->snoop_trust ? "yes" : "no",
             f->snoop_trust ? "yes" : "no", rate);
    }
    return 0;
}

int sh_dai(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "\nSource Mac Validation      : Disabled\nDestination Mac Validation : Disabled\n"
           "IP Address Validation      : Disabled\n\n"
           " Vlan     Configuration    Operation   ACL Match          Static ACL\n"
           " ----     -------------    ---------   ---------          ----------\n");
    for (int k = 0; k < d->ndai_vlans; k++)
        outf(s, " %4d     Enabled          Active\n", d->dai_vlans[k]);
    out(s, "\n Vlan     ACL Logging      DHCP Logging      Probe Logging\n"
           " ----     -----------      ------------      -------------\n");
    for (int k = 0; k < d->ndai_vlans; k++)
        outf(s, " %4d     Deny             Deny              Off\n", d->dai_vlans[k]);
    out(s, "\n Vlan      Forwarded        Dropped     DHCP Drops      ACL Drops\n"
           " ----      ---------        -------     ----------      ---------\n");
    for (int k = 0; k < d->ndai_vlans; k++)
        outf(s, " %4d %14ld %14ld %14ld %14d\n", d->dai_vlans[k], d->dai_fwd, d->dai_drop, d->dai_drop, 0);
    return 0;
}
