/*
 * Packet captures. A capture watches one port (in, out or both); net.c hands
 * it every frame that crosses a port, as the bytes a real one is made of, and
 * it keeps those that match. Shown as Wireshark shows them (a line each, or
 * every field), as a hex dump, or saved as a pcap file Wireshark opens.
 *
 * Seen: ARP, IPv4 with ICMP (echo, unreachable, time exceeded), UDP (DHCP,
 * DNS, syslog and the rest by port) and TCP (the handshake, a refusal's
 * reset, HTTP, TLS's hello, Telnet's and SSH's logins), 802.1Q tags on
 * trunks. Not seen: the protocols' own timers (OSPF hellos, HSRP, STP BPDUs,
 * CDP) and IPv6.
 */
#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include "cli.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

CapCtx capx;
Cap6 cap6;
int cap_hold;
extern int net_quiet;

typedef struct {
    double t;               /* seconds since the capture started */
    int len, out;
    uint8_t *b;
} Frame;

typedef struct {
    int used;
    int ios;                /* monitor capture on the device (else the host's netsim capture) */
    char name[40];
    int dev, port;          /* port -1: none attached yet */
    int dirs;               /* 1 in, 2 out */
    int matched;            /* IOS: a match statement */
    int running;
    Frame *f;
    int n, cap;
    double t0, last;        /* t0: wall clock at start; last: the last frame sent by a command */
    double gen;             /* the timers' frames are in up to here (seconds since start) */
    double stopped;         /* when it stopped (seconds since start) */
    int unsorted;
    long serial;            /* the order captures were started */
    char bpf[256];          /* the host's capture: tcpdump's filter for what it keeps ("" all) */
    int job;                /* a PC's tcpdump or tshark: the PC's, not the host's */
} Capture;

#define NCAP 8
#define MAXFRAMES 20000
static Capture C[NCAP];
static long serial;
static int ip_id = 0x1a2b;

static double skew;         /* time netsim lets pass without waiting: a ping's second */

static double wall(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9 + skew;
}

void cap_tick(double sec)
{
    if (cap_on())
        skew += sec;
}

int cap_on(void)
{
    if (cap_hold > 0 || net_quiet)
        return 0;
    for (int k = 0; k < NCAP; k++)
        if (C[k].used && C[k].running)
            return 1;
    return 0;
}

static void cap_free(Capture *c)
{
    for (int i = 0; i < c->n; i++)
        free(c->f[i].b);
    free(c->f);
    memset(c, 0, sizeof *c);
}

static void jobs_reset(void);

void cap_reset(void)
{
    jobs_reset();
    for (int k = 0; k < NCAP; k++)
        cap_free(&C[k]);
    memset(&capx, 0, sizeof capx);
}

void cap_payload_clear(void)
{
    capx.req = capx.rep = NULL;
    capx.req_len = capx.rep_len = 0;
    capx.tcp_flags = 0;
    capx.tcp_data = NULL;
    capx.tcp_len = 0;
}

static int bpf_keeps(const char *bpf, const uint8_t *b, int len);

/* a frame into c's buffer at time t: padded to Ethernet's minimum, tagged if the wire tags it */
static void add_frame(Capture *c, double t, int out, int tag, const uint8_t *frame, int len)
{
    if (c->n >= MAXFRAMES)
        return;
    {
        {
            int body = len < 60 ? 60 : len;     /* padded to the 60-byte minimum */
            int total = body + (tag ? 4 : 0);
            uint8_t *b = xmalloc((size_t)total);
            memset(b, 0, (size_t)total);
            memcpy(b, frame, 12);
            int at = 12;
            if (tag) {
                b[12] = 0x81;
                b[13] = 0x00;
                b[14] = (uint8_t)(tag >> 8 & 0x0f);
                b[15] = (uint8_t)(tag & 255);
                at = 16;
            }
            memcpy(b + at, frame + 12, (size_t)len - 12);
            if (c->bpf[0] && !bpf_keeps(c->bpf, b, total)) {
                free(b);                    /* (the capture filter leaves it out) */
                return;
            }
            if (c->n == c->cap) {
                c->cap = c->cap ? c->cap * 2 : 64;
                c->f = xrealloc(c->f, (size_t)c->cap * sizeof *c->f);
            }
            c->f[c->n++] = (Frame){ t, total, out, b };
        }
    }
}

static void emit_timer(void *ctx, double t, const CapPt *pt, const uint8_t *fr, int len)
{
    Capture *c = ctx;
    if (c->dirs & (pt->out ? 2 : 1)) {
        add_frame(c, t, pt->out, pt->tag, fr, len);
        c->unsorted = 1;
    }
}

/* the timers' frames from where c left off up to `upto` (seconds since it started) */
static void catch_up(Capture *c, double upto)
{
    if (!c->used || c->port < 0 || upto <= c->gen)
        return;
    cap_periodic(c->dev, c->port, c->gen, upto, emit_timer, c);
    c->gen = upto;
}

/* bring c up to now (or to when it stopped), in time order */
static void settle(Capture *c)
{
    if (!c->used || c->port < 0)
        return;
    catch_up(c, c->running ? wall() - c->t0 : c->stopped);
    if (c->unsorted) {
        /* stable: equal times keep their order (the index rides in an int beside each frame) */
        typedef struct { Frame f; int i; } Ix;
        Ix *v = xmalloc((size_t)c->n * sizeof *v);
        for (int i = 0; i < c->n; i++)
            v[i] = (Ix){ c->f[i], i };
        for (int i = 1; i < c->n; i++) {    /* insertion: the timers' frames are few and nearly in place */
            Ix x = v[i];
            int j = i - 1;
            while (j >= 0 && v[j].f.t > x.f.t) {
                v[j + 1] = v[j];
                j--;
            }
            v[j + 1] = x;
        }
        for (int i = 0; i < c->n; i++)
            c->f[i] = v[i].f;
        free(v);
        c->unsorted = 0;
    }
}

static void stop_cap(Capture *c)
{
    settle(c);
    c->stopped = wall() - c->t0;
    catch_up(c, c->stopped);
    settle(c);
    c->running = 0;
}

void cap_record(const CapPt *pts, int n, const uint8_t *frame, int len)
{
    if (!cap_on())
        return;
    double now = wall();
    for (int p = 0; p < n; p++)
        for (int k = 0; k < NCAP; k++) {
            Capture *c = &C[k];
            if (!c->used || !c->running || c->dev != pts[p].dev || c->port != pts[p].port ||
                !(c->dirs & (pts[p].out ? 2 : 1)) || c->n >= MAXFRAMES)
                continue;
            double t = now - c->t0;
            if (c->n && t <= c->last)
                t = c->last + 0.000041;     /* the next hop, a moment later */
            c->last = t;
            if (t - c->gen >= 1.0)
                catch_up(c, t);             /* (now and then, so a long capture keeps its hellos) */
            add_frame(c, t, pts[p].out, pts[p].tag, frame, len);
        }
}

/* --- making frames --------------------------------------------------------------------------- */

static void put16(uint8_t *b, unsigned v)
{
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

static void put32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

static unsigned get16(const uint8_t *b)
{
    return (unsigned)b[0] << 8 | b[1];
}

static uint32_t get32(const uint8_t *b)
{
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

static uint32_t sum(const uint8_t *b, int n, uint32_t s)
{
    for (int i = 0; i + 1 < n; i += 2)
        s += get16(b + i);
    if (n & 1)
        s += (uint32_t)b[n - 1] << 8;
    return s;
}

static unsigned fold(uint32_t s)
{
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return ~s & 0xffff;
}

static int eth(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, unsigned type)
{
    memcpy(b, dmac, 6);
    memcpy(b + 6, smac, 6);
    put16(b + 12, type);
    return 14;
}

/* an IPv4 header at b for a payload of len; returns 20 */
static int ip_hdr(uint8_t *b, uint32_t src, uint32_t dst, int ttl, int proto, int len, int id, int df)
{
    b[0] = 0x45;
    b[1] = 0;
    put16(b + 2, (unsigned)(20 + len));
    put16(b + 4, (unsigned)id);
    put16(b + 6, df ? 0x4000 : 0);
    b[8] = (uint8_t)(ttl < 0 ? 0 : ttl > 255 ? 255 : ttl);
    b[9] = (uint8_t)proto;
    put16(b + 10, 0);
    put32(b + 12, src);
    put32(b + 16, dst);
    put16(b + 10, fold(sum(b, 20, 0)));
    return 20;
}

/* TCP and UDP checksums: over a pseudo-header */
static void l4_sum(uint8_t *l4, int len, uint32_t src, uint32_t dst, int proto, int at)
{
    uint8_t ph[12];
    put32(ph, src);
    put32(ph + 4, dst);
    ph[8] = 0;
    ph[9] = (uint8_t)proto;
    put16(ph + 10, (unsigned)len);
    unsigned c = fold(sum(l4, len, sum(ph, 12, 0)));
    if (proto == P_UDP && c == 0)
        c = 0xffff;
    put16(l4 + at, c);
}

/* an echo's data: what Windows, Linux and macOS, and IOS put in it */
static int echo_data(uint8_t *b, int os)
{
    if (os == OS_WINDOWS) {
        for (int i = 0; i < 32; i++)
            b[i] = (uint8_t)('a' + i % 23);
        return 32;
    }
    if (os == OS_LINUX || os == OS_MAC) {
        memset(b, 0, 8);
        put32(b, (uint32_t)time(NULL));
        for (int i = 8; i < 56; i++)
            b[i] = (uint8_t)(i + 8);
        return 56;
    }
    for (int i = 0; i < 72; i++)
        b[i] = i & 1 ? 0xcd : 0xab;
    return 72;
}

/* the first 8 bytes of a packet's transport header (what an ICMP error quotes) */
static void l4_head(uint8_t *b, const Packet *p)
{
    memset(b, 0, 8);
    if (p->proto == P_ICMP) {
        b[0] = (uint8_t)p->itype;
        put16(b + 4, (unsigned)p->sport);
        put16(b + 6, (unsigned)capx.echo_seq);
    } else {
        put16(b, (unsigned)p->sport);
        put16(b + 2, (unsigned)p->dport);
        if (p->proto == P_UDP)
            put16(b + 4, 8 + 32);
        else
            put32(b + 4, capx.tcp_seq);
    }
}

int cap_ip_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, const Packet *p, int ttl)
{
    int at = eth(b, dmac, smac, 0x0800);
    uint8_t *l4 = b + at + 20;
    int len = 0, df = 0;
    if (p->proto == P_ICMP) {
        l4[0] = (uint8_t)p->itype;
        l4[1] = 0;
        put16(l4 + 2, 0);
        if (p->itype == 8 || p->itype == 0) {
            /* Windows always says 1; Linux and macOS their process id; IOS a number per ping */
            int id = capx.echo_os == OS_WINDOWS ? 1 : capx.echo_os >= 0 ? 0x2f41 : p->sport;
            put16(l4 + 4, (unsigned)id);
            put16(l4 + 6, (unsigned)capx.echo_seq);
            len = 8 + echo_data(l4 + 8, capx.echo_os);
        } else {
            l4[1] = (uint8_t)capx.icmp_code;
            memset(l4 + 4, 0, 4);
            uint8_t q[8];
            l4_head(q, &capx.inner);
            int qlen = capx.inner.proto == P_ICMP ? 8 : capx.inner.proto == P_UDP ? 8 + 32 : 40;
            ip_hdr(l4 + 8, capx.inner.src, capx.inner.dst, capx.inner_ttl, capx.inner.proto, qlen - 0, capx.inner.sport & 0xffff, 0);
            memcpy(l4 + 28, q, 8);
            len = 36;
        }
        put16(l4 + 2, fold(sum(l4, len, 0)));
    } else if (p->proto == P_UDP) {
        const uint8_t *d = p->ack ? capx.rep : capx.req;
        int dl = p->ack ? capx.rep_len : capx.req_len;
        if (!d)
            dl = 0;
        if (dl > 1400)
            dl = 1400;
        put16(l4, (unsigned)p->sport);
        put16(l4 + 2, (unsigned)p->dport);
        put16(l4 + 4, (unsigned)(8 + dl));
        put16(l4 + 6, 0);
        if (dl)
            memcpy(l4 + 8, d, (size_t)dl);
        len = 8 + dl;
        l4_sum(l4, len, p->src, p->dst, P_UDP, 6);
    } else {
        int flags = capx.tcp_flags ? capx.tcp_flags : TH_SYN;
        int dl = capx.tcp_data ? capx.tcp_len : 0;
        if (dl > 1400)
            dl = 1400;
        int hl = flags & TH_SYN ? 24 : 20;
        put16(l4, (unsigned)p->sport);
        put16(l4 + 2, (unsigned)p->dport);
        put32(l4 + 4, capx.tcp_seq);
        put32(l4 + 8, flags & TH_ACK ? capx.tcp_ack : 0);
        l4[12] = (uint8_t)(hl / 4 << 4);
        l4[13] = (uint8_t)flags;
        put16(l4 + 14, flags & TH_RST ? 0 : flags == (TH_SYN | TH_ACK) ? 65160 : 64240);
        put16(l4 + 16, 0);
        put16(l4 + 18, 0);
        if (hl == 24) {
            l4[20] = 2;     /* MSS 1460 */
            l4[21] = 4;
            put16(l4 + 22, 1460);
        }
        if (dl)
            memcpy(l4 + hl, capx.tcp_data, (size_t)dl);
        len = hl + dl;
        l4_sum(l4, len, p->src, p->dst, P_TCP, 16);
        df = 1;
    }
    ip_hdr(b + at, p->src, p->dst, ttl, p->proto, len, ip_id, df);
    return at + 20 + len;
}

/* a new IPv4 identification: one per packet sent (each hop shows the same) */
int cap_new_id(void)
{
    ip_id = (ip_id + 1) & 0xffff;
    return ip_id;
}

/* an IPv6 packet; the checksum of ICMPv6, UDP or OSPFv3 filled in over the pseudo-header */
int cap_ip6_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, const uint8_t src[16], const uint8_t dst[16],
                  int hlim, int nh, const uint8_t *pl, int plen, int tclass)
{
    int at = eth(b, dmac, smac, 0x86dd);
    uint8_t *h = b + at;
    put32(h, 0x60000000u | (uint32_t)tclass << 20);
    put16(h + 4, (unsigned)plen);
    h[6] = (uint8_t)nh;
    h[7] = (uint8_t)(hlim < 0 ? 0 : hlim > 255 ? 255 : hlim);
    memcpy(h + 8, src, 16);
    memcpy(h + 24, dst, 16);
    uint8_t *p = h + 40;
    memcpy(p, pl, (size_t)plen);
    int cs = nh == 58 ? 2 : nh == 17 ? 6 : nh == 89 ? 12 : -1;
    if (cs >= 0) {
        put16(p + cs, 0);
        uint8_t ph[40];
        memcpy(ph, src, 16);
        memcpy(ph + 16, dst, 16);
        put32(ph + 32, (uint32_t)plen);
        put32(ph + 36, (uint32_t)nh);
        unsigned c = fold(sum(p, plen, sum(ph, 40, 0)));
        put16(p + cs, nh == 17 && !c ? 0xffff : c);
    }
    return at + 40 + plen;
}

/* the packet cap6 describes, to dst */
int cap_v6_packet(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, const uint8_t dst[16], int hlim)
{
    uint8_t p[200];
    int n = 0, nh = 58;
    memset(p, 0, sizeof p);
    if (cap6.type == 0) {           /* a UDP probe */
        nh = 17;
        put16(p, (unsigned)cap6.sport);
        put16(p + 2, (unsigned)cap6.dport);
        put16(p + 4, 8 + 32);
        n = 40;
    } else if (cap6.type == 128 || cap6.type == 129) {
        p[0] = (uint8_t)cap6.type;
        put16(p + 4, (unsigned)cap6.id);
        put16(p + 6, (unsigned)cap6.seq);
        n = 8 + echo_data(p + 8, cap6.os);
    } else {                        /* unreachable (1) or time exceeded (3): the packet it is about */
        p[0] = (uint8_t)cap6.type;
        p[1] = (uint8_t)cap6.code;
        uint8_t *q = p + 8;
        int ilen = cap6.itype ? 8 + 32 : 40;
        put32(q, 0x60000000u);
        put16(q + 4, (unsigned)ilen);
        q[6] = cap6.itype ? 58 : 17;
        q[7] = (uint8_t)cap6.ihl;
        memcpy(q + 8, cap6.isrc, 16);
        memcpy(q + 24, cap6.idst, 16);
        if (cap6.itype) {
            q[40] = (uint8_t)cap6.itype;
            put16(q + 44, (unsigned)cap6.id);
            put16(q + 46, (unsigned)cap6.seq);
        } else {
            put16(q + 40, (unsigned)cap6.isport);
            put16(q + 42, (unsigned)cap6.idport);
            put16(q + 44, 40);
        }
        n = 8 + 48;
    }
    return cap_ip6_frame(b, dmac, smac, cap6.src, dst, hlim, nh, p, n, 0);
}

int cap_arp_frame(uint8_t *b, int op, const uint8_t *smac, uint32_t sip, const uint8_t *tmac, uint32_t tip)
{
    static const uint8_t bc[6] = { 255, 255, 255, 255, 255, 255 }, zero[6] = { 0 };
    int at = eth(b, op == 1 ? bc : tmac, smac, 0x0806);
    uint8_t *a = b + at;
    put16(a, 1);
    put16(a + 2, 0x0800);
    a[4] = 6;
    a[5] = 4;
    put16(a + 6, (unsigned)op);
    memcpy(a + 8, smac, 6);
    put32(a + 14, sip);
    memcpy(a + 18, op == 1 ? zero : tmac, 6);
    put32(a + 24, tip);
    return at + 28;
}

int cap_udp_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, uint32_t src, uint32_t dst, int ttl,
                  int sport, int dport, const uint8_t *data, int len)
{
    int at = eth(b, dmac, smac, 0x0800);
    uint8_t *l4 = b + at + 20;
    put16(l4, (unsigned)sport);
    put16(l4 + 2, (unsigned)dport);
    put16(l4 + 4, (unsigned)(8 + len));
    put16(l4 + 6, 0);
    memcpy(l4 + 8, data, (size_t)len);
    l4_sum(l4, 8 + len, src, dst, P_UDP, 6);
    ip_hdr(b + at, src, dst, ttl, P_UDP, 8 + len, cap_new_id(), 0);
    return at + 28 + len;
}

int cap_dhcp_msg(uint8_t *b, int type, uint32_t xid, const uint8_t *chaddr, uint32_t ciaddr, uint32_t yiaddr,
                 uint32_t giaddr, uint32_t server, uint32_t mask, uint32_t gw, uint32_t dns, uint32_t want)
{
    memset(b, 0, 300);
    int reply = type == 2 || type == 5 || type == 6;
    b[0] = reply ? 2 : 1;
    b[1] = 1;
    b[2] = 6;
    b[3] = giaddr && !reply ? 1 : 0;
    put32(b + 4, xid);
    put32(b + 12, ciaddr);
    put32(b + 16, yiaddr);
    put32(b + 24, giaddr);
    memcpy(b + 28, chaddr, 6);
    put32(b + 236, 0x63825363);
    uint8_t *o = b + 240;
    *o++ = 53, *o++ = 1, *o++ = (uint8_t)type;
    if (!reply) {
        *o++ = 61, *o++ = 7, *o++ = 1;
        memcpy(o, chaddr, 6);
        o += 6;
    }
    if (type == 3 && want) {
        *o++ = 50, *o++ = 4;
        put32(o, want);
        o += 4;
    }
    if ((type == 3 || type == 7) && server) {
        *o++ = 54, *o++ = 4;
        put32(o, server);
        o += 4;
    }
    if (type == 1 || type == 3) {
        *o++ = 55, *o++ = 4, *o++ = 1, *o++ = 3, *o++ = 6, *o++ = 15;
    }
    if (reply) {
        *o++ = 54, *o++ = 4;
        put32(o, server);
        o += 4;
        *o++ = 51, *o++ = 4;
        put32(o, 86400);
        o += 4;
        *o++ = 1, *o++ = 4;
        put32(o, mask);
        o += 4;
        if (gw) {
            *o++ = 3, *o++ = 4;
            put32(o, gw);
            o += 4;
        }
        if (dns) {
            *o++ = 6, *o++ = 4;
            put32(o, dns);
            o += 4;
        }
    }
    *o++ = 255;
    int len = (int)(o - b);
    return len < 300 ? 300 : len;
}

/* --- DNS on the wire --------------------------------------------------------------------------- */

static uint8_t dnsq[512], dnsr[1024];
static int dns_id = 0x7e21;

static int put_name(uint8_t *b, const char *name)
{
    int n = 0;
    while (*name) {
        size_t l = strcspn(name, ".");
        if (l > 63)
            l = 63;
        b[n++] = (uint8_t)l;
        memcpy(b + n, name, l);
        n += (int)l;
        name += l;
        if (*name == '.')
            name++;
    }
    b[n++] = 0;
    return n;
}

static int wire_type(int t)
{
    static const int W[] = { 0, 1, 28, 5, 15, 2, 12 };
    return t >= 1 && t <= 6 ? W[t] : 1;
}

static int type_of(const char *w)
{
    static const char *T[] = { "", "A", "AAAA", "CNAME", "MX", "NS", "PTR" };
    for (int k = 1; k < 7; k++)
        if (!strcmp(w, T[k]))
            return k;
    return 0;
}

int cap_dns_last_id(void)
{
    return dns_id;
}

void cap_dns_payload(const char *name, int type, const char *ans, int nx)
{
    if (!type)
        type = RR_A;
    dns_id = (dns_id * 7 + 0x3b1) & 0xffff;
    uint8_t *q = dnsq;
    put16(q, (unsigned)dns_id);
    put16(q + 2, 0x0100);
    put16(q + 4, 1);
    put16(q + 6, 0);
    put16(q + 8, 0);
    put16(q + 10, 0);
    int n = 12 + put_name(q + 12, name);
    put16(q + n, (unsigned)wire_type(type));
    put16(q + n + 2, 1);
    n += 4;
    int qlen = n;
    memcpy(dnsr, dnsq, (size_t)qlen);
    put16(dnsr + 2, nx ? 0x8583 : 0x8580);
    int an = 0, r = qlen;
    for (const char *p = ans ? ans : ""; *p && r < 900; ) {
        size_t l = strcspn(p, "\n");
        char line[400], *f1, *f2, *f3, *save;
        snprintf(line, sizeof line, "%.*s", (int)l, p);
        p += l + (p[l] == '\n');
        if (!(f1 = strtok_r(line, "\t", &save)) || !(f2 = strtok_r(NULL, "\t", &save)) ||
            !(f3 = strtok_r(NULL, "\t", &save)))
            continue;
        int t = type_of(f2);
        if (!t)
            continue;
        if (!strcasecmp(f1, name)) {
            put16(dnsr + r, 0xc00c);
            r += 2;
        } else
            r += put_name(dnsr + r, f1);
        put16(dnsr + r, (unsigned)wire_type(t));
        put16(dnsr + r + 2, 1);
        put32(dnsr + r + 4, 3600);
        int rd = r + 10;
        int len = 0;
        uint32_t a4;
        uint8_t a6[16];
        if (t == RR_A && ip_parse(f3, &a4) == 0) {
            put32(dnsr + rd, a4);
            len = 4;
        } else if (t == RR_AAAA && ip6_parse(f3, a6) == 0) {
            memcpy(dnsr + rd, a6, 16);
            len = 16;
        } else if (t == RR_MX) {
            int pref = atoi(f3);
            const char *host = strchr(f3, ' ');
            put16(dnsr + rd, (unsigned)pref);
            len = 2 + put_name(dnsr + rd + 2, host ? host + 1 : "");
        } else
            len = put_name(dnsr + rd, f3);
        put16(dnsr + r + 8, (unsigned)len);
        r = rd + len;
        an++;
    }
    put16(dnsr + 6, (unsigned)an);
    capx.req = dnsq;
    capx.req_len = qlen;
    capx.rep = dnsr;
    capx.rep_len = r;
}

/* --- reading frames back ----------------------------------------------------------------------- */

typedef struct {
    const uint8_t *b;
    int len;
    const uint8_t *dmac, *smac;
    int vlan, pri;
    unsigned etype;
    int l3;                 /* offset of the network header */
    int arp, op;
    int ip, ttl, proto, ipid, iplen, ipflags, ipsum;
    uint32_t src, dst;
    int l4, l4len;          /* offset and length of the transport header and payload */
    int itype, icode, iid, iseq;
    int sport, dport, ulen;
    uint32_t seq, ack;
    int flags, win, thl;
    int pay, paylen;        /* the application's bytes */
    int llc;                /* an 802.3 frame (a length, not a type): its LLC header at l3 */
    int stp, cdp, lldp;     /* offsets of a BPDU, a CDP message, LLDP's TLVs (0: none) */
    int pvst, pvid;         /* Cisco's PVST+ BPDU, and its VLAN */
    int ip6, hlim, nh6;     /* IPv6: hop limit, next header */
    uint8_t src6[16], dst6[16];
} Dec;

static void decode(Dec *d, const uint8_t *b, int len)
{
    memset(d, 0, sizeof *d);
    d->b = b;
    d->len = len;
    if (len < 14)
        return;
    d->dmac = b;
    d->smac = b + 6;
    int at = 12;
    d->etype = get16(b + 12);
    if (d->etype == 0x8100 && len >= 18) {
        d->pri = b[14] >> 5;
        d->vlan = (int)(get16(b + 14) & 0x0fff);
        d->etype = get16(b + 16);
        at = 16;
    }
    d->l3 = at + 2;
    const uint8_t *n = b + d->l3;
    int left = len - d->l3;
    if (d->etype == 0x0806 && left >= 28) {
        d->arp = 1;
        d->op = (int)get16(n + 6);
        return;
    }
    if (d->etype <= 1500 && left >= 3) {        /* 802.3: LLC, maybe SNAP */
        d->llc = 1;
        if (n[0] == 0x42 && n[1] == 0x42 && left >= 3 + 35)
            d->stp = d->l3 + 3;
        else if (n[0] == 0xaa && n[1] == 0xaa && left >= 8 && n[3] == 0 && n[4] == 0 && n[5] == 0x0c) {
            unsigned pid = get16(n + 6);
            if (pid == 0x2000 && left >= 12)
                d->cdp = d->l3 + 8;
            else if (pid == 0x010b && left >= 8 + 35) {
                d->stp = d->l3 + 8;
                d->pvst = 1;
                int tl = d->stp + 36;           /* (a config BPDU padded to 36) */
                if (tl + 6 <= len)
                    d->pvid = (int)get16(b + tl + 4);
            }
        }
        return;
    }
    if (d->etype == 0x88cc) {
        d->lldp = d->l3;
        return;
    }
    if (d->etype == 0x86dd && left >= 40) {
        d->ip6 = 1;
        memcpy(d->src6, n + 8, 16);
        memcpy(d->dst6, n + 24, 16);
        d->hlim = n[7];
        d->nh6 = n[6];
        d->proto = n[6];
        d->l4 = d->l3 + 40;
        d->l4len = (int)get16(n + 4);
        if (d->l4 + d->l4len > len)
            d->l4len = len - d->l4;
        const uint8_t *t = b + d->l4;
        if (d->proto == 58 && d->l4len >= 8) {
            d->itype = t[0];
            d->icode = t[1];
            d->iid = (int)get16(t + 4);
            d->iseq = (int)get16(t + 6);
        } else if (d->proto == P_UDP && d->l4len >= 8) {
            d->sport = (int)get16(t);
            d->dport = (int)get16(t + 2);
            d->ulen = (int)get16(t + 4);
            d->pay = d->l4 + 8;
            d->paylen = d->l4len - 8;
        }
        return;
    }
    if (d->etype != 0x0800 || left < 20)
        return;
    d->ip = 1;
    int ihl = (n[0] & 15) * 4;
    d->iplen = (int)get16(n + 2);
    d->ipid = (int)get16(n + 4);
    d->ipflags = (int)get16(n + 6);
    d->ttl = n[8];
    d->proto = n[9];
    d->ipsum = (int)get16(n + 10);
    d->src = get32(n + 12);
    d->dst = get32(n + 16);
    d->l4 = d->l3 + ihl;
    d->l4len = d->iplen - ihl;
    if (d->l4 + d->l4len > len)
        d->l4len = len - d->l4;
    const uint8_t *t = b + d->l4;
    if (d->proto == P_ICMP && d->l4len >= 8) {
        d->itype = t[0];
        d->icode = t[1];
        d->iid = (int)get16(t + 4);
        d->iseq = (int)get16(t + 6);
    } else if (d->proto == P_UDP && d->l4len >= 8) {
        d->sport = (int)get16(t);
        d->dport = (int)get16(t + 2);
        d->ulen = (int)get16(t + 4);
        d->pay = d->l4 + 8;
        d->paylen = d->ulen - 8;
        if (d->pay + d->paylen > len)
            d->paylen = len - d->pay;
    } else if (d->proto == P_TCP && d->l4len >= 20) {
        d->sport = (int)get16(t);
        d->dport = (int)get16(t + 2);
        d->seq = get32(t + 4);
        d->ack = get32(t + 8);
        d->thl = (t[12] >> 4) * 4;
        d->flags = t[13];
        d->win = (int)get16(t + 14);
        d->pay = d->l4 + d->thl;
        d->paylen = d->l4len - d->thl;
        if (d->paylen < 0)
            d->paylen = 0;
    }
}

static void mac_s(const uint8_t *m, char *o)
{
    sprintf(o, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static int is_bcast(const uint8_t *m)
{
    return m[0] == 255 && m[1] == 255 && m[2] == 255 && m[3] == 255 && m[4] == 255 && m[5] == 255;
}

/* the application, by its port (and whether it carries anything) */
static const char *app(const Dec *d)
{
    int lo = d->sport < d->dport ? d->sport : d->dport;
    int p[2] = { d->sport, d->dport };
    if (d->proto == 89)
        return "OSPF";
    if (d->proto == 112)
        return "VRRP";
    if (d->proto == 58 && d->ip6)
        return "ICMPv6";
    if (d->proto == P_UDP && (p[0] == 1985 || p[1] == 1985) && d->paylen > 0)
        return d->dst == 0xe0000066 ? "HSRPv2" : "HSRP";
    if (d->proto == P_UDP) {
        for (int k = 0; k < 2; k++) {
            if (p[k] == 53)
                return "DNS";
            if (p[k] == 67 || p[k] == 68)
                return "DHCP";
            if (p[k] == 514 && d->paylen)
                return "Syslog";
            if (p[k] == 123 && d->paylen)
                return "NTP";
            if (p[k] == 1812 && d->paylen)
                return "RADIUS";
        }
        return "UDP";
    }
    if (d->proto == P_TCP && d->paylen > 0) {
        for (int k = 0; k < 2; k++) {
            if (p[k] == 80)
                return "HTTP";
            if (p[k] == 23)
                return "TELNET";
            if (p[k] == 22)
                return d->paylen > 4 && !memcmp(d->b + d->pay, "SSH-", 4) ? "SSH" : "SSHv2";
            if (p[k] == 443)
                return "TLSv1.3";
            if (p[k] == 49)
                return "TACACS+";
        }
        (void)lo;
    }
    return d->proto == P_TCP ? "TCP" : d->proto == P_ICMP ? "ICMP" : "IPv4";
}

/* a name in a DNS message at off; the offset after it */
static int dns_name(const uint8_t *m, int mlen, int off, char *out, size_t n)
{
    size_t w = 0;
    int end = -1, jumps = 0;
    out[0] = '\0';
    while (off < mlen && jumps < 16) {
        int l = m[off];
        if ((l & 0xc0) == 0xc0 && off + 1 < mlen) {
            if (end < 0)
                end = off + 2;
            off = (l & 0x3f) << 8 | m[off + 1];
            jumps++;
            continue;
        }
        if (!l) {
            if (end < 0)
                end = off + 1;
            break;
        }
        if (off + 1 + l > mlen)
            break;
        if (w && w + 1 < n)
            out[w++] = '.';
        for (int i = 0; i < l && w + 1 < n; i++)
            out[w++] = (char)m[off + 1 + i];
        out[w] = '\0';
        off += 1 + l;
    }
    return end < 0 ? mlen : end;
}

static const char *tname(int t)
{
    switch (t) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 12: return "PTR";
    case 15: return "MX";
    case 28: return "AAAA";
    }
    return "Unknown";
}

/* "A web.example.com CNAME x A 1.2.3.4": a DNS message's question and answers */
static void dns_info(const Dec *d, Buf *o, int detail)
{
    const uint8_t *m = d->b + d->pay;
    int ml = d->paylen;
    if (ml < 12) {
        buf_adds(o, detail ? "" : "Malformed");
        return;
    }
    unsigned id = get16(m), fl = get16(m + 2);
    int qd = (int)get16(m + 4), an = (int)get16(m + 6);
    int resp = fl >> 15, rcode = (int)(fl & 15);
    char qn[256] = "";
    int off = 12, qt = 1;
    if (qd) {
        off = dns_name(m, ml, off, qn, sizeof qn);
        if (off + 4 <= ml)
            qt = (int)get16(m + off);
        off += 4;
    }
    if (detail) {
        buf_printf(o, "Domain Name System (%s)\n    Transaction ID: 0x%04x\n    Flags: 0x%04x %s%s\n"
                      "    Questions: %d\n    Answer RRs: %d\n    Authority RRs: 0\n    Additional RRs: 0\n"
                      "    Queries\n        %s: type %s, class IN\n", resp ? "response" : "query", id, fl,
                   resp ? "Standard query response, " : "Standard query",
                   resp ? (rcode == 3 ? "No such name" : "No error") : "", qd, an, qn, tname(qt));
        if (an)
            buf_adds(o, "    Answers\n");
    } else {
        buf_printf(o, "Standard query %s0x%04x %s%s %s", resp ? "response " : "", id,
                   resp && rcode == 3 ? "No such name " : "", tname(qt), qn);
    }
    for (int k = 0; k < an && off + 10 <= ml; k++) {
        char nm[256], v[300];
        off = dns_name(m, ml, off, nm, sizeof nm);
        if (off + 10 > ml)
            break;
        int t = (int)get16(m + off), rl = (int)get16(m + off + 8);
        int rd = off + 10;
        if (rd + rl > ml)
            break;
        v[0] = '\0';
        if (t == 1 && rl == 4)
            ip_str(get32(m + rd), v);
        else if (t == 28 && rl == 16)
            ip6_str(m + rd, v, 0);
        else if (t == 15) {
            char h[256];
            dns_name(m, ml, rd + 2, h, sizeof h);
            snprintf(v, sizeof v, "%u %s", get16(m + rd), h);
        } else
            dns_name(m, ml, rd, v, sizeof v);
        if (detail)
            buf_printf(o, "        %s: type %s, class IN, %s %s\n", nm, tname(t),
                       t == 1 || t == 28 ? "addr" : t == 15 ? "preference/mx" : t == 5 ? "cname" : t == 2 ? "ns" : "ptr", v);
        else
            buf_printf(o, " %s %s", tname(t), v);
        off = rd + rl;
    }
}

static const char *DHCPT[] = { "", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform" };

static int dhcp_type(const uint8_t *m, int ml)
{
    for (int o = 240; o + 1 < ml && m[o] != 255;) {
        if (!m[o]) {
            o++;
            continue;
        }
        if (m[o] == 53 && o + 2 < ml)
            return m[o + 2];
        o += 2 + m[o + 1];
    }
    return 0;
}

static void dhcp_detail(const Dec *d, Buf *o)
{
    const uint8_t *m = d->b + d->pay;
    int ml = d->paylen;
    if (ml < 240)
        return;
    char a[4][16], mac[24];
    for (int k = 0; k < 4; k++)
        ip_str(get32(m + 12 + 4 * k), a[k]);
    mac_s(m + 28, mac);
    int t = dhcp_type(m, ml);
    buf_printf(o, "Dynamic Host Configuration Protocol (%s)\n    Message type: %s (%d)\n    Hardware type: Ethernet (0x01)\n"
                  "    Hardware address length: 6\n    Hops: %d\n    Transaction ID: 0x%08x\n    Seconds elapsed: 0\n"
                  "    Bootp flags: 0x0000 (Unicast)\n    Client IP address: %s\n    Your (client) IP address: %s\n"
                  "    Next server IP address: %s\n    Relay agent IP address: %s\n    Client MAC address: %s\n"
                  "    Magic cookie: DHCP\n", t > 0 && t < 9 ? DHCPT[t] : "?", m[0] == 1 ? "Boot Request" : "Boot Reply",
               m[0], m[3], get32(m + 4), a[0], a[1], a[2], a[3], mac);
    for (int p = 240; p + 1 < ml && m[p] != 255;) {
        if (!m[p]) {
            p++;
            continue;
        }
        int c = m[p], l = m[p + 1];
        const uint8_t *v = m + p + 2;
        char x[16];
        if (p + 2 + l > ml)
            break;
        switch (c) {
        case 53: buf_printf(o, "    Option: (53) DHCP Message Type (%s)\n", v[0] < 9 ? DHCPT[v[0]] : "?"); break;
        case 61: mac_s(v + 1, mac); buf_printf(o, "    Option: (61) Client identifier\n        Client MAC address: %s\n", mac); break;
        case 50: ip_str(get32(v), x); buf_printf(o, "    Option: (50) Requested IP Address (%s)\n", x); break;
        case 54: ip_str(get32(v), x); buf_printf(o, "    Option: (54) DHCP Server Identifier (%s)\n", x); break;
        case 51: buf_printf(o, "    Option: (51) IP Address Lease Time\n        IP Address Lease Time: (%us) 1 day\n", get32(v)); break;
        case 1: ip_str(get32(v), x); buf_printf(o, "    Option: (1) Subnet Mask (%s)\n", x); break;
        case 3: ip_str(get32(v), x); buf_printf(o, "    Option: (3) Router\n        Router: %s\n", x); break;
        case 6: ip_str(get32(v), x); buf_printf(o, "    Option: (6) Domain Name Server\n        Domain Name Server: %s\n", x); break;
        case 55: buf_adds(o, "    Option: (55) Parameter Request List\n        Parameter Request List Item: (1) Subnet Mask\n"
                             "        Parameter Request List Item: (3) Router\n        Parameter Request List Item: (6) Domain Name Server\n"
                             "        Parameter Request List Item: (15) Domain Name\n"); break;
        }
        p += 2 + l;
    }
    buf_adds(o, "    Option: (255) End\n");
}

static const char *FAC[] = { "KERN", "USER", "MAIL", "DAEMON", "AUTH", "SYSLOG", "LPR", "NEWS", "UUCP", "CRON",
                             "AUTHPRIV", "FTP", "NTP", "AUDIT", "ALERT", "CLOCK", "LOCAL0", "LOCAL1", "LOCAL2",
                             "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7" };
static const char *SEV[] = { "EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG" };

/* printable text, a line of it */
static void text_line(Buf *o, const uint8_t *p, int n, int max)
{
    for (int i = 0; i < n && i < max; i++) {
        if (p[i] == '\r')
            buf_adds(o, "\\r");
        else if (p[i] == '\n')
            buf_adds(o, "\\n");
        else if (p[i] >= 32 && p[i] < 127)
            buf_add(o, (const char *)p + i, 1);
        else
            buf_adds(o, ".");
    }
}

/* the state a capture's frames build up: which request a reply answers, TCP's starting numbers */
typedef struct {
    int no;
    int id, seq;
    uint32_t src, dst;
} Echo;
typedef struct {
    uint32_t a, b;
    int pa, pb;
    uint32_t isn_a, isn_b;
    int have_a, have_b;
} Flow;
typedef struct {
    Echo e[256];
    int ne;
    Flow f[64];
    int nf;
} Ctx;

static Flow *flow(Ctx *x, const Dec *d, int *rev)
{
    for (int k = 0; k < x->nf; k++) {
        Flow *f = &x->f[k];
        if (f->a == d->src && f->b == d->dst && f->pa == d->sport && f->pb == d->dport) {
            *rev = 0;
            return f;
        }
        if (f->b == d->src && f->a == d->dst && f->pb == d->sport && f->pa == d->dport) {
            *rev = 1;
            return f;
        }
    }
    Flow *f = &x->f[x->nf < 64 ? x->nf++ : 63];
    memset(f, 0, sizeof *f);
    f->a = d->src, f->b = d->dst, f->pa = d->sport, f->pb = d->dport;
    *rev = 0;
    return f;
}

/* relative sequence and acknowledgement numbers, as Wireshark shows them */
static void tcp_rel(Ctx *x, const Dec *d, uint32_t *seq, uint32_t *ack)
{
    int rev;
    Flow *f = flow(x, d, &rev);
    uint32_t *mine = rev ? &f->isn_b : &f->isn_a, *theirs = rev ? &f->isn_a : &f->isn_b;
    int *hm = rev ? &f->have_b : &f->have_a, *ht = rev ? &f->have_a : &f->have_b;
    if (!*hm) {
        *mine = d->flags & TH_SYN ? d->seq : d->seq - 1;
        *hm = 1;
    }
    if (!*ht && d->flags & TH_ACK) {
        *theirs = d->ack - 1;
        *ht = 1;
    }
    *seq = d->seq - *mine;
    *ack = d->flags & TH_ACK ? d->ack - *theirs : 0;
}

static void tcp_flags_s(int f, char *o)
{
    static const struct { int bit; const char *n; } F[] = { { TH_FIN, "FIN" }, { TH_SYN, "SYN" }, { TH_RST, "RST" },
                                                             { TH_PSH, "PSH" }, { TH_ACK, "ACK" } };
    o[0] = '\0';
    for (int k = 0; k < 5; k++)
        if (f & F[k].bit) {
            if (o[0])
                strcat(o, ", ");
            strcat(o, F[k].n);
        }
}

/* "32768/1/00:1b:54:60:40:00": a bridge ID as Wireshark writes it (priority/VLAN/MAC) */
static void bridge_s(const uint8_t *p, char *o)
{
    char m[24];
    mac_s(p + 2, m);
    unsigned v = get16(p);
    sprintf(o, "%u/%u/%s", v & 0xf000, v & 0x0fff, m);
}

/* a CDP TLV's value: its length, or -1 */
static int cdp_find(const Dec *d, int type, const uint8_t **v)
{
    const uint8_t *c = d->b + d->cdp;
    int len = d->len - d->cdp;
    for (int at = 4; at + 4 <= len;) {
        int t = (int)get16(c + at), l = (int)get16(c + at + 2);
        if (l < 4 || at + l > len)
            break;
        if (t == type) {
            *v = c + at + 4;
            return l - 4;
        }
        at += l;
    }
    return -1;
}

/* an LLDP TLV's value: its length, or -1 */
static int lldp_find(const Dec *d, int type, const uint8_t **v)
{
    const uint8_t *c = d->b + d->lldp;
    int len = d->len - d->lldp;
    for (int at = 0; at + 2 <= len;) {
        int t = c[at] >> 1, l = (c[at] & 1) << 8 | c[at + 1];
        if (!t || at + 2 + l > len)
            break;
        if (t == type) {
            *v = c + at + 2;
            return l;
        }
        at += 2 + l;
    }
    return -1;
}

static const char *icmp6_name(int t)
{
    switch (t) {
    case 1: return "Destination Unreachable";
    case 3: return "Time Exceeded";
    case 128: return "Echo (ping) request";
    case 129: return "Echo (ping) reply";
    case 133: return "Router Solicitation";
    case 134: return "Router Advertisement";
    case 135: return "Neighbor Solicitation";
    case 136: return "Neighbor Advertisement";
    }
    return "Unknown";
}

/* the Info column for what is not IPv4 or ARP: spanning tree, CDP, LLDP, IPv6 */
static int info_more(Ctx *x, const Dec *d, int no, Buf *o, const char **proto)
{
    (void)x, (void)no;
    char r[48], m[24];
    if (d->stp) {
        const uint8_t *s = d->b + d->stp;
        *proto = "STP";
        bridge_s(s + 5, r);
        buf_printf(o, "%s Root = %s  Cost = %u  Port = 0x%04x", s[3] == 2 ? "RST." : "Conf.", r, get32(s + 13),
                   get16(s + 25));
        return 1;
    }
    if (d->cdp) {
        const uint8_t *v;
        int l;
        *proto = "CDP";
        buf_adds(o, "Device ID: ");
        if ((l = cdp_find(d, 1, &v)) >= 0)
            text_line(o, v, l, 64);
        buf_adds(o, "  Port ID: ");
        if ((l = cdp_find(d, 3, &v)) >= 0)
            text_line(o, v, l, 64);
        buf_adds(o, "  ");
        return 1;
    }
    if (d->llc) {
        *proto = "LLC";
        buf_adds(o, "Logical-Link Control");
        return 1;
    }
    if (d->lldp) {
        const uint8_t *v;
        int l;
        *proto = "LLDP";
        if ((l = lldp_find(d, 1, &v)) == 7 && v[0] == 4) {
            mac_s(v + 1, m);
            buf_printf(o, "MA/%s ", m);
        }
        if ((l = lldp_find(d, 2, &v)) > 1) {
            buf_adds(o, v[0] == 5 ? "IN/" : "");
            text_line(o, v + 1, l - 1, 40);
        }
        if ((l = lldp_find(d, 3, &v)) == 2)
            buf_printf(o, " %u", get16(v));
        if ((l = lldp_find(d, 5, &v)) > 0) {
            buf_adds(o, " SysN=");
            text_line(o, v, l, 40);
        }
        return 1;
    }
    if (!d->ip6)
        return 0;
    if (d->proto == 89) {
        *proto = "OSPF";
        buf_adds(o, "Hello Packet");
        return 1;
    }
    if (d->proto == 58) {
        const uint8_t *t = d->b + d->l4;
        char a6[48];
        *proto = "ICMPv6";
        if (d->itype == 128 || d->itype == 129)
            buf_printf(o, "%s id=0x%04x, seq=%d, hop limit=%d", icmp6_name(d->itype), d->iid, d->iseq, d->hlim);
        else if (d->itype == 135 && d->l4len >= 24) {
            ip6_str(t + 8, a6, 0);
            buf_printf(o, "Neighbor Solicitation for %s", a6);
            if (d->l4len >= 32 && t[24] == 1) {
                mac_s(t + 26, m);
                buf_printf(o, " from %s", m);
            }
        } else if (d->itype == 136 && d->l4len >= 24) {
            ip6_str(t + 8, a6, 0);
            buf_printf(o, "Neighbor Advertisement %s (%s%s%s)", a6, t[4] & 0x80 ? "rtr, " : "", t[4] & 0x40 ? "sol, " : "",
                       t[4] & 0x20 ? "ovr" : "");
            if (d->l4len >= 32 && t[24] == 2) {
                mac_s(t + 26, m);
                buf_printf(o, " is at %s", m);
            }
        } else if (d->itype == 134) {
            mac_s(d->smac, m);
            buf_printf(o, "Router Advertisement from %s", m);
        } else if (d->itype == 1) {
            static const char *C[] = { "no route to destination", "communication with destination administratively prohibited",
                                       "beyond scope of source address", "Address unreachable", "Port unreachable" };
            buf_printf(o, "Destination Unreachable (%s)", d->icode >= 0 && d->icode < 5 ? C[d->icode] : "?");
        } else if (d->itype == 3)
            buf_adds(o, "Time Exceeded (hop limit exceeded in transit)");
        else
            buf_adds(o, icmp6_name(d->itype));
        return 1;
    }
    if (d->proto == P_UDP) {
        *proto = "UDP";
        buf_printf(o, "%d → %d Len=%d", d->sport, d->dport, d->paylen);
        return 1;
    }
    *proto = "IPv6";
    return 1;
}

/* the Info column */
static void info(Ctx *x, const Dec *d, int no, Buf *o, const char **proto)
{
    char a[16], b[16], m[24];
    *proto = "Ethernet";
    if (info_more(x, d, no, o, proto))
        return;
    if (d->arp) {
        const uint8_t *n = d->b + d->l3;
        *proto = "ARP";
        ip_str(get32(n + 14), a);
        ip_str(get32(n + 24), b);
        mac_s(n + 8, m);
        if (d->op == 1)
            buf_printf(o, "Who has %s? Tell %s", b, a);
        else
            buf_printf(o, "%s is at %s", a, m);
        return;
    }
    if (!d->ip)
        return;
    *proto = app(d);
    if (d->proto == 89) {
        static const char *T[] = { "", "Hello Packet", "DB Description", "LS Request", "LS Update", "LS Acknowledge" };
        int t = d->l4len > 1 ? d->b[d->l4 + 1] : 0;
        buf_adds(o, t >= 1 && t <= 5 ? T[t] : "OSPF");
        return;
    }
    if (d->proto == 112) {
        buf_printf(o, "Announcement (v%d)", d->l4len ? d->b[d->l4] >> 4 : 2);
        return;
    }
    if (!strncmp(*proto, "HSRP", 4)) {
        const uint8_t *h = d->b + d->pay;
        int st = !strcmp(*proto, "HSRPv2") ? (d->paylen > 4 ? (h[4] == 6 ? 16 : h[4] == 5 ? 8 : 0) : 0)
                                           : (d->paylen > 2 ? h[2] : 0);
        buf_printf(o, "Hello (state %s)", st == 16 ? "Active" : st == 8 ? "Standby" : "Speak");
        return;
    }
    if (d->proto == P_ICMP) {
        if (d->itype == 8 || d->itype == 0) {
            int req = -1;
            if (d->itype == 8 && x->ne < 256)
                x->e[x->ne++] = (Echo){ no, d->iid, d->iseq, d->src, d->dst };
            else
                for (int k = x->ne - 1; k >= 0 && req < 0; k--)
                    if (x->e[k].id == d->iid && x->e[k].seq == d->iseq && x->e[k].src == d->dst)
                        req = x->e[k].no;
            buf_printf(o, "Echo (ping) %s  id=0x%04x, seq=%d/%d, ttl=%d", d->itype == 8 ? "request" : "reply  ",
                       d->iid, d->iseq, (d->iseq & 255) << 8 | d->iseq >> 8, d->ttl);
            if (req > 0)
                buf_printf(o, " (request in %d)", req);
            else if (d->itype == 0)
                buf_adds(o, " (no response found!)");
        } else if (d->itype == 3) {
            const char *c = d->icode == 0 ? "Network unreachable" : d->icode == 1 ? "Host unreachable"
                          : d->icode == 3 ? "Port unreachable" : d->icode == 13 ? "Communication administratively filtered"
                          : "Unreachable";
            buf_printf(o, "Destination unreachable (%s)", c);
        } else if (d->itype == 11)
            buf_adds(o, "Time-to-live exceeded (Time to live exceeded in transit)");
        return;
    }
    const uint8_t *p = d->b + d->pay;
    int pl = d->paylen;
    if (!strcmp(*proto, "DNS") && pl >= 12) {
        dns_info(d, o, 0);
        return;
    }
    if (!strcmp(*proto, "DHCP") && pl >= 240) {
        int t = dhcp_type(p, pl);
        buf_printf(o, "DHCP %s - Transaction ID 0x%08x", t > 0 && t < 9 ? DHCPT[t] : "?", get32(p + 4));
        return;
    }
    if (!strcmp(*proto, "Syslog") && pl > 3 && p[0] == '<') {
        int pri = atoi((const char *)p + 1) , i = 1;
        while (i < pl && p[i] != '>')
            i++;
        buf_printf(o, "%s.%s: ", FAC[pri / 8 < 24 ? pri / 8 : 23], SEV[pri % 8]);
        text_line(o, p + i + 1, pl - i - 1, 200);
        return;
    }
    if (!strcmp(*proto, "HTTP")) {
        int l = 0;
        while (l < pl && p[l] != '\r' && p[l] != '\n')
            l++;
        text_line(o, p, l, 200);
        if (pl > 4 && !memcmp(p, "HTTP", 4))
            buf_adds(o, "  (text/html)");
        return;
    }
    if (!strcmp(*proto, "TELNET")) {
        buf_adds(o, "Telnet Data ...");
        return;
    }
    if (!strncmp(*proto, "SSH", 3)) {
        const char *who = d->sport == 22 ? "Server" : "Client";
        if (pl > 4 && !memcmp(p, "SSH-", 4)) {
            buf_printf(o, "%s: Protocol (", who);
            int l = 0;
            while (l < pl && p[l] != '\r' && p[l] != '\n')
                l++;
            text_line(o, p, l, 100);
            buf_adds(o, ")");
        } else {
            /* before New Keys the messages are readable: say which; after, only that it is sealed */
            const char *msg = NULL;
            int at = 0, first = 1;
            while (pl - at >= 6 && get32(p + at) + 4 <= (uint32_t)(pl - at) && get32(p + at) >= 2 &&
                   p[at + 4] >= 4 && p[at + 4] < get32(p + at)) {
                int code = p[at + 5];
                msg = code == 20 ? "Key Exchange Init" : code == 21 ? "New Keys"
                    : code == 30 ? "Elliptic Curve Diffie-Hellman Key Exchange Init"
                    : code == 31 ? "Elliptic Curve Diffie-Hellman Key Exchange Reply" : NULL;
                if (!msg)
                    break;
                buf_printf(o, "%s%s", first ? "" : ", ", first ? "" : msg);
                if (first)
                    buf_printf(o, "%s: %s", who, msg);
                first = 0;
                at += (int)get32(p + at) + 4;
            }
            if (first)
                buf_printf(o, "%s: Encrypted packet (len=%d)", who, pl);
        }
        return;
    }
    if (!strcmp(*proto, "TLSv1.3")) {
        if (pl > 5 && p[0] == 0x16 && p[5] == 1) {
            *proto = "TLSv1";       /* the hello's own record says 1.0, as Wireshark shows it */
            buf_adds(o, "Client Hello");
            for (int i = 0; i + 9 < pl; i++)       /* the server name, as the hello carries it */
                if (p[i] == 0 && p[i + 1] == 0 && p[i + 4] == 0 && get16(p + i + 7) == get16(p + i + 2) - 5 &&
                    get16(p + i + 7) > 0 && i + 9 + (int)get16(p + i + 7) <= pl) {
                    buf_adds(o, " (SNI=");
                    text_line(o, p + i + 9, (int)get16(p + i + 7), 100);
                    buf_adds(o, ")");
                    break;
                }
        } else if (pl > 5 && p[0] == 0x16 && p[5] == 2)
            buf_adds(o, "Server Hello, Change Cipher Spec, Application Data");
        else
            buf_adds(o, "Application Data");
        return;
    }
    if (!strcmp(*proto, "NTP")) {
        buf_printf(o, "NTP Version 4, %s", (p[0] & 7) == 3 ? "client" : "server");
        return;
    }
    if (d->proto == P_UDP) {
        buf_printf(o, "%d → %d Len=%d", d->sport, d->dport, pl);
        return;
    }
    if (d->proto == P_TCP) {
        uint32_t s, k;
        tcp_rel(x, d, &s, &k);
        char fl[40];
        tcp_flags_s(d->flags, fl);
        buf_printf(o, "%d → %d [%s] Seq=%u", d->sport, d->dport, fl, s);
        if (d->flags & TH_ACK)
            buf_printf(o, " Ack=%u", k);
        buf_printf(o, " Win=%d Len=%d", d->win, pl);
        if (d->flags & TH_SYN)
            buf_adds(o, " MSS=1460");
        return;
    }
}

static void hello_detail(Buf *o, const uint8_t *p, int len, int v3)
{
    char a[16], r[16];
    if (len < 16)
        return;
    ip_str(get32(p + 4), r);
    ip_str(get32(p + 8), a);
    buf_printf(o, "Open Shortest Path First\n    OSPF Header\n        Version: %d\n        Message Type: Hello Packet (1)\n"
                  "        Packet Length: %u\n        Source OSPF Router: %s\n        Area ID: %s%s\n"
                  "        Checksum: 0x%04x [correct]\n", p[0], get16(p + 2), r, a, get32(p + 8) ? "" : " (Backbone)",
               get16(p + 12));
    int h = v3 ? 16 : 24;
    if (!v3)
        buf_adds(o, "        Auth Type: Null (0)\n        Auth Data (none): 0000000000000000\n");
    else
        buf_printf(o, "        Instance ID: %d (IPv6 unicast AF)\n", p[14]);
    if (len < h + 20)
        return;
    const uint8_t *q = p + h;
    buf_adds(o, "    OSPF Hello Packet\n");
    if (v3)
        buf_printf(o, "        Interface ID: %u\n        Router Priority: %d\n        Options: 0x%06x, R, E, V6\n"
                      "        Hello Interval [sec]: %u\n        Router Dead Interval [sec]: %u\n",
                   get32(q), q[4], get32(q + 4) & 0xffffff, get16(q + 8), get16(q + 10));
    else {
        ip_str(get32(q), a);
        buf_printf(o, "        Network Mask: %s\n        Hello Interval [sec]: %u\n        Options: 0x%02x, (E) External Routing\n"
                      "        Router Priority: %d\n        Router Dead Interval [sec]: %u\n", a, get16(q + 4), q[6], q[7],
                   get32(q + 8));
    }
    int at = v3 ? 12 : 12;
    ip_str(get32(q + at), a);
    buf_printf(o, "        Designated Router: %s\n", a);
    ip_str(get32(q + at + 4), a);
    buf_printf(o, "        Backup Designated Router: %s\n", a);
    for (int k = h + 20; k + 4 <= len; k += 4) {
        ip_str(get32(p + k), a);
        buf_printf(o, "        Active Neighbor: %s\n", a);
    }
}

/* the layers past Ethernet for what is not IPv4 or ARP */
static int detail_more(Ctx *x, const Dec *d, int no, Buf *o)
{
    (void)x, (void)no;
    char m[24], a[48], r[48];
    if (d->llc) {
        const uint8_t *l = d->b + d->l3;
        if (l[0] == 0x42)
            buf_adds(o, "Logical-Link Control\n    DSAP: Spanning Tree BPDU (0x42)\n    SSAP: Spanning Tree BPDU (0x42)\n"
                        "    Control field: U, func=UI (0x03)\n");
        else if (l[0] == 0xaa)
            buf_printf(o, "Logical-Link Control\n    DSAP: SNAP (0xaa)\n    SSAP: SNAP (0xaa)\n    Control field: U, func=UI (0x03)\n"
                          "    Organization Code: 00:00:0c (Cisco Systems, Inc)\n    PID: %s (0x%04x)\n",
                       d->cdp ? "CDP" : d->pvst ? "PVSTP+" : "Unknown", get16(l + 6));
    }
    if (d->stp) {
        const uint8_t *s = d->b + d->stp;
        int rst = s[3] == 2;
        bridge_s(s + 5, r);
        bridge_s(s + 17, a);
        buf_printf(o, "Spanning Tree Protocol\n    Protocol Identifier: Spanning Tree Protocol (0x0000)\n"
                      "    Protocol Version Identifier: %s (%d)\n    BPDU Type: %s (0x%02x)\n    BPDU flags: 0x%02x%s\n"
                      "    Root Identifier: %s\n    Root Path Cost: %u\n    Bridge Identifier: %s\n"
                      "    Port identifier: 0x%04x\n    Message Age: %u\n    Max Age: %u\n    Hello Time: %u\n"
                      "    Forward Delay: %u\n", rst ? "Rapid Spanning Tree" : "Spanning Tree", s[2],
                   rst ? "Rapid/Multiple Spanning Tree" : "Configuration", s[3], s[4],
                   rst ? " (Forwarding, Learning, Port Role: Designated)" : "", r, get32(s + 13), a, get16(s + 25),
                   get16(s + 27) / 256, get16(s + 29) / 256, get16(s + 31) / 256, get16(s + 33) / 256);
        if (d->pvst)
            buf_printf(o, "    Originating VLAN (PVID): %d\n", d->pvid);
        return 1;
    }
    if (d->cdp) {
        const uint8_t *c = d->b + d->cdp, *v;
        int l;
        buf_printf(o, "Cisco Discovery Protocol\n    Version: %d\n    TTL: %d seconds\n    Checksum: 0x%04x\n", c[0], c[1],
                   get16(c + 2));
        static const struct { int t; const char *n; } T[] = { { 1, "Device ID" }, { 3, "Port ID" }, { 5, "Software Version" },
                                                              { 6, "Platform" } };
        for (int k = 0; k < 4; k++)
            if ((l = cdp_find(d, T[k].t, &v)) >= 0) {
                buf_printf(o, "    %s: ", T[k].n);
                text_line(o, v, l, 120);
                buf_adds(o, "\n");
            }
        if ((l = cdp_find(d, 2, &v)) >= 13) {
            ip_str(get32(v + 9), a);
            buf_printf(o, "    Addresses\n        IP Address: %s\n", a);
        }
        if ((l = cdp_find(d, 4, &v)) == 4) {
            uint32_t cp = get32(v);
            buf_printf(o, "    Capabilities: 0x%08x%s%s%s\n", cp, cp & 1 ? ", Router" : "", cp & 8 ? ", Switch" : "",
                       cp & 0x20 ? ", IGMP capable" : "");
        }
        if ((l = cdp_find(d, 10, &v)) == 2)
            buf_printf(o, "    Native VLAN: %u\n", get16(v));
        if ((l = cdp_find(d, 11, &v)) == 1)
            buf_printf(o, "    Duplex: %s\n", v[0] ? "Full" : "Half");
        return 1;
    }
    if (d->lldp) {
        const uint8_t *v;
        int l;
        buf_adds(o, "Link Layer Discovery Protocol\n");
        if ((l = lldp_find(d, 1, &v)) == 7) {
            mac_s(v + 1, m);
            buf_printf(o, "    Chassis Subtype = MAC address, Id: %s\n", m);
        }
        if ((l = lldp_find(d, 2, &v)) > 1) {
            buf_adds(o, "    Port Subtype = Interface name, Id: ");
            text_line(o, v + 1, l - 1, 60);
            buf_adds(o, "\n");
        }
        if ((l = lldp_find(d, 3, &v)) == 2)
            buf_printf(o, "    Time To Live = %u sec\n", get16(v));
        if ((l = lldp_find(d, 4, &v)) > 0) {
            buf_adds(o, "    Port Description = ");
            text_line(o, v, l, 60);
            buf_adds(o, "\n");
        }
        if ((l = lldp_find(d, 5, &v)) > 0) {
            buf_adds(o, "    System Name = ");
            text_line(o, v, l, 60);
            buf_adds(o, "\n");
        }
        if ((l = lldp_find(d, 7, &v)) == 4)
            buf_printf(o, "    Capabilities\n        Capabilities: 0x%04x\n        Enabled Capabilities: 0x%04x%s%s\n", get16(v),
                       get16(v + 2), get16(v + 2) & 0x10 ? " (Router)" : "", get16(v + 2) & 4 ? " (Bridge)" : "");
        buf_adds(o, "    End of LLDPDU\n");
        return 1;
    }
    if (!d->ip6)
        return 0;
    const uint8_t *h = d->b + d->l3, *t = d->b + d->l4;
    ip6_str(d->src6, a, 0);
    ip6_str(d->dst6, r, 0);
    buf_printf(o, "Internet Protocol Version 6, Src: %s, Dst: %s\n    0110 .... = Version: 6\n"
                  "    Traffic Class: 0x%02x\n    Payload Length: %u\n    Next Header: %s (%d)\n    Hop Limit: %d\n"
                  "    Source Address: %s\n    Destination Address: %s\n", a, r, (get16(h) >> 4) & 0xff, get16(h + 4),
               d->nh6 == 58 ? "ICMPv6" : d->nh6 == 17 ? "UDP" : d->nh6 == 89 ? "OSPF IGP" : "?", d->nh6, d->hlim, a, r);
    if (d->nh6 == 89) {
        hello_detail(o, t, d->l4len, 1);
        return 1;
    }
    if (d->nh6 == 17) {
        buf_printf(o, "User Datagram Protocol, Src Port: %d, Dst Port: %d\n    Length: %d\n", d->sport, d->dport, d->ulen);
        return 1;
    }
    if (d->nh6 != 58)
        return 1;
    buf_printf(o, "Internet Control Message Protocol v6\n    Type: %s (%d)\n    Code: %d\n    Checksum: 0x%04x [correct]\n",
               icmp6_name(d->itype), d->itype, d->icode, get16(t + 2));
    if (d->itype == 128 || d->itype == 129)
        buf_printf(o, "    Identifier: 0x%04x\n    Sequence: %d\n    Data (%d bytes)\n", d->iid, d->iseq, d->l4len - 8);
    else if ((d->itype == 135 || d->itype == 136) && d->l4len >= 24) {
        if (d->itype == 136)
            buf_printf(o, "    Flags: 0x%02x000000, %s%s%s\n", t[4], t[4] & 0x80 ? "Router, " : "", t[4] & 0x40 ? "Solicited, " : "",
                       t[4] & 0x20 ? "Override" : "");
        ip6_str(t + 8, a, 0);
        buf_printf(o, "    Target Address: %s\n", a);
        if (d->l4len >= 32) {
            mac_s(t + 26, m);
            buf_printf(o, "    ICMPv6 Option (%s link-layer address : %s)\n", t[24] == 1 ? "Source" : "Target", m);
        }
    } else if (d->itype == 134 && d->l4len >= 16) {
        buf_printf(o, "    Cur hop limit: %d\n    Flags: 0x%02x, Prf (Default Router Preference): %s\n"
                      "    Router lifetime (s): %u\n    Reachable time (ms): %u\n    Retrans timer (ms): %u\n", t[4], t[5],
                   (t[5] >> 3 & 3) == 1 ? "High" : (t[5] >> 3 & 3) == 3 ? "Low" : "Medium", get16(t + 6), get32(t + 8),
                   get32(t + 12));
        for (int k = 16; k + 8 <= d->l4len && t[k + 1];) {
            int ol = t[k + 1] * 8;
            if (k + ol > d->l4len)
                break;
            if (t[k] == 1) {
                mac_s(t + k + 2, m);
                buf_printf(o, "    ICMPv6 Option (Source link-layer address : %s)\n", m);
            } else if (t[k] == 5)
                buf_printf(o, "    ICMPv6 Option (MTU : %u)\n", get32(t + k + 4));
            else if (t[k] == 3 && ol == 32) {
                ip6_str(t + k + 16, a, 0);
                buf_printf(o, "    ICMPv6 Option (Prefix information : %s/%d)\n        Flag: 0x%02x, On-link flag(L), "
                              "Autonomous address-configuration flag(A)\n        Valid Lifetime: %u\n        Preferred Lifetime: %u\n",
                           a, t[k + 2], t[k + 3], get32(t + k + 4), get32(t + k + 8));
            }
            k += ol;
        }
    } else if ((d->itype == 1 || d->itype == 3) && d->l4len >= 48) {
        ip6_str(t + 16, a, 0);
        ip6_str(t + 32, r, 0);
        buf_printf(o, "    Internet Protocol Version 6, Src: %s, Dst: %s (the packet it is about)\n        Hop Limit: %d\n",
                   a, r, t[15]);
    }
    return 1;
}

/* the detail: every field, layer by layer */
static void detail(Ctx *x, const Dec *d, const Frame *f, int no, const char *ifname, Buf *o)
{
    char a[24], b[24];
    buf_printf(o, "Frame %d: %d bytes on wire (%d bits), %d bytes captured (%d bits) on interface %s, id 0\n"
                  "    [Time since first frame: %.6f seconds]\n    Frame Number: %d\n    Frame Length: %d bytes\n"
                  "    [Direction: %s]\n", no, f->len, f->len * 8, f->len, f->len * 8, ifname, f->t, no, f->len,
               f->out ? "out" : "in");
    if (!d->dmac)
        return;
    mac_s(d->dmac, a);
    mac_s(d->smac, b);
    buf_printf(o, "%s, Src: %s, Dst: %s\n    Destination: %s%s\n    Source: %s\n",
               d->llc ? "IEEE 802.3 Ethernet" : "Ethernet II", b,
               is_bcast(d->dmac) ? "Broadcast (ff:ff:ff:ff:ff:ff)" : a, is_bcast(d->dmac) ? "Broadcast " : "",
               is_bcast(d->dmac) ? "(ff:ff:ff:ff:ff:ff)" : a, b);
    if (get16(d->b + 12) == 0x8100) {
        char bits[20];      /* the ID's 12 bits, as Wireshark draws them */
        int w = 0;
        for (int k = 11; k >= 0; k--) {
            bits[w++] = (char)('0' + (d->vlan >> k & 1));
            if (k % 4 == 0 && k)
                bits[w++] = ' ';
        }
        bits[w] = '\0';
        buf_printf(o, "    Type: 802.1Q Virtual LAN (0x8100)\n802.1Q Virtual LAN, PRI: %d, DEI: 0, ID: %d\n"
                      "    %d%d%d. .... .... .... = Priority: Best Effort (default) (%d)\n"
                      "    ...0 .... .... .... = DEI: Ineligible\n    .... %s = ID: %d\n", d->pri, d->vlan,
                   d->pri >> 2 & 1, d->pri >> 1 & 1, d->pri & 1, d->pri, bits, d->vlan);
    }
    if (d->llc)
        buf_printf(o, "    Length: %u\n", d->etype);
    else
        buf_printf(o, "    Type: %s (0x%04x)\n", d->etype == 0x0806 ? "ARP" : d->etype == 0x0800 ? "IPv4"
                   : d->etype == 0x86dd ? "IPv6" : d->etype == 0x88cc ? "802.1 Link Layer Discovery Protocol (LLDP)"
                   : "Unknown", d->etype);
    if (detail_more(x, d, no, o))
        return;
    if (d->arp) {
        const uint8_t *n = d->b + d->l3;
        char sm[24], tm[24], si[16], ti[16];
        mac_s(n + 8, sm);
        mac_s(n + 18, tm);
        ip_str(get32(n + 14), si);
        ip_str(get32(n + 24), ti);
        buf_printf(o, "Address Resolution Protocol (%s)\n    Hardware type: Ethernet (1)\n    Protocol type: IPv4 (0x0800)\n"
                      "    Hardware size: 6\n    Protocol size: 4\n    Opcode: %s (%d)\n    Sender MAC address: %s\n"
                      "    Sender IP address: %s\n    Target MAC address: %s\n    Target IP address: %s\n",
                   d->op == 1 ? "request" : "reply", d->op == 1 ? "request" : "reply", d->op, sm, si, tm, ti);
        return;
    }
    if (!d->ip)
        return;
    ip_str(d->src, a);
    ip_str(d->dst, b);
    buf_printf(o, "Internet Protocol Version 4, Src: %s, Dst: %s\n    0100 .... = Version: 4\n"
                  "    .... 0101 = Header Length: 20 bytes (5)\n    Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)\n"
                  "    Total Length: %d\n    Identification: 0x%04x (%d)\n    Flags: 0x%x%s\n    Fragment Offset: 0\n"
                  "    Time to Live: %d\n    Protocol: %s (%d)\n    Header Checksum: 0x%04x [validation disabled]\n"
                  "    Source Address: %s\n    Destination Address: %s\n", a, b, d->iplen, d->ipid, d->ipid,
               d->ipflags >> 13, d->ipflags & 0x4000 ? ", Don't fragment" : "", d->ttl,
               d->proto == P_ICMP ? "ICMP" : d->proto == P_TCP ? "TCP" : d->proto == P_UDP ? "UDP" : "?", d->proto,
               d->ipsum, a, b);
    const uint8_t *t = d->b + d->l4;
    if (d->proto == 89) {
        hello_detail(o, t, d->l4len, 0);
        return;
    }
    if (d->proto == 112 && d->l4len >= 20) {
        ip_str(get32(t + 8), a);
        buf_printf(o, "Virtual Router Redundancy Protocol\n    Version %d, Packet type 1 (Advertisement)\n"
                      "    Virtual Rtr ID: %d\n    Priority: %d%s\n    Addr Count: %d\n    Auth Type: No Authentication (0)\n"
                      "    Adver Int: %d\n    Checksum: 0x%04x [correct]\n    IP Address: %s\n", t[0] >> 4, t[1], t[2],
                   t[2] == 255 ? " (Current Master has priority 255)" : t[2] == 100 ? " (Default priority for a backup VRRP router)" : " (Non-default backup priority)",
                   t[3], t[5], get16(t + 6), a);
        return;
    }
    if (d->proto == P_ICMP) {
        Buf i = { 0 };
        const char *pr;
        info(x, d, no, &i, &pr);
        buf_printf(o, "Internet Control Message Protocol\n    Type: %d (%s)\n    Code: %d\n    Checksum: 0x%04x [correct]\n",
                   d->itype, d->itype == 8 ? "Echo (ping) request" : d->itype == 0 ? "Echo (ping) reply"
                             : d->itype == 3 ? "Destination unreachable" : d->itype == 11 ? "Time-to-live exceeded" : "?",
                   d->icode, get16(t + 2));
        if (d->itype == 8 || d->itype == 0)
            buf_printf(o, "    Identifier (BE): %d (0x%04x)\n    Sequence Number (BE): %d (0x%04x)\n    Data (%d bytes)\n",
                       d->iid, d->iid, d->iseq, d->iseq, d->l4len - 8);
        else if (d->l4len >= 36) {
            char ia[16], ib[16];
            ip_str(get32(t + 20), ia);
            ip_str(get32(t + 24), ib);
            buf_printf(o, "    Internet Protocol Version 4, Src: %s, Dst: %s (the packet it is about)\n"
                          "        Time to Live: %d\n        Protocol: %s (%d)\n", ia, ib, t[16],
                       t[17] == 1 ? "ICMP" : t[17] == 6 ? "TCP" : "UDP", t[17]);
            if (t[17] != 1)
                buf_printf(o, "        Source Port: %u\n        Destination Port: %u\n", get16(t + 28), get16(t + 30));
        }
        buf_free(&i);
        return;
    }
    if (d->proto == P_UDP) {
        buf_printf(o, "User Datagram Protocol, Src Port: %d, Dst Port: %d\n    Source Port: %d\n    Destination Port: %d\n"
                      "    Length: %d\n    Checksum: 0x%04x [unverified]\n    UDP payload (%d bytes)\n", d->sport,
                   d->dport, d->sport, d->dport, d->ulen, get16(t + 6), d->paylen);
    } else if (d->proto == P_TCP) {
        uint32_t s, k;
        tcp_rel(x, d, &s, &k);
        char fl[40];
        tcp_flags_s(d->flags, fl);
        buf_printf(o, "Transmission Control Protocol, Src Port: %d, Dst Port: %d, Seq: %u%s", d->sport, d->dport, s,
                   d->flags & TH_ACK ? "" : "");
        if (d->flags & TH_ACK)
            buf_printf(o, ", Ack: %u", k);
        buf_printf(o, ", Len: %d\n    Source Port: %d\n    Destination Port: %d\n    [TCP Segment Len: %d]\n"
                      "    Sequence Number: %u    (relative sequence number)\n    Sequence Number (raw): %u\n",
                   d->paylen, d->sport, d->dport, d->paylen, s, d->seq);
        if (d->flags & TH_ACK)
            buf_printf(o, "    Acknowledgment Number: %u    (relative ack number)\n    Acknowledgment number (raw): %u\n", k,
                       d->ack);
        buf_printf(o, "    %d%d%d%d .... = Header Length: %d bytes (%d)\n    Flags: 0x%03x (%s)\n", d->thl / 4 >> 3 & 1,
                   d->thl / 4 >> 2 & 1, d->thl / 4 >> 1 & 1, d->thl / 4 & 1, d->thl, d->thl / 4, d->flags, fl);
        static const struct { int bit; const char *n, *line; } F[] = {
            { TH_ACK, "Acknowledgment", "    .... ...%c .... = Acknowledgment: %s\n" },
            { TH_PSH, "Push", "    .... .... %c... = Push: %s\n" },
            { TH_RST, "Reset", "    .... .... .%c.. = Reset: %s\n" },
            { TH_SYN, "Syn", "    .... .... ..%c. = Syn: %s\n" },
            { TH_FIN, "Fin", "    .... .... ...%c = Fin: %s\n" },
        };
        for (int k2 = 0; k2 < 5; k2++)
            buf_printf(o, F[k2].line, d->flags & F[k2].bit ? '1' : '0', d->flags & F[k2].bit ? "Set" : "Not set");
        buf_printf(o, "    Window: %d\n    Checksum: 0x%04x [unverified]\n", d->win, get16(t + 16));
        if (d->thl > 20)
            buf_adds(o, "    Options: (4 bytes), Maximum segment size\n        TCP Option - Maximum segment size: 1460 bytes\n");
        if (d->paylen)
            buf_printf(o, "    TCP payload (%d bytes)\n", d->paylen);
    }
    const char *pr = app(d);
    const uint8_t *p = d->b + d->pay;
    if (!strcmp(pr, "HSRP") && d->paylen >= 20) {
        char v[16];
        ip_str(get32(p + 16), v);
        buf_printf(o, "Cisco Hot Standby Router Protocol\n    Version: %d\n    Op Code: Hello (0)\n    State: %s (%d)\n"
                      "    Hellotime: Default (3)\n    Holdtime: Default (10)\n    Priority: %d\n    Group: %d\n"
                      "    Authentication Data: Default (cisco)\n    Virtual IP Address: %s\n", p[0],
                   p[2] == 16 ? "Active" : p[2] == 8 ? "Standby" : "Speak", p[2], p[5], p[6], v);
    } else if (!strcmp(pr, "HSRPv2") && d->paylen >= 42) {
        char v[16], mm[24];
        ip_str(get32(p + 26), v);
        mac_s(p + 8, mm);
        buf_printf(o, "Cisco Hot Standby Router Protocol\n    Group State TLV: Type=1 Len=40\n        Version: 2\n"
                      "        Op Code: Hello (0)\n        State: %s (%d)\n        IP Ver.: IPv4 (4)\n        Group: %u\n"
                      "        Identifier: %s\n        Priority: %u\n        Hellotime: Default (3000)\n"
                      "        Holdtime: Default (10000)\n        Virtual IP Address: %s\n", p[4] == 6 ? "Active" : "Standby",
                   p[4], get16(p + 6), mm, get32(p + 14), v);
    } else if (!strcmp(pr, "DNS"))
        dns_info(d, o, 1);
    else if (!strcmp(pr, "DHCP"))
        dhcp_detail(d, o);
    else if (!strcmp(pr, "Syslog") && d->paylen > 3) {
        int pri = atoi((const char *)p + 1);
        buf_printf(o, "Syslog message: %s.%s: ", FAC[pri / 8 < 24 ? pri / 8 : 23], SEV[pri % 8]);
        int i = 1;
        while (i < d->paylen && p[i] != '>')
            i++;
        text_line(o, p + i + 1, d->paylen - i - 1, 400);
        buf_printf(o, "\n    %s.... = Facility: %s (%d)\n    .... .%03d = Level: %s (%d)\n", "", FAC[pri / 8 < 24 ? pri / 8 : 23],
                   pri / 8, pri % 8, SEV[pri % 8], pri % 8);
    } else if ((!strcmp(pr, "HTTP") || !strcmp(pr, "TELNET")) && d->paylen) {
        buf_printf(o, "%s\n", !strcmp(pr, "HTTP") ? "Hypertext Transfer Protocol" : "Telnet");
        for (int i = 0; i < d->paylen;) {
            int l = 0;
            while (i + l < d->paylen && p[i + l] != '\n')
                l++;
            buf_adds(o, "    ");
            text_line(o, p + i, l + (i + l < d->paylen), 300);
            buf_adds(o, "\n");
            i += l + 1;
        }
    } else if (!strncmp(pr, "SSH", 3) && d->paylen) {
        Buf i = { 0 };
        const char *q;
        info(x, d, no, &i, &q);
        buf_printf(o, "SSH Protocol\n    %s\n", i.s ? i.s : "");
        buf_free(&i);
    } else if (!strcmp(pr, "TLSv1.3") && d->paylen) {
        Buf i = { 0 };
        const char *q;
        info(x, d, no, &i, &q);
        buf_printf(o, "Transport Layer Security\n    %s\n", i.s ? i.s : "");
        buf_free(&i);
    }
}

static void hexdump(const Frame *f, Buf *o)
{
    for (int i = 0; i < f->len; i += 16) {
        buf_printf(o, "%04x  ", i);
        for (int k = 0; k < 16; k++) {
            if (i + k < f->len)
                buf_printf(o, "%02x ", f->b[i + k]);
            else
                buf_adds(o, "   ");
            if (k == 7)
                buf_adds(o, " ");
        }
        buf_adds(o, "  ");
        for (int k = 0; k < 16 && i + k < f->len; k++) {
            uint8_t c = f->b[i + k];
            buf_printf(o, "%c", c >= 32 && c < 127 ? c : '.');
        }
        buf_adds(o, "\n");
    }
}

/* --- display filters: Wireshark's, the common ones ---------------------------------------------------- */

static int term(const Dec *d, const char *t)
{
    while (*t == ' ')
        t++;
    int neg = 0;
    while (*t == '!' || !strncmp(t, "not ", 4)) {
        neg = !neg;
        t += *t == '!' ? 1 : 4;
        while (*t == ' ')
            t++;
    }
    char k[40] = "", v[64] = "";
    int r = 0;
    if (sscanf(t, "%39[a-z0-9.] == %63s", k, v) == 2 || sscanf(t, "%39[a-z0-9.]==%63s", k, v) == 2) {
        uint32_t a;
        int n = atoi(v);
        if (!strcmp(k, "ip.addr") && ip_parse(v, &a) == 0)
            r = d->ip && (d->src == a || d->dst == a);
        else if (!strcmp(k, "ip.src") && ip_parse(v, &a) == 0)
            r = d->ip && d->src == a;
        else if (!strcmp(k, "ip.dst") && ip_parse(v, &a) == 0)
            r = d->ip && d->dst == a;
        else if (!strcmp(k, "tcp.port"))
            r = d->proto == P_TCP && (d->sport == n || d->dport == n);
        else if (!strcmp(k, "udp.port"))
            r = d->proto == P_UDP && (d->sport == n || d->dport == n);
        else if (!strcmp(k, "vlan.id"))
            r = d->vlan == n;
        else if (!strcmp(k, "ip.ttl"))
            r = d->ip && d->ttl == n;
        else if (!strcmp(k, "icmp.type"))
            r = d->proto == P_ICMP && d->itype == n;
        else if (!strcmp(k, "arp.opcode"))
            r = d->arp && d->op == n;
        else if (!strcmp(k, "tcp.flags.syn"))
            r = d->proto == P_TCP && !!(d->flags & TH_SYN) == n;
        else if (!strcmp(k, "tcp.flags.reset"))
            r = d->proto == P_TCP && !!(d->flags & TH_RST) == n;
        else if (!strcmp(k, "tcp.flags.ack"))
            r = d->proto == P_TCP && !!(d->flags & TH_ACK) == n;
        else if (!strcmp(k, "tcp.flags.fin"))
            r = d->proto == P_TCP && !!(d->flags & TH_FIN) == n;
        else if (!strcmp(k, "tcp.srcport") || !strcmp(k, "tcp.dstport"))
            r = d->proto == P_TCP && (k[4] == 's' ? d->sport : d->dport) == n;
        else if (!strcmp(k, "udp.srcport") || !strcmp(k, "udp.dstport"))
            r = d->proto == P_UDP && (k[4] == 's' ? d->sport : d->dport) == n;
        else if (!strcmp(k, "icmp.code"))
            r = d->proto == P_ICMP && d->icode == n;
        else if (!strcmp(k, "ip.proto"))
            r = d->ip && d->proto == n;
        else if (!strncmp(k, "dns.", 4)) {
            const char *pr = d->ip || d->ip6 ? app(d) : "";
            if (strcmp(pr, "DNS") || d->paylen < 12)
                r = 0;
            else {
                const uint8_t *m = d->b + d->pay;
                unsigned fl = get16(m + 2);
                if (!strcmp(k, "dns.flags.response"))
                    r = (int)(fl >> 15) == n;
                else if (!strcmp(k, "dns.flags.rcode"))
                    r = (int)(fl & 15) == n;
                else if (!strcmp(k, "dns.id"))
                    r = (int)get16(m) == (int)strtol(v, NULL, 0);
                else if (!strcmp(k, "dns.qry.name")) {
                    char qn[256];
                    dns_name(m, d->paylen, 12, qn, sizeof qn);
                    r = !strcasecmp(qn, v);
                }
            }
        } else if (!strcmp(k, "dhcp.option.dhcp")) {
            const char *pr = d->ip ? app(d) : "";
            r = !strcmp(pr, "DHCP") && d->paylen >= 240 && dhcp_type(d->b + d->pay, d->paylen) == n;
        } else if (!strcmp(k, "eth.addr")) {
            char a1[24], a2[24];
            mac_s(d->dmac, a1);
            mac_s(d->smac, a2);
            r = !strcasecmp(a1, v) || !strcasecmp(a2, v);
        }
    } else {
        sscanf(t, "%39s", k);
        const char *pr = d->ip || d->ip6 ? app(d) : "";
        if (!strcmp(k, "arp"))
            r = d->arp;
        else if (!strcmp(k, "ip"))
            r = d->ip;
        else if (!strcmp(k, "icmp"))
            r = d->ip && d->proto == P_ICMP;
        else if (!strcmp(k, "udp"))
            r = (d->ip || d->ip6) && d->proto == P_UDP;
        else if (!strcmp(k, "ipv6"))
            r = d->ip6;
        else if (!strcmp(k, "icmpv6"))
            r = d->ip6 && d->proto == 58;
        else if (!strcmp(k, "stp"))
            r = d->stp != 0;
        else if (!strcmp(k, "cdp"))
            r = d->cdp != 0;
        else if (!strcmp(k, "lldp"))
            r = d->lldp != 0;
        else if (!strcmp(k, "ospf"))
            r = (d->ip || d->ip6) && d->proto == 89;
        else if (!strcmp(k, "vrrp"))
            r = d->ip && d->proto == 112;
        else if (!strcmp(k, "hsrp"))
            r = d->ip && !strncmp(pr, "HSRP", 4);
        else if (!strcmp(k, "tcp"))
            r = d->ip && d->proto == P_TCP;
        else if (!strcmp(k, "vlan"))
            r = get16(d->b + 12) == 0x8100;
        else if (!strcmp(k, "dns"))
            r = !strcmp(pr, "DNS");
        else if (!strcmp(k, "dhcp") || !strcmp(k, "bootp"))
            r = !strcmp(pr, "DHCP");
        else if (!strcmp(k, "http"))
            r = !strcmp(pr, "HTTP");
        else if (!strcmp(k, "telnet"))
            r = !strcmp(pr, "TELNET");
        else if (!strcmp(k, "ssh"))
            r = !strncmp(pr, "SSH", 3);
        else if (!strcmp(k, "tls"))
            r = !strcmp(pr, "TLSv1.3");
        else if (!strcmp(k, "syslog"))
            r = !strcmp(pr, "Syslog");
        else if (!strcmp(k, "ntp"))
            r = !strcmp(pr, "NTP");
    }
    return neg ? !r : r;
}

/* "a && b || c": and binds tighter, as in Wireshark */
static int match(const Dec *d, const char *filter)
{
    if (!filter || !*filter)
        return 1;
    char f[256];
    snprintf(f, sizeof f, "%s", filter);
    for (char *p; (p = strstr(f, " or ")) != NULL;)
        memcpy(p, " || ", 4);
    for (char *p; (p = strstr(f, " and ")) != NULL;)
        memcpy(p, " &&  ", 5);
    char *save1;
    for (char *alt = strtok_r(f, "|", &save1); alt; alt = strtok_r(NULL, "|", &save1)) {
        int all = 1, any = 0;
        char *save2;
        for (char *t = strtok_r(alt, "&", &save2); t; t = strtok_r(NULL, "&", &save2)) {
            char *e = t + strlen(t);
            while (e > t && e[-1] == ' ')
                *--e = '\0';
            if (!*t)
                continue;
            any = 1;
            all &= term(d, t);
        }
        if (any && all)
            return 1;
    }
    return 0;
}

static int filter_ok(const char *filter)
{
    static const char *W[] = { "arp", "ip", "icmp", "udp", "tcp", "vlan", "dns", "dhcp", "bootp", "http", "telnet",
                               "ssh", "tls", "syslog", "ntp", "ip.addr", "ip.src", "ip.dst", "tcp.port", "udp.port",
                               "vlan.id", "ip.ttl", "icmp.type", "arp.opcode", "tcp.flags.syn", "tcp.flags.reset",
                               "eth.addr", "not", "and", "or", "ipv6", "icmpv6", "stp", "cdp", "lldp", "ospf", "vrrp",
                               "hsrp", NULL };
    char f[256];
    snprintf(f, sizeof f, "%s", filter);
    for (char *p = f; *p; p++)
        if (strchr("!&|=()", *p))
            *p = ' ';
    char *save;
    for (char *w = strtok_r(f, " ", &save); w; w = strtok_r(NULL, " ", &save)) {
        if (isdigit((unsigned char)w[0]) || strchr(w, ':'))
            continue;
        int ok = 0;
        for (int k = 0; W[k] && !ok; k++)
            ok = !strcmp(w, W[k]);
        if (!ok)
            return 0;
    }
    return 1;
}

/* --- tcpdump's capture filters (pcap-filter) ------------------------------------------------------ */

/*
 * The part of pcap-filter(7) people type: [src|dst] host A, [src|dst] net
 * A/P (or A mask M), [tcp|udp] [src|dst] port N, portrange A-B, ether
 * [src|dst] host MAC, ether broadcast, broadcast, multicast, the protocols
 * (ether ip ip6 arp tcp udp icmp icmp6 stp), vlan [N], less N, greater N,
 * tcp[tcpflags] and icmp[icmptype] (or [N]) with & and a comparison, the
 * tcp-syn... and icmp-echo... names; not, and, or (and and or the same
 * precedence, left to right, as tcpdump), parentheses, and an address or
 * number alone after and/or repeating the last qualifier ("host A or B").
 */
enum { BQ_ANY, BQ_SRC, BQ_DST };
enum { BK_HOST, BK_NET, BK_PORT, BK_RANGE, BK_EHOST };

typedef struct {
    char tok[64][48];
    int n, at, err;
    char why[120];
    int kind, dir, proto;   /* the last primitive's qualifiers, for "or B" */
    const Dec *d;
} Bpf;

static void bpf_tokens(Bpf *x, const char *s)
{
    x->n = 0;
    while (*s && x->n < 64) {
        while (*s == ' ' || *s == '\t')
            s++;
        if (!*s)
            break;
        char *o = x->tok[x->n];
        size_t k = 0;
        if (strchr("()!&|=<>", *s)) {
            o[k++] = *s;
            if ((s[0] == '&' && s[1] == '&') || (s[0] == '|' && s[1] == '|') || ((s[0] == '!' || s[0] == '=' ||
                s[0] == '<' || s[0] == '>') && s[1] == '='))
                o[k++] = *++s;
            s++;
        } else {
            int depth = 0;          /* tcp[tcpflags]: one word */
            while (*s && k + 1 < 48 && (depth || !strchr(" \t()!&|=<>", *s))) {
                if (*s == '[')
                    depth++;
                else if (*s == ']')
                    depth--;
                o[k++] = *s++;
            }
            if (k + 1 >= 48)
                while (*s && !strchr(" \t()", *s))
                    s++;
        }
        o[k] = '\0';
        x->n++;
    }
}

static const char *bpf_peek(Bpf *x)
{
    return x->at < x->n ? x->tok[x->at] : "";
}

static int bpf_is(Bpf *x, const char *w)
{
    if (strcmp(bpf_peek(x), w))
        return 0;
    x->at++;
    return 1;
}

static void bpf_fail(Bpf *x, const char *why)
{
    if (!x->err)
        snprintf(x->why, sizeof x->why, "%s", why);
    x->err = 1;
}

static int bpf_num(const char *s, long *v)
{
    char *e;
    *v = strtol(s, &e, 0);
    return *s && !*e;
}

static int bpf_mac(const char *s, uint8_t m[6])
{
    unsigned a[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &a[0], &a[1], &a[2], &a[3], &a[4], &a[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++)
        m[i] = (uint8_t)a[i];
    return 0;
}

static int bpf_port_ok(const Dec *d, int proto, int dir, int lo, int hi)
{
    if (!(d->ip || d->ip6) || (d->proto != P_TCP && d->proto != P_UDP) || (proto && d->proto != proto))
        return 0;
    int s = d->sport >= lo && d->sport <= hi, t = d->dport >= lo && d->dport <= hi;
    return dir == BQ_SRC ? s : dir == BQ_DST ? t : s || t;
}

/* host, net, port and the rest after their qualifiers: `w` the value */
static int bpf_value(Bpf *x, const char *w)
{
    const Dec *d = x->d;
    if (x->kind == BK_HOST) {
        uint32_t a;
        uint8_t a6[16];
        if (ip_parse(w, &a) == 0) {
            if (!d->ip && !d->arp)
                return 0;
            uint32_t s = d->src, t = d->dst;
            if (d->arp) {           /* ARP's sender and target addresses */
                s = get32(d->b + d->l3 + 14);
                t = get32(d->b + d->l3 + 24);
            }
            return x->dir == BQ_SRC ? s == a : x->dir == BQ_DST ? t == a : s == a || t == a;
        }
        if (ip6_parse(w, a6) == 0) {
            if (!d->ip6)
                return 0;
            int s = !memcmp(d->src6, a6, 16), t = !memcmp(d->dst6, a6, 16);
            return x->dir == BQ_SRC ? s : x->dir == BQ_DST ? t : s || t;
        }
        bpf_fail(x, "host takes an address (netsim does not look names up): host 10.0.0.5");
        return 0;
    }
    if (x->kind == BK_EHOST) {
        uint8_t m[6];
        if (bpf_mac(w, m) < 0) {
            bpf_fail(x, "ether host takes a MAC address: ether host 00:50:79:66:68:00");
            return 0;
        }
        int s = !memcmp(d->smac, m, 6), t = !memcmp(d->dmac, m, 6);
        return x->dir == BQ_SRC ? s : x->dir == BQ_DST ? t : s || t;
    }
    if (x->kind == BK_NET) {
        char a[48];
        snprintf(a, sizeof a, "%s", w);
        int bits = 32;
        char *sl = strchr(a, '/');
        if (sl) {
            *sl = '\0';
            long b;
            if (!bpf_num(sl + 1, &b) || b < 0 || b > 32) {
                bpf_fail(x, "net takes NET/PREFIX: net 10.0.0.0/8");
                return 0;
            }
            bits = (int)b;
        } else if (bpf_is(x, "mask")) {
            uint32_t m;
            if (ip_parse(bpf_peek(x), &m) != 0) {
                bpf_fail(x, "net A mask M: net 10.0.0.0 mask 255.0.0.0");
                return 0;
            }
            x->at++;
            bits = 0;
            while (bits < 32 && (m & (0x80000000u >> bits)))
                bits++;
        } else {
            int dots = 0;           /* net 10.1: as many bytes as are given */
            for (const char *q = a; *q; q++)
                dots += *q == '.';
            bits = 8 * (dots + 1);
            while (dots++ < 3)
                strcat(a, ".0");
        }
        uint32_t n;
        if (ip_parse(a, &n) != 0) {
            bpf_fail(x, "net takes NET/PREFIX: net 10.0.0.0/8");
            return 0;
        }
        uint32_t mask = bits ? 0xffffffffu << (32 - bits) : 0;
        if (!d->ip)
            return 0;
        int s = (d->src & mask) == (n & mask), t = (d->dst & mask) == (n & mask);
        return x->dir == BQ_SRC ? s : x->dir == BQ_DST ? t : s || t;
    }
    long lo, hi;
    if (x->kind == BK_RANGE) {
        char a[48];
        snprintf(a, sizeof a, "%s", w);
        char *dash = strchr(a, '-');
        if (!dash) {
            bpf_fail(x, "portrange takes A-B: portrange 6000-6010");
            return 0;
        }
        *dash = '\0';
        if (!bpf_num(a, &lo) || !bpf_num(dash + 1, &hi) || lo < 0 || hi > 65535 || lo > hi) {
            bpf_fail(x, "portrange takes A-B: portrange 6000-6010");
            return 0;
        }
    } else {
        static const struct { const char *n; int p; } named[] = {
            { "ssh", 22 }, { "telnet", 23 }, { "smtp", 25 }, { "domain", 53 }, { "bootps", 67 },
            { "bootpc", 68 }, { "tftp", 69 }, { "http", 80 }, { "ntp", 123 }, { "snmp", 161 },
            { "https", 443 }, { "syslog", 514 }, { NULL, 0 } };
        int ok = bpf_num(w, &lo);
        for (int k = 0; !ok && named[k].n; k++)
            if (!strcmp(w, named[k].n)) {
                lo = named[k].p;
                ok = 1;
            }
        if (!ok || lo < 0 || lo > 65535) {
            bpf_fail(x, "port takes a number (or http, domain, ssh...): port 53");
            return 0;
        }
        hi = lo;
    }
    return bpf_port_ok(d, x->proto, x->dir, (int)lo, (int)hi);
}

static long bpf_named(const char *w)
{
    static const struct { const char *n; long v; } N[] = {
        { "tcp-fin", 1 }, { "tcp-syn", 2 }, { "tcp-rst", 4 }, { "tcp-push", 8 }, { "tcp-ack", 16 },
        { "tcp-urg", 32 }, { "icmp-echoreply", 0 }, { "icmp-unreach", 3 }, { "icmp-redirect", 5 },
        { "icmp-echo", 8 }, { "icmp-timxceed", 11 }, { NULL, 0 } };
    for (int k = 0; N[k].n; k++)
        if (!strcmp(w, N[k].n))
            return N[k].v;
    long v;
    return bpf_num(w, &v) ? v : -1;
}

/* a value: N, a name, or (a|b|...) */
static long bpf_bits(Bpf *x)
{
    long v = 0;
    if (bpf_is(x, "(")) {
        do {
            long k = bpf_named(bpf_peek(x));
            if (k < 0) {
                bpf_fail(x, "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn");
                return 0;
            }
            x->at++;
            v |= k;
        } while (bpf_is(x, "|"));
        if (!bpf_is(x, ")"))
            bpf_fail(x, "a ( with no )");
        return v;
    }
    v = bpf_named(bpf_peek(x));
    if (v < 0)
        bpf_fail(x, "tcp[tcpflags] & tcp-rst != 0");
    x->at++;
    return v;
}

/* tcp[tcpflags], tcp[13], icmp[icmptype], icmp[0]: & MASK, then a comparison */
static int bpf_access(Bpf *x, const char *w)
{
    const Dec *d = x->d;
    long v = -1;
    int tcp = !strncmp(w, "tcp[", 4);
    const char *in = strchr(w, '[') + 1;
    if (tcp && (!strcmp(in, "tcpflags]") || !strcmp(in, "13]")))
        v = d->ip && d->proto == P_TCP ? d->flags : -1;
    else if (!tcp && (!strcmp(in, "icmptype]") || !strcmp(in, "0]")))
        v = d->ip && d->proto == P_ICMP ? d->itype : -1;
    else if (!tcp && (!strcmp(in, "icmpcode]") || !strcmp(in, "1]")))
        v = d->ip && d->proto == P_ICMP ? d->icode : -1;
    else {
        bpf_fail(x, "netsim reads tcp[tcpflags] (tcp[13]), icmp[icmptype] (icmp[0]) and icmp[icmpcode]");
        return 0;
    }
    if (bpf_is(x, "&")) {
        long m = bpf_bits(x);               /* (read whatever the frame: the tokens go on) */
        v = v < 0 ? v : v & m;
    }
    const char *op = bpf_peek(x);
    if (strcmp(op, "=") && strcmp(op, "==") && strcmp(op, "!=") && strcmp(op, ">") && strcmp(op, "<") &&
        strcmp(op, ">=") && strcmp(op, "<=")) {
        bpf_fail(x, "after tcp[tcpflags] & ...: a comparison, such as != 0");
        return 0;
    }
    x->at++;
    long r = bpf_bits(x);
    if (v < 0)
        return 0;
    return !strcmp(op, "!=") ? v != r : !strcmp(op, ">") ? v > r : !strcmp(op, "<") ? v < r
         : !strcmp(op, ">=") ? v >= r : !strcmp(op, "<=") ? v <= r : v == r;
}

static int bpf_expr(Bpf *x);

static int bpf_primitive(Bpf *x)
{
    const Dec *d = x->d;
    const char *w = bpf_peek(x);
    if (!*w) {
        bpf_fail(x, "the filter ends too soon");
        return 0;
    }
    if (bpf_is(x, "(")) {
        int r = bpf_expr(x);
        if (!bpf_is(x, ")"))
            bpf_fail(x, "a ( with no )");
        return r;
    }
    if (!strncmp(w, "tcp[", 4) || !strncmp(w, "icmp[", 5)) {
        x->at++;
        char a[48];
        snprintf(a, sizeof a, "%s", w);
        return bpf_access(x, a);
    }
    x->at++;
    if (!strcmp(w, "less") || !strcmp(w, "greater")) {
        long n;
        if (!bpf_num(bpf_peek(x), &n)) {
            bpf_fail(x, "less and greater take a length: greater 1000");
            return 0;
        }
        x->at++;
        return w[0] == 'l' ? d->len <= n : d->len >= n;
    }
    if (!strcmp(w, "broadcast"))
        return is_bcast(d->dmac);
    if (!strcmp(w, "multicast"))
        return (d->dmac[0] & 1) != 0;
    if (!strcmp(w, "vlan")) {
        long n;
        if (bpf_num(bpf_peek(x), &n)) {
            x->at++;
            return get16(d->b + 12) == 0x8100 && d->vlan == n;
        }
        return get16(d->b + 12) == 0x8100;
    }
    int proto = 0, dir = BQ_ANY, ether = 0;
    if (!strcmp(w, "ether")) {
        ether = 1;
        if (bpf_is(x, "broadcast"))
            return is_bcast(d->dmac);
        if (bpf_is(x, "multicast"))
            return (d->dmac[0] & 1) != 0;
        w = bpf_peek(x);
        x->at++;
    } else if (!strcmp(w, "tcp") || !strcmp(w, "udp")) {
        proto = w[0] == 't' ? P_TCP : P_UDP;
        const char *nx = bpf_peek(x);
        if (strcmp(nx, "port") && strcmp(nx, "src") && strcmp(nx, "dst") && strcmp(nx, "portrange"))
            return (d->ip || d->ip6) && d->proto == proto;
        w = bpf_peek(x);
        x->at++;
    } else if (!strcmp(w, "ip")) {
        if (bpf_is(x, "host"))      /* ip host A: host A */
            w = "host";
        else
            return d->ip;
    } else if (!strcmp(w, "ip6"))
        return d->ip6;
    else if (!strcmp(w, "arp"))
        return d->arp;
    else if (!strcmp(w, "icmp"))
        return d->ip && d->proto == P_ICMP;
    else if (!strcmp(w, "icmp6"))
        return d->ip6 && d->proto == 58;
    else if (!strcmp(w, "stp"))
        return d->stp != 0;
    if (!strcmp(w, "src") || !strcmp(w, "dst")) {
        dir = w[0] == 's' ? BQ_SRC : BQ_DST;
        if ((bpf_is(x, "or") || bpf_is(x, "and")) && (bpf_is(x, "src") || bpf_is(x, "dst")))
            dir = BQ_ANY;           /* src or dst: either (src and dst: near enough) */
        w = bpf_peek(x);
        x->at++;
    }
    if (!strcmp(w, "host"))
        x->kind = ether ? BK_EHOST : BK_HOST;
    else if (!strcmp(w, "net") && !ether)
        x->kind = BK_NET;
    else if (!strcmp(w, "port") && !ether)
        x->kind = BK_PORT;
    else if (!strcmp(w, "portrange") && !ether)
        x->kind = BK_RANGE;
    else {
        uint32_t a;                 /* an address alone: host */
        if (!ether && proto == 0 && dir == BQ_ANY && ip_parse(w, &a) == 0) {
            x->kind = BK_HOST;
            x->dir = BQ_ANY;
            x->proto = 0;
            return bpf_value(x, w);
        }
        char why[100];
        snprintf(why, sizeof why, "tcpdump would not take \"%.40s\" here", w);
        bpf_fail(x, why);
        return 0;
    }
    x->dir = dir;
    x->proto = proto;
    const char *v = bpf_peek(x);
    if (!*v || !strcmp(v, ")") || !strcmp(v, "and") || !strcmp(v, "or")) {
        bpf_fail(x, "host, net and port need a value: port 53");
        return 0;
    }
    x->at++;
    char val[48];
    snprintf(val, sizeof val, "%s", v);
    return bpf_value(x, val);
}

static int bpf_factor(Bpf *x)
{
    if (bpf_is(x, "not") || bpf_is(x, "!"))
        return !bpf_factor(x);
    const char *w = bpf_peek(x);
    uint32_t a;
    long n;                         /* "or 10.0.0.6", "or 67": the last qualifiers again */
    if (x->at > 0 && (!strcmp(x->tok[x->at - 1], "or") || !strcmp(x->tok[x->at - 1], "and") ||
                      !strcmp(x->tok[x->at - 1], "||") || !strcmp(x->tok[x->at - 1], "&&")) &&
        (ip_parse(w, &a) == 0 || (bpf_num(w, &n) && (x->kind == BK_PORT))) &&
        !(x->at + 1 < x->n && !strcmp(x->tok[x->at + 1], "mask"))) {
        x->at++;
        char val[48];
        snprintf(val, sizeof val, "%s", w);
        return bpf_value(x, val);
    }
    return bpf_primitive(x);
}

static int bpf_expr(Bpf *x)
{
    int r = bpf_factor(x);
    for (;;) {
        if (bpf_is(x, "and") || bpf_is(x, "&&")) {
            int k = bpf_factor(x);
            r = r && k;
        } else if (bpf_is(x, "or") || bpf_is(x, "||")) {
            int k = bpf_factor(x);
            r = r || k;
        } else
            return r;
    }
}

/* Does `bpf` keep the frame? An empty filter keeps all. */
static int bpf_run(const char *bpf, const Dec *d, char *why, size_t wn)
{
    Bpf x;
    memset(&x, 0, sizeof x);
    x.d = d;
    bpf_tokens(&x, bpf);
    if (!x.n)
        return 1;
    int r = bpf_expr(&x);
    if (!x.err && x.at < x.n)
        bpf_fail(&x, "something follows the end of the filter (and or or between two parts)");
    if (why)
        snprintf(why, wn, "%s", x.err ? x.why : "");
    return x.err ? 0 : r;
}

static int bpf_keeps(const char *bpf, const uint8_t *b, int len)
{
    Dec d;
    decode(&d, b, len);
    return bpf_run(bpf, &d, NULL, 0);
}

/* The filter's mistake ("" when tcpdump would take it). */
static void bpf_check(const char *bpf, char *why, size_t wn)
{
    static const uint8_t arp[60] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0x50, 0x79, 0x66, 0x68, 0, 0x08, 0x06,
                                     0, 1, 8, 0, 6, 4, 0, 1 };
    static uint8_t ipf[74];         /* a TCP segment and an ARP: every branch runs on one or the other */
    memset(ipf, 0, sizeof ipf);
    memcpy(ipf, arp, 12);
    ipf[12] = 0x08;
    ipf[14] = 0x45;
    ipf[17] = 60;
    ipf[22] = 64;
    ipf[23] = P_TCP;
    ipf[46] = 0x50;
    Dec d;
    why[0] = '\0';
    decode(&d, ipf, sizeof ipf);
    bpf_run(bpf, &d, why, wn);
    if (!why[0]) {
        decode(&d, arp, sizeof arp);
        bpf_run(bpf, &d, why, wn);
    }
}

/* --- showing a capture ----------------------------------------------------------------------- */

static const char *cap_port_name(const Capture *c)
{
    if (c->port < 0 || c->dev >= LAB.ndev)
        return "-";
    return LAB.devs[c->dev].ifs[c->port].name;
}

enum { V_LINES, V_DETAIL, V_HEX, V_IOS_BRIEF };

static void render(Capture *c, int view, const char *filter, int count, Buf *o)
{
    settle(c);
    Ctx *x = xmalloc(sizeof *x);
    memset(x, 0, sizeof *x);
    int shown = 0;
    if (view == V_IOS_BRIEF)
        buf_adds(o, " ----------------------------------------------------------------------------\n"
                    " #   size   timestamp     source             destination      dscp    protocol\n"
                    " ----------------------------------------------------------------------------\n");
    for (int i = 0; i < c->n && (!count || shown < count); i++) {
        Dec d;
        decode(&d, c->f[i].b, c->f[i].len);
        Buf inf = { 0 };
        const char *pr;
        info(x, &d, i + 1, &inf, &pr);
        if (!match(&d, filter)) {
            buf_free(&inf);
            continue;
        }
        shown++;
        char s[48], t[48];
        if (d.ip) {
            ip_str(d.src, s);
            ip_str(d.dst, t);
        } else if (d.ip6) {
            ip6_str(d.src6, s, 0);
            ip6_str(d.dst6, t, 0);
        } else if (d.dmac) {
            mac_s(d.smac, s);
            if (is_bcast(d.dmac))
                snprintf(t, sizeof t, "Broadcast");
            else
                mac_s(d.dmac, t);
        } else
            s[0] = t[0] = '\0';
        if (view == V_IOS_BRIEF) {
            int ds = d.ip ? d.b[d.l3 + 1] >> 2 : d.ip6 ? (int)(get16(d.b + d.l3) >> 6 & 0x3f) : 0;
            char dn[8];
            if (ds == 46)
                snprintf(dn, sizeof dn, "EF");
            else if (ds && ds % 8 == 0)
                snprintf(dn, sizeof dn, "CS%d", ds / 8);
            else if (ds && ds % 2 == 0 && (ds >> 1 & 3) && ds / 8 <= 4)
                snprintf(dn, sizeof dn, "AF%d%d", ds / 8, (ds >> 1) & 3);
            else
                snprintf(dn, sizeof dn, ds ? "%d" : "BE", ds);
            buf_printf(o, "%4d %5d %11.6f   %-16s ->  %-16s %-2d %-4s %s\n", i, c->f[i].len, c->f[i].t, s, t, ds, dn,
                       d.ip && (d.proto == P_ICMP || d.proto == P_TCP || d.proto == P_UDP)
                           ? (d.proto == P_ICMP ? "ICMP" : d.proto == P_TCP ? "TCP" : "UDP") : pr);
        } else {
            if (view != V_LINES && shown > 1)
                buf_adds(o, "\n");
            if (view == V_DETAIL) {     /* every field, as tshark -V: no summary line */
                Ctx *y = xmalloc(sizeof *y);
                memcpy(y, x, sizeof *y);    /* the numbers the summary worked out, again */
                detail(y, &d, &c->f[i], i + 1, cap_port_name(c), o);
                free(y);
            } else
                buf_printf(o, "%5d %10.6f %15s → %-15s %-7s %4d %s\n", i + 1, c->f[i].t, s, t, pr, c->f[i].len,
                           inf.s ? inf.s : "");
            if (view == V_HEX) {
                buf_adds(o, "\n");
                hexdump(&c->f[i], o);
            }
        }
        buf_free(&inf);
    }
    free(x);
    if (!shown && view != V_IOS_BRIEF)
        buf_adds(o, filter && *filter ? "(no frames match the filter)\n" : "(no frames captured yet)\n");
}

static int save_pcap(Capture *c, const char *path, char *err, size_t n)
{
    settle(c);
    FILE *f = fopen(path, "wb");
    if (!f) {
        snprintf(err, n, "%s: %s", path, strerror(errno));
        return -1;
    }
    /* the classic pcap header, little-endian: version 2.4, snaplen 65535, Ethernet */
    static const uint8_t h[24] = { 0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                   0xff, 0xff, 0, 0, 1, 0, 0, 0 };
    fwrite(h, 1, 24, f);
    for (int i = 0; i < c->n; i++) {
        double t = c->t0 + c->f[i].t;
        uint32_t sec = (uint32_t)t, usec = (uint32_t)((t - sec) * 1e6);
        uint32_t r[4] = { sec, usec, (uint32_t)c->f[i].len, (uint32_t)c->f[i].len };
        uint8_t rb[16];
        for (int k = 0; k < 4; k++)
            for (int j = 0; j < 4; j++)
                rb[k * 4 + j] = (uint8_t)(r[k] >> (8 * j));
        fwrite(rb, 1, 16, f);
        fwrite(c->f[i].b, 1, (size_t)c->f[i].len, f);
    }
    if (fclose(f) != 0) {
        snprintf(err, n, "%s: %s", path, strerror(errno));
        return -1;
    }
    return 0;
}

/* --- the host's netsim capture ------------------------------------------------------------- */

static Capture *host_find(const char *dev, const char *ifn)
{
    Capture *best = NULL;
    for (int k = 0; k < NCAP; k++) {
        Capture *c = &C[k];
        if (!c->used || c->ios || c->job)
            continue;
        if (dev) {
            Device *d = dev_find(dev);
            if (!d || dev_index(d) != c->dev)
                continue;
            if (ifn && if_find(d, ifn) != c->port)
                continue;
        }
        if (!best || c->serial > best->serial)
            best = c;
    }
    return best;
}

static Capture *slot(void)
{
    for (int k = 0; k < NCAP; k++)
        if (!C[k].used)
            return &C[k];
    return NULL;
}

static void start(Capture *c)
{
    for (int i = 0; i < c->n; i++)
        free(c->f[i].b);
    c->n = 0;
    c->t0 = wall();
    c->last = 0;
    c->gen = 0;
    c->stopped = 0;
    c->unsorted = 0;
    c->running = 1;
    c->serial = ++serial;
}

void cap_host(const char *args, Buf *o)
{
    char a[8][256];
    int n = 0;
    const char *p = args;
    char filter[256] = "", bpf[256] = "";
    while (*p && n < 8) {
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        if (!strncmp(p, "-Y ", 3) || !strncmp(p, "--filter ", 9)) {
            p += p[1] == 'Y' ? 3 : 9;
            snprintf(filter, sizeof filter, "%s", p);
            break;
        }
        if (!strncmp(p, "-f ", 3)) {        /* start's capture filter: tcpdump's, last */
            p += 3;
            while (*p == ' ')
                p++;
            size_t l = strlen(p);
            if (l >= 2 && (p[0] == '"' || p[0] == '\'') && p[l - 1] == p[0])
                snprintf(bpf, sizeof bpf, "%.*s", (int)l - 2, p + 1);
            else
                snprintf(bpf, sizeof bpf, "%s", p);
            break;
        }
        size_t l = strcspn(p, " ");
        snprintf(a[n++], sizeof a[0], "%.*s", (int)l, p);
        p += l;
    }
    if (!LAB.ndev) {
        buf_adds(o, "ERR no lab loaded\n");
        return;
    }
    const char *verb = n ? a[0] : "";
    if (!strcmp(verb, "start")) {
        if (n < 3) {
            buf_adds(o, "ERR capture start DEVICE INTERFACE [in|out|both] [-f \"tcpdump's filter\"]\n");
            return;
        }
        char why[160];
        bpf_check(bpf, why, sizeof why);
        if (why[0]) {
            buf_printf(o, "ERR -f \"%s\": %s\n", bpf, why);
            return;
        }
        Device *d = dev_find(a[1]);
        if (!d) {
            buf_printf(o, "ERR no device %s\n", a[1]);
            return;
        }
        int i = if_find(d, a[2]);
        if (i < 0 && d->type == DEV_PC && (!strcasecmp(a[2], "en0") || !strncasecmp(a[2], "Ethernet", 8)))
            i = 0;              /* what macOS and Windows call the PC's one port */
        if (i < 0 || (d->ifs[i].kind != IF_PHYS && d->ifs[i].kind != IF_NIC)) {
            buf_printf(o, "ERR %s has no port %s (a capture watches a port: %s)\n", d->name, a[2],
                       d->type == DEV_PC ? "eth0" : "Gi0/1, Fa0/1, ...");
            return;
        }
        int dirs = 3;
        if (n > 3)
            dirs = !strcmp(a[3], "in") ? 1 : !strcmp(a[3], "out") ? 2 : 3;
        Capture *c = host_find(a[1], a[2]);
        if (!c || c->dev != dev_index(d) || c->port != i) {
            c = slot();
            if (!c) {
                buf_adds(o, "ERR 8 captures at most: stop and clear one first (netsim capture clear)\n");
                return;
            }
            memset(c, 0, sizeof *c);
            c->used = 1;
            c->dev = dev_index(d);
            c->port = i;
        }
        snprintf(c->name, sizeof c->name, "%s %s", d->name, d->ifs[i].shortname);
        c->dirs = dirs;
        snprintf(c->bpf, sizeof c->bpf, "%s", bpf);
        start(c);
        buf_printf(o, "OK capturing on %s %s (%s)%s%s\n", d->name, d->ifs[i].name,
                   dirs == 3 ? "both ways" : dirs == 1 ? "in" : "out", bpf[0] ? ", keeping only: " : "", bpf);
        return;
    }
    if (!strcmp(verb, "wait")) {        /* let time pass on the captures' clock */
        double sec = n > 1 ? atof(a[1]) : 0;
        if (sec <= 0 || sec > 3600) {
            buf_adds(o, "ERR capture wait SECONDS (1 to 3600): the captures' clock moves on that far\n");
            return;
        }
        if (!cap_on()) {
            buf_adds(o, "ERR no capture is running\n");
            return;
        }
        cap_tick(sec);
        for (int k = 0; k < NCAP; k++)
            if (C[k].used && C[k].running)
                settle(&C[k]);
        buf_printf(o, "OK %g seconds on\n", sec);
        return;
    }
    if (!strcmp(verb, "list")) {
        int any = 0;
        for (int k = 0; k < NCAP; k++) {
            Capture *c = &C[k];
            if (!c->used || c->port < 0)
                continue;
            settle(c);
            any = 1;
            buf_printf(o, "%-20s %-22s %s, %d frames%s%s%s\n", c->ios ? c->name : c->name, cap_port_name(c),
                       c->running ? "running" : "stopped", c->n, c->ios ? " (monitor capture on the device)"
                                                                         : c->job ? " (tcpdump on the PC)" : "",
                       c->bpf[0] ? ", filter: " : "", c->bpf);
        }
        if (!any)
            buf_adds(o, "no captures\n");
        return;
    }
    Capture *c = n >= 2 && strcmp(verb, "save") ? host_find(a[1], n >= 3 ? a[2] : NULL)
               : !strcmp(verb, "save") && n >= 3 ? host_find(a[2], n >= 4 ? a[3] : NULL) : host_find(NULL, NULL);
    if (!strcmp(verb, "stop")) {
        if (n == 1) {
            int k2 = 0;
            for (int k = 0; k < NCAP; k++)
                if (C[k].used && !C[k].ios && !C[k].job && C[k].running) {
                    stop_cap(&C[k]);
                    k2++;
                }
            buf_printf(o, "OK stopped %d capture%s\n", k2, k2 == 1 ? "" : "s");
            return;
        }
        if (!c) {
            buf_adds(o, "ERR no capture there\n");
            return;
        }
        stop_cap(c);
        buf_printf(o, "OK stopped %s: %d frames\n", c->name, c->n);
        return;
    }
    if (!strcmp(verb, "clear")) {
        if (n == 1) {
            for (int k = 0; k < NCAP; k++)
                if (C[k].used && !C[k].ios && !C[k].job)
                    cap_free(&C[k]);
            buf_adds(o, "OK\n");
            return;
        }
        if (c)
            cap_free(c);
        buf_adds(o, c ? "OK\n" : "ERR no capture there\n");
        return;
    }
    if (!strcmp(verb, "save")) {
        if (n < 2) {
            buf_adds(o, "ERR capture save FILE.pcap [DEVICE INTERFACE]\n");
            return;
        }
        if (n == 3 && strchr(a[2], ':')) {      /* a PC's file: what tcpdump -w wrote there */
            char err[300];
            if (cap_save_pc_file(a[1], a[2], err, sizeof err) < 0)
                buf_printf(o, "ERR %s\n", err);
            else
                buf_printf(o, "OK %s copied to %s\n", a[2], a[1]);
            return;
        }
        if (!c) {
            buf_adds(o, "ERR no capture to save (netsim capture start DEVICE INTERFACE)\n");
            return;
        }
        char err[300];
        if (save_pcap(c, a[1], err, sizeof err) < 0)
            buf_printf(o, "ERR %s\n", err);
        else
            buf_printf(o, "OK %d frames from %s in %s\n", c->n, c->name, a[1]);
        return;
    }
    if (!strcmp(verb, "show") || !strcmp(verb, "")) {
        int view = V_LINES, count = 0;
        const char *dev = NULL, *ifn = NULL;
        for (int k = 1; k < n; k++) {
            if (!strcmp(a[k], "-V") || !strcmp(a[k], "--detail"))
                view = V_DETAIL;
            else if (!strcmp(a[k], "-x") || !strcmp(a[k], "--hex"))
                view = V_HEX;
            else if (!strcmp(a[k], "-c") && k + 1 < n)
                count = atoi(a[++k]);
            else if (!dev)
                dev = a[k];
            else
                ifn = a[k];
        }
        if (filter[0] && !filter_ok(filter)) {
            buf_printf(o, "ERR \"%s\" is not a filter netsim knows: arp, icmp, udp, tcp, dns, dhcp, http, telnet, "
                          "ssh, tls, syslog, vlan, stp, cdp, lldp, ospf, hsrp, vrrp, ipv6, icmpv6; ip.addr==, ip.src==, ip.dst==, tcp.port==, udp.port==, vlan.id==, "
                          "ip.ttl==, icmp.type==, arp.opcode==; with &&, ||, !\n", filter);
            return;
        }
        c = host_find(dev, ifn);
        if (!c) {
            buf_adds(o, dev ? "ERR no capture there\n" : "ERR no capture yet: netsim capture start DEVICE INTERFACE\n");
            return;
        }
        render(c, view, filter, count, o);
        return;
    }
    buf_adds(o, "ERR capture start DEV IF [in|out|both] [-f FILTER] | wait SECONDS | stop [DEV IF] | show [DEV IF] [-V] [-x] [-c N] [-Y FILTER] | "
                "save FILE.pcap [DEV IF] | save FILE.pcap PC:FILE (a PC's tcpdump -w file) | list | clear [DEV IF]\n");
}

/* --- IOS: monitor capture ------------------------------------------------------------------------ */

static Capture *ios_find(Device *d, const char *name, int make)
{
    int di = dev_index(d);
    for (int k = 0; k < NCAP; k++)
        if (C[k].used && C[k].ios && C[k].dev == di && !strcmp(C[k].name, name))
            return &C[k];
    if (!make)
        return NULL;
    Capture *c = slot();
    if (!c)
        return NULL;
    memset(c, 0, sizeof *c);
    c->used = 1;
    c->ios = 1;
    c->dev = di;
    c->port = -1;
    snprintf(c->name, sizeof c->name, "%s", name);
    return c;
}

static void b64(const uint8_t *in, size_t n, Buf *o)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        char q[4] = { T[v >> 18 & 63], T[v >> 12 & 63], i + 1 < n ? T[v >> 6 & 63] : '=', i + 2 < n ? T[v & 63] : '=' };
        buf_add(o, q, 4);
        if ((i / 3 + 1) % 19 == 0)
            buf_adds(o, "\n");
    }
}

/* monitor capture NAME interface IF both|in|out | match any | match ipv4 any any | start | stop | clear |
 * export flash:FILE; no monitor capture NAME */
int c_moncap(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    const char *name = v[2];
    if (neg) {
        Capture *c = ios_find(d, name, 0);
        if (c)
            cap_free(c);
        else
            outf(s, "Capture point %s does not exist\n", name);
        return 0;
    }
    if (n < 4)
        return 0;
    const char *w = v[3];
    if (!strcasecmp(w, "interface")) {
        int i = if_find(d, v[4]);
        if (i < 0 || d->ifs[i].kind != IF_PHYS) {
            outf(s, "%% Invalid interface %s for a capture point\n", v[4]);
            return 0;
        }
        Capture *c = ios_find(d, name, 1);
        if (!c) {
            out(s, "% Cannot create a capture point: too many capture points\n");
            return 0;
        }
        if (c->running) {
            outf(s, "Capture point %s is active: stop it first\n", name);
            return 0;
        }
        c->port = i;
        c->dirs = n > 5 && !strncasecmp(v[5], "in", 2) ? 1 : n > 5 && !strncasecmp(v[5], "out", 3) ? 2 : 3;
        return 0;
    }
    if (!strcasecmp(w, "match")) {
        Capture *c = ios_find(d, name, 1);
        if (c)
            c->matched = 1;
        return 0;
    }
    Capture *c = ios_find(d, name, 0);
    if (!c) {
        outf(s, "Capture point %s does not exist\n", name);
        return 0;
    }
    if (!strcasecmp(w, "start")) {
        if (c->port < 0) {
            outf(s, "%% Capture point %s has no attachment point (monitor capture %s interface ...)\n", name, name);
            return 0;
        }
        if (!c->matched) {
            outf(s, "%% Capture point %s has no filter (monitor capture %s match any)\n", name, name);
            return 0;
        }
        start(c);
        outf(s, "Started capture point : %s\n", name);
        dev_log(d, "%%BUFCAP-6-ENABLE: Capture Point %s enabled.", name);
    } else if (!strcasecmp(w, "stop")) {
        if (!c->running) {
            outf(s, "Capture point %s is not active\n", name);
            return 0;
        }
        stop_cap(c);
        outf(s, "Capture statistics collected at software:\n\tCapture duration - %d seconds\n\tPackets received - %d\n"
                "\tPackets dropped - 0\n\tPackets oversized - 0\n\nStopped capture point : %s\n",
             (int)(wall() - c->t0), c->n, name);
        dev_log(d, "%%BUFCAP-6-DISABLE: Capture Point %s disabled.", name);
    } else if (!strcasecmp(w, "clear")) {
        for (int i = 0; i < c->n; i++)
            free(c->f[i].b);
        c->n = 0;
    } else if (!strcasecmp(w, "export")) {
        const char *to = v[4];
        if (strncasecmp(to, "flash:", 6)) {
            out(s, "% Export to flash: only (netsim: monitor capture NAME export flash:NAME.pcap)\n");
            return 0;
        }
        char tmp[] = "/tmp/netsim-capXXXXXX";
        int fd = mkstemp(tmp);
        if (fd < 0)
            return 0;
        close(fd);
        char err[300];
        if (save_pcap(c, tmp, err, sizeof err) == 0) {
            FILE *f = fopen(tmp, "rb");
            Buf raw = { 0 }, enc = { 0 };
            char chunk[4096];
            size_t got;
            while (f && (got = fread(chunk, 1, sizeof chunk, f)) > 0)
                buf_add(&raw, chunk, got);
            if (f)
                fclose(f);
            b64((const uint8_t *)raw.s, raw.len, &enc);
            if (file_put(d, to + 6, enc.s ? enc.s : "") < 0)
                out(s, "% Export failed: flash is full\n");
            else
                out(s, "Exported Successfully\n");
            buf_free(&raw);
            buf_free(&enc);
        }
        remove(tmp);
    }
    return 0;
}

/* no monitor capture NAME: exec mode, so the table names it */
int c_moncap_no(Session *s, char **v, int n, int neg)
{
    return c_moncap(s, v + 1, n - 1, 1);
}

/* show monitor capture [NAME [buffer [brief|detailed|dump]]] */
int sh_moncap(Session *s, char **v, int n, int neg)
{
    Device *d = s->dev;
    if (n == 3) {
        int any = 0;
        for (int k = 0; k < NCAP; k++) {
            Capture *c = &C[k];
            if (!c->used || !c->ios || c->dev != dev_index(d))
                continue;
            any = 1;
            outf(s, "Status Information for Capture %s\n  Target Type:\n   Interface: %s, Direction: %s\n"
                    "   Status : %s\n", c->name, cap_port_name(c), c->dirs == 3 ? "BOTH" : c->dirs == 1 ? "IN" : "OUT",
                 c->running ? "Active" : "Inactive");
        }
        if (!any)
            out(s, "No capture points configured\n");
        return 0;
    }
    Capture *c = ios_find(d, v[3], 0);
    if (!c) {
        outf(s, "Capture point %s does not exist\n", v[3]);
        return 0;
    }
    if (n == 4) {
        settle(c);
        outf(s, "Status Information for Capture %s\n  Target Type:\n   Interface: %s, Direction: %s\n   Status : %s\n"
                "  Filter Details:\n   %s\n  Buffer Details:\n   Buffer Type: LINEAR (default)\n   Buffer Size (in MB): 10\n"
                "  Limit Details:\n   Number of Packets to capture: 0 (no limit)\n   Packets captured: %d\n", c->name,
             cap_port_name(c), c->dirs == 3 ? "BOTH" : c->dirs == 1 ? "IN" : "OUT", c->running ? "Active" : "Inactive",
             c->matched ? "Capture all packets" : "(no filter: monitor capture NAME match any)", c->n);
        return 0;
    }
    const char *how = n >= 6 ? v[5] : "";
    char filter[256] = "";
    if (n >= 7 && !strncasecmp(v[n - 2], "display-filter", 9)) {
        const char *f = v[n - 1];       /* the filter, its quotes off */
        size_t l = strlen(f);
        if (l >= 2 && f[0] == '"' && f[l - 1] == '"')
            snprintf(filter, sizeof filter, "%.*s", (int)l - 2, f + 1);
        else
            snprintf(filter, sizeof filter, "%s", f);
        if (!filter_ok(filter)) {
            outf(s, "%% Invalid display filter \"%s\"\n", filter);
            return 0;
        }
    }
    if (!strncasecmp(how, "display-filter", 9))
        how = "";
    Buf o = { 0 };
    if (!strncasecmp(how, "brief", 2) || !how[0])
        render(c, how[0] ? V_IOS_BRIEF : V_LINES, filter, 0, &o);
    else if (!strncasecmp(how, "detailed", 3))
        render(c, V_DETAIL, filter, 0, &o);
    else
        render(c, V_HEX, filter, 0, &o);
    out(s, o.s ? o.s : "");
    buf_free(&o);
    return 0;
}

/* --- tcpdump and tshark on the lab's Linux and macOS PCs ------------------------------------------
 * What a sysadmin types on a server: sudo tcpdump -i eth0 -nn -w dns.pcap port 53 &, make the traffic,
 * kill %1, then tcpdump -nn -r dns.pcap or tshark -r dns.pcap -Y dns. A background capture is a job of
 * the shell that started it; its lines (without -w) come out after the next command's, as they would
 * between prompts. A file it writes is the PC's (ls, scp), and netsim capture save DEST PC:FILE copies
 * it out to your own machine. */

typedef struct {
    int nn, v, e, any, count, tshark, x;
    char wfile[64], rfile[64], ifn[16];
    char dfilter[128];      /* tshark -Y on a live capture */
} TdOpt;

typedef struct {
    int used;
    Session *s;
    int dev, no, pid;
    Capture *c;
    TdOpt o;
    int shown;
    Ctx *x;
    char cmd[200];
} Job;

#define NJOB 8
static Job J[NJOB];
static int next_pid = 2417;

static void jobs_reset(void)
{
    for (int k = 0; k < NJOB; k++)
        free(J[k].x);
    memset(J, 0, sizeof J);
}

static const char *td_port(int p, int nn, char *buf)
{
    static const struct { int p; const char *n; } P[] = {
        { 20, "ftp-data" }, { 21, "ftp" }, { 22, "ssh" }, { 23, "telnet" }, { 25, "smtp" }, { 49, "tacacs" },
        { 53, "domain" }, { 67, "bootps" }, { 68, "bootpc" }, { 69, "tftp" }, { 80, "http" }, { 123, "ntp" },
        { 161, "snmp" }, { 162, "snmp-trap" }, { 443, "https" }, { 514, "syslog" }, { 1812, "radius" } };
    if (!nn)
        for (size_t k = 0; k < sizeof P / sizeof P[0]; k++)
            if (P[k].p == p)
                return P[k].n;
    snprintf(buf, 8, "%d", p);
    return buf;
}

static int dhcp_opt(const uint8_t *m, int ml, int code, int *len)
{
    for (int o = 240; o + 1 < ml && m[o] != 255;) {
        if (!m[o]) {
            o++;
            continue;
        }
        if (m[o] == code && o + 2 + m[o + 1] <= ml) {
            *len = m[o + 1];
            return o + 2;
        }
        o += 2 + m[o + 1];
    }
    return -1;
}

static void td_dns(const Dec *d, Buf *o)
{
    const uint8_t *m = d->b + d->pay;
    int ml = d->paylen;
    if (ml < 12) {
        buf_printf(o, " [|domain]");
        return;
    }
    unsigned id = get16(m), fl = get16(m + 2);
    int qd = (int)get16(m + 4), an = (int)get16(m + 6), ns = (int)get16(m + 8), ar = (int)get16(m + 10);
    int resp = fl >> 15, rcode = (int)(fl & 15);
    char qn[256] = "";
    int off = 12, qt = 1;
    if (qd) {
        off = dns_name(m, ml, off, qn, sizeof qn);
        if (off + 4 <= ml)
            qt = (int)get16(m + off);
        off += 4;
    }
    static const char *RC[] = { "", " FormErr", " ServFail", " NXDomain", " NotImp", " Refused" };
    if (!resp) {
        buf_printf(o, " %u%s %s? %s. (%d)", id, fl & 0x100 ? "+" : "", tname(qt), qn, ml);
        return;
    }
    buf_printf(o, " %u%s%s%s %d/%d/%d", id, rcode < 6 ? RC[rcode] : " Error", fl & 0x400 ? "*" : "",
               fl & 0x80 ? "" : "-", an, ns, ar);
    for (int k = 0; k < an && off + 10 <= ml; k++) {
        char nm[256], v[300];
        off = dns_name(m, ml, off, nm, sizeof nm);
        if (off + 10 > ml)
            break;
        int t = (int)get16(m + off), rl = (int)get16(m + off + 8), rd = off + 10;
        if (rd + rl > ml)
            break;
        if (t == 1 && rl == 4)
            ip_str(get32(m + rd), v);
        else if (t == 28 && rl == 16)
            ip6_str(m + rd, v, 0);
        else {
            char h[256];
            dns_name(m, ml, t == 15 ? rd + 2 : rd, h, sizeof h);
            if (t == 15)
                snprintf(v, sizeof v, "%s. %u", h, get16(m + rd));
            else
                snprintf(v, sizeof v, "%s.", h);
        }
        buf_printf(o, "%s %s %s", k ? "," : "", tname(t), v);
        off = rd + rl;
    }
    buf_printf(o, " (%d)", ml);
}

static void td_tcp(Ctx *x, const Dec *d, Buf *o)
{
    char fl[8];
    int w = 0;
    if (d->flags & TH_FIN)
        fl[w++] = 'F';
    if (d->flags & TH_SYN)
        fl[w++] = 'S';
    if (d->flags & TH_RST)
        fl[w++] = 'R';
    if (d->flags & TH_PSH)
        fl[w++] = 'P';
    if (d->flags & TH_ACK)
        fl[w++] = '.';
    if (!w)
        fl[w++] = 'n', fl[w++] = 'o', fl[w++] = 'n', fl[w++] = 'e';
    fl[w] = '\0';
    int rev, seen;
    Flow *f = flow(x, d, &rev);
    seen = rev ? f->have_b : f->have_a;
    uint32_t sq, ak;
    tcp_rel(x, d, &sq, &ak);
    int absolute = d->flags & TH_SYN || !seen;
    if (absolute)
        sq = d->seq, ak = d->ack;
    buf_printf(o, " Flags [%s]", fl);
    if (d->paylen > 0)
        buf_printf(o, ", seq %u:%u", sq, sq + (uint32_t)d->paylen);
    else if (d->flags & (TH_SYN | TH_FIN | TH_RST))
        buf_printf(o, ", seq %u", sq);
    if (d->flags & TH_ACK)
        buf_printf(o, ", ack %u", ak);
    buf_printf(o, ", win %d", d->win);
    if (d->flags & TH_SYN)
        buf_adds(o, ", options [mss 1460]");
    buf_printf(o, ", length %d", d->paylen);
    if (d->paylen > 0 && (d->sport == 80 || d->dport == 80)) {
        const uint8_t *p = d->b + d->pay;
        int l = 0;
        while (l < d->paylen && p[l] != '\r' && p[l] != '\n')
            l++;
        if (l > 4 && (!memcmp(p, "GET ", 4) || !memcmp(p, "POST", 4) || !memcmp(p, "HEAD", 4) || !memcmp(p, "HTTP", 4))) {
            buf_adds(o, ": HTTP: ");
            text_line(o, p, l, 200);
        }
    }
}

/* the IPv4 line's transport part, after "src > dst" */
static void td_ip4(Ctx *x, const Dec *d, const TdOpt *op, Buf *o)
{
    char a[16], b[16], pa[8], pb[8];
    ip_str(d->src, a);
    ip_str(d->dst, b);
    const uint8_t *t = d->b + d->l4;
    if (d->proto == P_TCP || d->proto == P_UDP) {
        buf_printf(o, "%s.%s > %s.%s:", a, td_port(d->sport, op->nn, pa), b, td_port(d->dport, op->nn, pb));
        if (d->proto == P_TCP) {
            td_tcp(x, d, o);
            return;
        }
        int sp = d->sport, dp = d->dport, pl = d->paylen;
        const uint8_t *p = d->b + d->pay;
        if (sp == 53 || dp == 53)
            td_dns(d, o);
        else if ((sp == 67 || sp == 68) && (dp == 67 || dp == 68) && pl >= 240) {
            char m[24];
            mac_s(p + 28, m);
            if (p[0] == 1)
                buf_printf(o, " BOOTP/DHCP, Request from %s, length %d", m, pl);
            else
                buf_printf(o, " BOOTP/DHCP, Reply, length %d", pl);
            if (op->v) {
                int l, at;
                char ip[16];
                if (get32(p + 16)) {
                    ip_str(get32(p + 16), ip);
                    buf_printf(o, "\n\t  Your-IP %s", ip);
                }
                if (get32(p + 24)) {
                    ip_str(get32(p + 24), ip);
                    buf_printf(o, "\n\t  Gateway-IP %s", ip);
                }
                buf_printf(o, "\n\t  Client-Ethernet-Address %s\n\t  Vendor-rfc1048 Extensions\n\t    Magic Cookie 0x63825363", m);
                int ty = dhcp_type(p, pl);
                buf_printf(o, "\n\t    DHCP-Message (53), length 1: %s", ty > 0 && ty < 9 ? DHCPT[ty] : "?");
                if ((at = dhcp_opt(p, pl, 54, &l)) > 0 && l == 4) {
                    ip_str(get32(p + at), ip);
                    buf_printf(o, "\n\t    Server-ID (54), length 4: %s", ip);
                }
                if ((at = dhcp_opt(p, pl, 50, &l)) > 0 && l == 4) {
                    ip_str(get32(p + at), ip);
                    buf_printf(o, "\n\t    Requested-IP (50), length 4: %s", ip);
                }
                if ((at = dhcp_opt(p, pl, 3, &l)) > 0 && l >= 4) {
                    ip_str(get32(p + at), ip);
                    buf_printf(o, "\n\t    Default-Gateway (3), length %d: %s", l, ip);
                }
                if ((at = dhcp_opt(p, pl, 6, &l)) > 0 && l >= 4) {
                    ip_str(get32(p + at), ip);
                    buf_printf(o, "\n\t    Domain-Name-Server (6), length %d: %s", l, ip);
                }
            }
        } else if (sp == 123 || dp == 123)
            buf_printf(o, " NTPv4, %s, length %d", pl && (p[0] & 7) == 3 ? "Client" : "Server", pl);
        else if (dp == 514 && pl > 3 && p[0] == '<')
            buf_printf(o, " SYSLOG, length: %d", pl);
        else
            buf_printf(o, " UDP, length %d", pl);
        return;
    }
    buf_printf(o, "%s > %s:", a, b);
    if (d->proto == P_ICMP) {
        if (d->itype == 8 || d->itype == 0)
            buf_printf(o, " ICMP echo %s, id %d, seq %d", d->itype == 8 ? "request" : "reply", d->iid, d->iseq);
        else if (d->itype == 3 && d->l4len >= 28) {
            const uint8_t *in = t + 8;
            int ihl = (in[0] & 15) * 4, ip = in[9];
            char h[16], pp[8];
            ip_str(get32(in + 16), h);
            if (d->icode == 3 && (ip == P_UDP || ip == P_TCP) && d->l4len >= 8 + ihl + 4)
                buf_printf(o, " ICMP %s %s port %s unreachable", h, ip == P_UDP ? "udp" : "tcp",
                           td_port((int)get16(in + ihl + 2), op->nn, pp));
            else if (d->icode == 0)
                buf_printf(o, " ICMP net %s unreachable", h);
            else if (d->icode == 13)
                buf_printf(o, " ICMP host %s unreachable - admin prohibited filter", h);
            else
                buf_printf(o, " ICMP host %s unreachable", h);
        } else if (d->itype == 11)
            buf_adds(o, " ICMP time exceeded in-transit");
        else if (d->itype == 5)
            buf_adds(o, " ICMP redirect");
        else
            buf_printf(o, " ICMP type-#%d", d->itype);
        buf_printf(o, ", length %d", d->l4len);
        return;
    }
    if (d->proto == 89) {
        static const char *T[] = { "", "Hello", "Database Description", "LS-Request", "LS-Update", "LS-Ack" };
        int ty = d->l4len > 1 ? t[1] : 0;
        buf_printf(o, " OSPFv2, %s, length %d", ty >= 1 && ty <= 5 ? T[ty] : "unknown", d->l4len);
        return;
    }
    if (d->proto == 112) {
        buf_printf(o, " VRRPv%d, Advertisement, vrid %d, prio %d, length %d", d->l4len ? t[0] >> 4 : 2,
                   d->l4len > 1 ? t[1] : 0, d->l4len > 2 ? t[2] : 0, d->l4len);
        return;
    }
    buf_printf(o, " ip-proto-%d %d", d->proto, d->l4len);
}

static void td_ip6(const Dec *d, const TdOpt *op, Buf *o)
{
    char a[48], b[48], pa[8], pb[8];
    ip6_str(d->src6, a, 0);
    ip6_str(d->dst6, b, 0);
    if (d->proto == P_UDP) {
        buf_printf(o, "%s.%s > %s.%s:", a, td_port(d->sport, op->nn, pa), b, td_port(d->dport, op->nn, pb));
        if (d->sport == 53 || d->dport == 53)
            td_dns(d, o);
        else
            buf_printf(o, " UDP, length %d", d->paylen);
        return;
    }
    buf_printf(o, "%s > %s:", a, b);
    const uint8_t *t = d->b + d->l4;
    if (d->proto == 58) {
        char g[48] = "";
        if ((d->itype == 135 || d->itype == 136) && d->l4len >= 24)
            ip6_str(t + 8, g, 0);
        switch (d->itype) {
        case 128: buf_printf(o, " ICMP6, echo request, id %d, seq %d", d->iid, d->iseq); break;
        case 129: buf_printf(o, " ICMP6, echo reply, id %d, seq %d", d->iid, d->iseq); break;
        case 133: buf_adds(o, " ICMP6, router solicitation"); break;
        case 134: buf_adds(o, " ICMP6, router advertisement"); break;
        case 135: buf_printf(o, " ICMP6, neighbor solicitation, who has %s", g); break;
        case 136: buf_printf(o, " ICMP6, neighbor advertisement, tgt is %s", g); break;
        case 1: buf_adds(o, " ICMP6, destination unreachable"); break;
        case 3: buf_adds(o, " ICMP6, time exceeded in-transit"); break;
        default: buf_printf(o, " ICMP6, type-#%d", d->itype);
        }
        buf_printf(o, ", length %d", d->l4len);
        return;
    }
    if (d->proto == 89) {
        buf_printf(o, " OSPFv3, %s, length %d", d->l4len > 1 && t[1] == 1 ? "Hello" : "packet", d->l4len);
        return;
    }
    buf_printf(o, " ip-proto-%d %d", d->proto, d->l4len);
}

/* one frame as tcpdump prints it */
static void td_line(Ctx *x, const Frame *f, double when, const TdOpt *op, Buf *o)
{
    Dec dd, *d = &dd;
    decode(d, f->b, f->len);
    time_t sec = (time_t)when;
    struct tm tm;
    localtime_r(&sec, &tm);
    buf_printf(o, "%02d:%02d:%02d.%06d ", tm.tm_hour, tm.tm_min, tm.tm_sec, (int)((when - (double)sec) * 1e6));
    if (op->any)
        buf_printf(o, "%-5s %-3s ", op->ifn[0] && strcmp(op->ifn, "any") ? op->ifn : "eth0", f->out ? "Out" : "In");
    if (!d->dmac) {
        buf_printf(o, "[|ether]\n");
        return;
    }
    char sm[24], dm[24];
    mac_s(d->smac, sm);
    mac_s(d->dmac, dm);
    const char *et = d->arp ? "ARP" : d->ip ? "IPv4" : d->ip6 ? "IPv6" : d->etype == 0x88cc ? "LLDP" : "Unknown";
    if (op->e) {
        if (d->llc)
            buf_printf(o, "%s > %s, 802.3, length %d: ", sm, dm, f->len);
        else if (d->vlan || d->etype != get16(d->b + 12))
            buf_printf(o, "%s > %s, ethertype 802.1Q (0x8100), length %d: vlan %d, p %d, ethertype %s (0x%04x), ", sm, dm,
                       f->len, d->vlan, d->pri, et, d->etype);
        else
            buf_printf(o, "%s > %s, ethertype %s (0x%04x), length %d: ", sm, dm, et, d->etype, f->len);
    }
    if (d->arp) {
        const uint8_t *n = d->b + d->l3;
        char a[16], b[16], m[24];
        ip_str(get32(n + 14), a);
        ip_str(get32(n + 24), b);
        mac_s(n + 8, m);
        if (d->op == 1)
            buf_printf(o, "%sRequest who-has %s tell %s, length 28\n", op->e ? "" : "ARP, ", b, a);
        else
            buf_printf(o, "%sReply %s is-at %s, length 28\n", op->e ? "" : "ARP, ", a, m);
        return;
    }
    if (d->ip) {
        if (!op->e)
            buf_adds(o, "IP ");
        if (op->v) {
            const char *pn = d->proto == P_TCP ? "TCP" : d->proto == P_UDP ? "UDP" : d->proto == P_ICMP ? "ICMP"
                           : d->proto == 89 ? "OSPF" : d->proto == 112 ? "VRRP" : "unknown";
            buf_printf(o, "(tos 0x%x, ttl %d, id %d, offset 0, flags [%s], proto %s (%d), length %d)\n    ",
                       d->b[d->l3 + 1], d->ttl, d->ipid, d->ipflags & 0x4000 ? "DF" : "none", pn, d->proto, d->iplen);
        }
        td_ip4(x, d, op, o);
        buf_adds(o, "\n");
        return;
    }
    if (d->ip6) {
        if (!op->e)
            buf_adds(o, "IP6 ");
        if (op->v)
            buf_printf(o, "(hlim %d, next-header %s (%d) payload length: %d) ", d->hlim,
                       d->proto == 58 ? "ICMPv6" : d->proto == P_UDP ? "UDP" : d->proto == 89 ? "OSPF" : "unknown",
                       d->proto, d->l4len);
        td_ip6(d, op, o);
        buf_adds(o, "\n");
        return;
    }
    if (d->stp) {
        const uint8_t *p = d->b + d->stp;
        int ver = p[2], fl = p[4];
        char bm[24];
        mac_s(p + 19, bm);
        buf_printf(o, "STP %s, %s, Flags [", ver >= 2 ? "802.1w" : "802.1d", ver >= 2 ? "Rapid STP" : "Config");
        int first = 1;
        static const struct { int bit; const char *n; } F[] = { { 1, "Topology change" }, { 2, "Proposal" },
            { 0x10, "Learn" }, { 0x20, "Forward" }, { 0x40, "Agreement" }, { 0x80, "Topology change ACK" } };
        for (size_t k = 0; k < sizeof F / sizeof F[0]; k++)
            if (fl & F[k].bit && (ver >= 2 || F[k].bit == 1 || F[k].bit == 0x80)) {
                buf_printf(o, "%s%s", first ? "" : ", ", F[k].n);
                first = 0;
            }
        if (first)
            buf_adds(o, "none");
        buf_printf(o, "], bridge-id %04x.%s.%04x, length %d\n", get16(p + 17), bm, get16(p + 25), ver >= 2 ? 36 : 35);
        return;
    }
    if (d->cdp) {
        const uint8_t *p = d->b + d->cdp;
        int left = f->len - d->cdp;
        char id[64] = "";
        for (int at = 4; at + 4 <= left;) {
            int ty = (int)get16(p + at), ln = (int)get16(p + at + 2);
            if (ln < 4 || at + ln > left)
                break;
            if (ty == 1)
                snprintf(id, sizeof id, "%.*s", ln - 4 < 63 ? ln - 4 : 63, (const char *)p + at + 4);
            at += ln;
        }
        buf_printf(o, "CDPv%d, ttl: %ds, Device-ID '%s', length %d\n", p[0], p[1], id, left);
        return;
    }
    if (d->lldp) {
        const uint8_t *p = d->b + d->lldp;
        int left = f->len - d->lldp;
        char nm[64] = "";
        for (int at = 0; at + 2 <= left;) {
            int ty = p[at] >> 1, ln = (p[at] & 1) << 8 | p[at + 1];
            if (!ty || at + 2 + ln > left)
                break;
            if (ty == 5)
                snprintf(nm, sizeof nm, "%.*s", ln < 63 ? ln : 63, (const char *)p + at + 2);
            at += 2 + ln;
        }
        buf_printf(o, "LLDP, length %d: %s\n", left, nm);
        return;
    }
    if (d->llc)
        buf_printf(o, "LLC, dsap 0x%02x, ssap 0x%02x, length %d\n", d->b[d->l3], d->b[d->l3 + 1], f->len - 14);
    else
        buf_printf(o, "ethertype Unknown (0x%04x), length %d\n", d->etype, f->len);
}

/* --- pcap bytes, both ways --- */

static void pcap_bytes(Capture *c, int upto, Buf *o)
{
    static const uint8_t h[24] = { 0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                   0xff, 0xff, 0, 0, 1, 0, 0, 0 };
    buf_add(o, (const char *)h, 24);
    for (int i = 0; i < c->n && i < upto; i++) {
        double t = c->t0 + c->f[i].t;
        uint32_t sec = (uint32_t)t, usec = (uint32_t)((t - sec) * 1e6);
        uint32_t r[4] = { sec, usec, (uint32_t)c->f[i].len, (uint32_t)c->f[i].len };
        uint8_t rb[16];
        for (int k = 0; k < 4; k++)
            for (int j = 0; j < 4; j++)
                rb[k * 4 + j] = (uint8_t)(r[k] >> (8 * j));
        buf_add(o, (const char *)rb, 16);
        buf_add(o, (const char *)c->f[i].b, (size_t)c->f[i].len);
    }
}

static int unb64(const char *in, Buf *o)
{
    int v = 0, bits = 0;
    for (; *in; in++) {
        int c = (unsigned char)*in, k;
        if (c >= 'A' && c <= 'Z')
            k = c - 'A';
        else if (c >= 'a' && c <= 'z')
            k = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            k = c - '0' + 52;
        else if (c == '+')
            k = 62;
        else if (c == '/')
            k = 63;
        else if (c == '=' || c == '\n' || c == '\r')
            continue;
        else
            return -1;
        v = v << 6 | k;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            char ch = (char)(v >> bits & 255);
            buf_add(o, &ch, 1);
        }
    }
    return 0;
}

/* a pcap file's frames into c (not a running capture: port -1); 0, or -1 when it isn't one */
static int pcap_load(const uint8_t *p, size_t n, Capture *c)
{
    memset(c, 0, sizeof *c);
    c->port = -1;
    if (n < 24)
        return -1;
    int le;
    if (p[0] == 0xd4 && p[1] == 0xc3 && p[2] == 0xb2 && p[3] == 0xa1)
        le = 1;
    else if (p[0] == 0xa1 && p[1] == 0xb2 && p[2] == 0xc3 && p[3] == 0xd4)
        le = 0;
    else
        return -1;
#define RD32(q) (le ? (uint32_t)(q)[0] | (uint32_t)(q)[1] << 8 | (uint32_t)(q)[2] << 16 | (uint32_t)(q)[3] << 24 : get32(q))
    double first = -1;
    for (size_t at = 24; at + 16 <= n;) {
        uint32_t sec = RD32(p + at), usec = RD32(p + at + 4), cl = RD32(p + at + 8);
        if (at + 16 + cl > n || cl > 65535)
            break;
        double t = sec + usec / 1e6;
        if (first < 0)
            first = t, c->t0 = t;
        if (c->n == c->cap) {
            c->cap = c->cap ? c->cap * 2 : 64;
            c->f = xrealloc(c->f, (size_t)c->cap * sizeof *c->f);
        }
        uint8_t *b = xmalloc(cl ? cl : 1);
        memcpy(b, p + at + 16, cl);
        c->f[c->n++] = (Frame){ t - first, (int)cl, 0, b };
        at += 16 + cl;
    }
#undef RD32
    return 0;
}

static void job_write(Job *j, int upto)
{
    Device *d = &LAB.devs[j->dev];
    Buf raw = { 0 }, enc = { 0 };
    pcap_bytes(j->c, upto, &raw);
    b64((const uint8_t *)raw.s, raw.len, &enc);
    file_put(d, j->o.wfile, enc.s ? enc.s : "");
    buf_free(&raw);
    buf_free(&enc);
}

/* the lines a live capture has that it hasn't printed; at most its -c */
static void job_lines(Job *j, Buf *o)
{
    Capture *c = j->c;
    settle(c);
    int upto = j->o.count && c->n > j->o.count ? j->o.count : c->n;
    if (j->o.wfile[0]) {
        j->shown = upto;
        return;
    }
    for (; j->shown < upto; j->shown++) {
        if (j->o.tshark) {
            Dec d;
            decode(&d, c->f[j->shown].b, c->f[j->shown].len);
            Buf inf = { 0 };
            const char *pr;
            info(j->x, &d, j->shown + 1, &inf, &pr);
            if (!match(&d, j->o.dfilter)) {
                buf_free(&inf);
                continue;
            }
            char s[48], t[48];
            if (d.ip) {
                ip_str(d.src, s);
                ip_str(d.dst, t);
            } else if (d.ip6) {
                ip6_str(d.src6, s, 0);
                ip6_str(d.dst6, t, 0);
            } else if (d.dmac) {
                mac_s(d.smac, s);
                if (is_bcast(d.dmac))
                    snprintf(t, sizeof t, "Broadcast");
                else
                    mac_s(d.dmac, t);
            } else
                s[0] = t[0] = '\0';
            buf_printf(o, "%5d %10.6f %15s → %-15s %-7s %4d %s\n", j->shown + 1, c->f[j->shown].t, s, t, pr,
                       c->f[j->shown].len, inf.s ? inf.s : "");
            buf_free(&inf);
        } else
            td_line(j->x, &c->f[j->shown], c->t0 + c->f[j->shown].t, &j->o, o);
    }
}

static void job_end(Job *j, Buf *o, int notify, const char *how)
{
    Capture *c = j->c;
    job_lines(j, o);
    stop_cap(c);
    int got = j->o.count && c->n > j->o.count ? j->o.count : c->n;
    if (j->o.wfile[0])
        job_write(j, got);
    if (j->o.tshark)
        buf_printf(o, "%d packet%s captured\n", got, got == 1 ? "" : "s");
    else
        buf_printf(o, "%d packet%s captured\n%d packet%s received by filter\n0 packets dropped by kernel\n", got,
                   got == 1 ? "" : "s", c->n, c->n == 1 ? "" : "s");
    if (notify)
        buf_printf(o, "[%d]+  %-24s%s\n", j->no, how, j->cmd);
    cap_free(c);
    free(j->x);
    memset(j, 0, sizeof *j);
}

void cap_session_gone(Session *s)
{
    for (int k = 0; k < NJOB; k++)
        if (J[k].used && J[k].s == s) {
            Buf o = { 0 };
            job_end(&J[k], &o, 0, "");
            buf_free(&o);
        }
}

/* after each command: what the background captures have to say */
void cap_pc_flush(Session *s)
{
    for (int k = 0; k < NJOB; k++) {
        Job *j = &J[k];
        if (!j->used || j->s != s || j->dev != dev_index(s->dev))
            continue;
        Buf o = { 0 };
        job_lines(j, &o);
        if (j->o.count && j->c->n >= j->o.count)
            job_end(j, &o, 1, "Done");
        if (o.s)
            out(s, o.s);
        buf_free(&o);
    }
}

/* a file on the PC: its frames, or -1 and the error said */
static int pc_pcap(Session *s, const char *prog, const char *name, Capture *c)
{
    Device *d = s->dev;
    int k = file_find(d, name);
    if (k < 0) {
        if (!strcmp(prog, "tshark"))
            outf(s, "tshark: The file \"%s\" doesn't exist.\n", name);
        else
            outf(s, "tcpdump: %s: No such file or directory\n", name);
        return -1;
    }
    Buf raw = { 0 };
    if (unb64(d->files[k].data ? d->files[k].data : "", &raw) < 0 ||
        pcap_load((const uint8_t *)(raw.s ? raw.s : ""), raw.len, c) < 0) {
        buf_free(&raw);
        if (!strcmp(prog, "tshark"))
            outf(s, "tshark: The file \"%s\" isn't a capture file in a format TShark understands.\n", name);
        else
            outf(s, "tcpdump: %s: unknown file format\n", name);
        return -1;
    }
    buf_free(&raw);
    return 0;
}

static int job_no(Session *s)
{
    int no = 1;
    for (int k = 0; k < NJOB; k++)
        if (J[k].used && J[k].s == s && J[k].no >= no)
            no = J[k].no + 1;
    return no;
}

static Job *job_find(Session *s, const char *spec)
{
    Job *last = NULL;
    for (int k = 0; k < NJOB; k++)
        if (J[k].used && J[k].s == s && (!last || J[k].no > last->no))
            last = &J[k];
    if (!spec || !strcmp(spec, "%%") || !strcmp(spec, "%+") || !strcmp(spec, "%"))
        return last;
    int no = atoi(spec + (*spec == '%'));
    for (int k = 0; k < NJOB; k++)
        if (J[k].used && J[k].s == s && (*spec == '%' ? J[k].no == no : J[k].pid == no))
            return &J[k];
    return NULL;
}

/* tcpdump or tshark: start a capture on the PC (background with &, or ten seconds in the foreground) */
static void pc_live(Session *s, const TdOpt *op, const char *filter, const char *dfilter, int bg, const char *cmdline)
{
    Device *d = s->dev;
    int mac = d->os == OS_MAC;
    const char *ifn = op->ifn[0] ? op->ifn : mac ? "en0" : "eth0";
    if (strcmp(ifn, mac ? "en0" : "eth0") && strcmp(ifn, "any")) {
        if (op->tshark)
            outf(s, "Capturing on '%s'\ntshark: The capture session could not be initiated on interface '%s' "
                    "(No such device exists).\n", ifn, ifn);
        else
            outf(s, "tcpdump: %s: No such device exists\n(SIOCGIFHWADDR: No such device)\n", ifn);
        return;
    }
    char why[160];
    bpf_check(filter, why, sizeof why);
    if (why[0]) {
        if (op->tshark)
            outf(s, "tshark: Invalid capture filter \"%s\" for interface '%s'.\n\nThat string isn't a valid capture "
                    "filter (%s).\n", filter, ifn, why);
        else
            outf(s, "tcpdump: can't parse filter expression: %s\n", why);
        return;
    }
    Job *j = NULL;
    for (int k = 0; k < NJOB && !j; k++)
        if (!J[k].used)
            j = &J[k];
    Capture *c = slot();
    if (!j || !c) {
        outf(s, "%s: can't open more captures here: stop one first (jobs, kill %%1)\n", op->tshark ? "tshark" : "tcpdump");
        return;
    }
    memset(c, 0, sizeof *c);
    c->used = 1;
    c->job = 1;
    c->dev = dev_index(d);
    c->port = 0;
    c->dirs = 3;
    snprintf(c->name, sizeof c->name, "%.20s %.15s", d->name, ifn);
    snprintf(c->bpf, sizeof c->bpf, "%s", filter);
    start(c);
    memset(j, 0, sizeof *j);
    j->used = 1;
    j->s = s;
    j->dev = dev_index(d);
    j->c = c;
    j->o = *op;
    j->x = xcalloc(1, sizeof *j->x);
    j->no = job_no(s);
    j->pid = next_pid;
    next_pid += 7;
    snprintf(j->cmd, sizeof j->cmd, "%s", cmdline);
    snprintf(j->o.dfilter, sizeof j->o.dfilter, "%s", dfilter);
    if (op->wfile[0])
        job_write(j, 0);    /* the file is there from the start, its header only until the buffer is written */
    Buf o = { 0 };
    if (bg)
        buf_printf(&o, "[%d] %d\n", j->no, j->pid);
    if (op->tshark)
        buf_printf(&o, "Capturing on '%s'\n", ifn);
    else {
        if (!op->v && !op->wfile[0])
            buf_adds(&o, "tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\n");
        if (!strcmp(ifn, "any"))
            buf_adds(&o, "listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes\n");
        else
            buf_printf(&o, "listening on %s, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n", ifn);
    }
    if (!bg) {
        /* nothing else can happen while it holds the terminal: the lab's own traffic for ten seconds (or until
         * -c), then Ctrl-C */
        for (int t = 0; t < 10 && !(op->count && c->n >= op->count); t++)
            cap_tick(1);
        settle(c);
        job_lines(j, &o);
        if (!(op->count && c->n >= op->count))
            buf_adds(&o, "^C\n");
        job_end(j, &o, 0, "");
    }
    out(s, o.s ? o.s : "");
    buf_free(&o);
}

static void unquote(char *f)
{
    char *w = f;
    for (const char *r = f; *r; r++)
        if (*r != '"' && *r != '\'')
            *w++ = *r;
    *w = '\0';
}

/* tcpdump [-i IF] [-n|-nn] [-c N] [-w FILE] [-r FILE] [-v] [-e] [-D] [filter] [&] */
void cap_pc_tcpdump(Session *s, char **t, int n, int sudo, int tshark)
{
    Device *d = s->dev;
    int mac = d->os == OS_MAC;
    const char *prog = tshark ? "tshark" : "tcpdump";
    TdOpt op;
    memset(&op, 0, sizeof op);
    op.tshark = tshark;
    int bg = 0, list = 0, detail = 0, nf = 0;
    char filter[256] = "", dfilter[256] = "", cmdline[200];
    char *fw[32];
    /* the line as typed, for jobs */
    Buf cl = { 0 };
    if (sudo)
        buf_adds(&cl, "sudo ");
    for (int i = 0; i < n; i++) {
        size_t l = strlen(t[i]);
        if (i == n - 1 && l && t[i][l - 1] == '&') {
            bg = 1;
            if (l == 1)
                break;
            buf_printf(&cl, "%s%.*s", i ? " " : "", (int)l - 1, t[i]);
            continue;
        }
        buf_printf(&cl, "%s%s", i ? " " : "", t[i]);
    }
    snprintf(cmdline, sizeof cmdline, "%s", cl.s ? cl.s : prog);
    buf_free(&cl);
    for (int i = 1; i < n; i++) {
        char *a = t[i];
        size_t l = strlen(a);
        if (i == n - 1 && l && a[l - 1] == '&') {
            a[l - 1] = '\0';
            if (!a[0])
                break;
        }
        if (a[0] == '-' && a[1] && strcmp(a, "-")) {
            if (tshark && (!strcmp(a, "-Y") || !strcmp(a, "-R")) && i + 1 < n) {
                snprintf(dfilter, sizeof dfilter, "%s", t[++i]);
                /* -Y "dns and ip.addr == x": the words up to the next option */
                while (i + 1 < n && t[i + 1][0] != '-' && strcmp(t[i + 1], "&")) {
                    size_t dl = strlen(dfilter);
                    snprintf(dfilter + dl, sizeof dfilter - dl, " %s", t[++i]);
                }
                continue;
            }
            if (tshark && !strcmp(a, "-f") && i + 1 < n) {
                snprintf(filter, sizeof filter, "%s", t[++i]);
                while (i + 1 < n && t[i + 1][0] != '-' && strcmp(t[i + 1], "&")) {
                    size_t dl = strlen(filter);
                    snprintf(filter + dl, sizeof filter - dl, " %s", t[++i]);
                }
                continue;
            }
            if (!strcmp(a, "--list-interfaces")) {
                list = 1;
                continue;
            }
            for (int k = 1; a[k]; k++) {
                char ch = a[k];
                if (strchr("icwrs", ch)) {
                    const char *val = a[k + 1] ? a + k + 1 : i + 1 < n ? t[++i] : NULL;
                    if (!val) {
                        outf(s, "%s: option requires an argument -- '%c'\n", prog, ch);
                        return;
                    }
                    size_t vl = strlen(val);
                    char vb[64];
                    snprintf(vb, sizeof vb, "%.*s", (int)(vl && val[vl - 1] == '&' ? vl - 1 : vl), val);
                    if (vl && val[vl - 1] == '&')
                        bg = 1;
                    if (ch == 'i')
                        snprintf(op.ifn, sizeof op.ifn, "%.15s", vb);
                    else if (ch == 'c')
                        op.count = atoi(vb);
                    else if (ch == 'w')
                        snprintf(op.wfile, sizeof op.wfile, "%s", vb);
                    else if (ch == 'r')
                        snprintf(op.rfile, sizeof op.rfile, "%s", vb);
                    break;
                }
                if (ch == 'n')
                    op.nn += tshark ? 2 : 1;
                else if (ch == 'v' || ch == 'V')
                    op.v = 1, detail = tshark && ch == 'V';
                else if (ch == 'e')
                    op.e = 1;
                else if (ch == 'x' || ch == 'X')
                    op.x = 1;
                else if (ch == 'D')
                    list = 1;
                else if (strchr("lqSAtp", ch))
                    ;
                else {
                    if (tshark)
                        outf(s, "tshark: invalid option -- '%c'\nSee 'tshark -h' for usage.\n", ch);
                    else
                        outf(s, "tcpdump: invalid option -- '%c'\nUsage: tcpdump [-AbdDefhHIJKlLnNOpqStuUvxX#] [ -B size ] "
                                "[ -c count ] [--count]\n\t\t[ -i interface ] [ -r file ] [ -w file ] [ expression ]\n", ch);
                    return;
                }
            }
            continue;
        }
        if (nf < 32)
            fw[nf++] = a;
    }
    op.nn = op.nn >= 2;     /* tcpdump: -n names no hosts, -nn no ports either; the lab has no reverse DNS */
    for (int i = 0; i < nf; i++) {
        char *w = fw[i];
        size_t fl = strlen(filter);
        char clean[128];
        size_t cw = 0;
        for (const char *p = w; *p && cw + 1 < sizeof clean; p++)
            if (*p != '"' && *p != '\'')
                clean[cw++] = *p;
        clean[cw] = '\0';
        if (!cw)
            continue;
        if (tshark && !op.rfile[0])
            snprintf(filter + fl, sizeof filter - fl, "%s%s", fl ? " " : "", clean);
        else if (tshark)
            snprintf(dfilter + strlen(dfilter), sizeof dfilter - strlen(dfilter), "%s%s", dfilter[0] ? " " : "", clean);
        else
            snprintf(filter + fl, sizeof filter - fl, "%s%s", fl ? " " : "", clean);
    }
    /* quotes around -Y and -f values */
    unquote(dfilter);
    unquote(filter);
    if (list) {
        if (!sudo && !tshark && !mac) {
            outf(s, "tcpdump: no suitable device found\n");
            return;
        }
        if (mac)
            out(s, "1.en0 [Up, Running, Connected]\n2.lo0 [Up, Running, Loopback]\n3.any (Pseudo-device that "
                   "captures on all interfaces) [Up, Running]\n");
        else
            out(s, tshark ? "1. eth0\n2. any\n3. lo (Loopback)\n"
                          : "1.eth0 [Up, Running, Connected]\n2.any (Pseudo-device that captures on all interfaces) "
                            "[Up, Running]\n3.lo [Up, Running, Loopback]\n");
        return;
    }
    if (op.rfile[0]) {      /* reading a file: anyone can */
        Capture c;
        if (pc_pcap(s, prog, op.rfile, &c) < 0)
            return;
        Buf o = { 0 };
        if (tshark) {
            if (c.n) {
                render(&c, detail ? V_DETAIL : op.x ? V_HEX : V_LINES, dfilter, op.count, &o);
                if (o.s && !strcmp(o.s, "(no frames match the filter)\n"))
                    buf_free(&o);
            }
        } else {
            char why[160];
            bpf_check(filter, why, sizeof why);
            if (why[0]) {
                outf(s, "tcpdump: can't parse filter expression: %s\n", why);
                cap_free(&c);
                return;
            }
            buf_printf(&o, "reading from file %s, link-type EN10MB (Ethernet), snapshot length 65535\n", op.rfile);
            if (op.wfile[0] && strchr(op.wfile, '/')) {
                outf(s, "tcpdump: %s: netsim keeps a PC's files in its home folder: name it without a /\n", op.wfile);
                buf_free(&o);
                cap_free(&c);
                return;
            }
            Ctx *x = xcalloc(1, sizeof *x);
            Capture kept;           /* -r with -w: the frames the filter keeps, into a new file */
            memset(&kept, 0, sizeof kept);
            kept.t0 = c.t0;
            int shown = 0;
            for (int i = 0; i < c.n && (!op.count || shown < op.count); i++) {
                if (filter[0] && !bpf_keeps(filter, c.f[i].b, c.f[i].len))
                    continue;
                if (op.wfile[0]) {
                    if (kept.n == kept.cap) {
                        kept.cap = kept.cap ? kept.cap * 2 : 64;
                        kept.f = xrealloc(kept.f, (size_t)kept.cap * sizeof *kept.f);
                    }
                    Frame fr = c.f[i];
                    fr.b = xmalloc((size_t)fr.len);
                    memcpy(fr.b, c.f[i].b, (size_t)fr.len);
                    kept.f[kept.n++] = fr;
                } else
                    td_line(x, &c.f[i], c.t0 + c.f[i].t, &op, &o);
                shown++;
            }
            free(x);
            if (op.wfile[0]) {
                Buf raw = { 0 }, enc = { 0 };
                pcap_bytes(&kept, kept.n, &raw);
                b64((const uint8_t *)raw.s, raw.len, &enc);
                if (file_put(s->dev, op.wfile, enc.s ? enc.s : "") < 0)
                    buf_printf(&o, "tcpdump: %s: No space left on device\n", op.wfile);
                buf_free(&raw);
                buf_free(&enc);
                cap_free(&kept);
            }
        }
        out(s, o.s ? o.s : "");
        buf_free(&o);
        cap_free(&c);
        return;
    }
    if (!sudo) {
        const char *ifn = op.ifn[0] ? op.ifn : mac ? "en0" : "eth0";
        if (tshark)
            outf(s, "Capturing on '%s'\ntshark: Couldn't run dumpcap in child process: Permission denied\n"
                    "(You may need to run it with sudo, or add yourself to the wireshark group.)\n", ifn);
        else if (mac)
            outf(s, "tcpdump: %s: You don't have permission to capture on that device\n((cannot open BPF device) "
                    "/dev/bpf0: Permission denied)\n", ifn);
        else
            outf(s, "tcpdump: %s: You don't have permission to perform this capture on that device\n"
                    "(socket: Operation not permitted)\n", ifn);
        return;
    }
    if (op.wfile[0] && strchr(op.wfile, '/')) {
        outf(s, "%s: %s: netsim keeps a PC's files in its home folder: name it without a / (ls lists them)\n", prog,
             op.wfile);
        return;
    }
    pc_live(s, &op, filter, dfilter, bg, cmdline);
}

/* jobs, kill, fg, pkill, killall: 1 if it was one of them */
int cap_pc_jobs(Session *s, char **t, int n, int sudo)
{
    const char *c = t[0];
    if (!strcmp(c, "jobs")) {
        Job *last = job_find(s, NULL);
        for (int no = 1; no < 64; no++)
            for (int k = 0; k < NJOB; k++)
                if (J[k].used && J[k].s == s && J[k].no == no) {
                    if (n > 1 && !strcmp(t[1], "-l"))
                        outf(s, "[%d]%c %5d Running                 %s &\n", no, &J[k] == last ? '+' : '-', J[k].pid,
                             J[k].cmd);
                    else
                        outf(s, "[%d]%c  Running                 %s &\n", no, &J[k] == last ? '+' : '-', J[k].cmd);
                }
        return 1;
    }
    if (!strcmp(c, "fg")) {
        Job *j = job_find(s, n > 1 ? t[1] : NULL);
        if (!j) {
            outf(s, "bash: fg: %s: no such job\n", n > 1 ? t[1] : "current");
            return 1;
        }
        Buf o = { 0 };
        buf_printf(&o, "%s\n", j->cmd);
        for (int k = 0; k < 10 && !(j->o.count && j->c->n >= j->o.count); k++)
            cap_tick(1);
        job_lines(j, &o);
        if (!(j->o.count && j->c->n >= j->o.count))
            buf_adds(&o, "^C\n");
        job_end(j, &o, 0, "");
        out(s, o.s ? o.s : "");
        buf_free(&o);
        return 1;
    }
    if (!strcmp(c, "kill")) {
        int any = 0;
        for (int i = 1; i < n; i++) {
            if (t[i][0] == '-')
                continue;           /* -9, -TERM, -s: they all end it */
            any = 1;
            if (t[i][0] == '%' && sudo) {
                outf(s, "kill: cannot find process \"%s\"\n", t[i]);    /* sudo's kill isn't the shell's */
                continue;
            }
            Job *j = job_find(s, t[i]);
            if (!j) {
                if (t[i][0] == '%')
                    outf(s, "bash: kill: %s: no such job\n", t[i]);
                else
                    outf(s, sudo ? "kill: (%s): No such process\n" : "bash: kill: (%s) - No such process\n", t[i]);
                continue;
            }
            Buf o = { 0 };
            job_end(j, &o, 1, "Done");
            out(s, o.s ? o.s : "");
            buf_free(&o);
        }
        if (!any)
            out(s, "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n");
        return 1;
    }
    if (!strcmp(c, "pkill") || !strcmp(c, "killall")) {
        const char *name = n > 1 ? t[n - 1] : "";
        int found = 0;
        for (int k = 0; k < NJOB; k++) {
            Job *j = &J[k];
            if (!j->used || j->dev != dev_index(s->dev) || strcmp(name, j->o.tshark ? "tshark" : "tcpdump"))
                continue;
            found = 1;
            if (!sudo) {
                if (!strcmp(c, "pkill"))
                    outf(s, "pkill: killing pid %d failed: Operation not permitted\n", j->pid + 1);
                else
                    outf(s, "%s(%d): Operation not permitted\n", name, j->pid + 1);
                continue;
            }
            Buf o = { 0 };
            job_end(j, &o, j->s == s, "Done");
            if (j == NULL || o.s)
                out(s, o.s ? o.s : "");
            buf_free(&o);
        }
        if (!found && !strcmp(c, "killall"))
            outf(s, "%s: no process found\n", name);
        return 1;
    }
    return 0;
}

/* netsim capture save DEST PC:FILE: the PC's file on your machine (what scp would fetch) */
int cap_save_pc_file(const char *dest, const char *spec, char *err, size_t en)
{
    char dn[64];
    const char *colon = strchr(spec, ':');
    snprintf(dn, sizeof dn, "%.*s", (int)(colon - spec), spec);
    Device *d = dev_find(dn);
    if (!d) {
        snprintf(err, en, "no device %s", dn);
        return -1;
    }
    int k = file_find(d, colon + 1);
    if (k < 0) {
        snprintf(err, en, "%s has no file %s (ls on it lists its files)", d->name, colon + 1);
        return -1;
    }
    Buf raw = { 0 };
    if (unb64(d->files[k].data ? d->files[k].data : "", &raw) < 0 || raw.len < 4) {
        buf_free(&raw);
        snprintf(err, en, "%s's %s isn't a capture", d->name, colon + 1);
        return -1;
    }
    FILE *f = fopen(dest, "wb");
    if (!f || fwrite(raw.s, 1, raw.len, f) != raw.len) {
        snprintf(err, en, "%s: %s", dest, strerror(errno));
        if (f)
            fclose(f);
        buf_free(&raw);
        return -1;
    }
    fclose(f);
    buf_free(&raw);
    return 0;
}
