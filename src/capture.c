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
    double t0, last;        /* t0: wall clock at start */
    long serial;            /* the order captures were started */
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

void cap_reset(void)
{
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
            int tag = pts[p].tag;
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
            if (c->n == c->cap) {
                c->cap = c->cap ? c->cap * 2 : 64;
                c->f = xrealloc(c->f, (size_t)c->cap * sizeof *c->f);
            }
            double t = now - c->t0;
            if (c->n && t <= c->last)
                t = c->last + 0.000041;     /* the next hop, a moment later */
            c->last = t;
            c->f[c->n++] = (Frame){ t, total, pts[p].out, b };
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

/* the Info column */
static void info(Ctx *x, const Dec *d, int no, Buf *o, const char **proto)
{
    char a[16], b[16], m[24];
    *proto = "Ethernet";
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
    buf_printf(o, "Ethernet II, Src: %s, Dst: %s\n    Destination: %s%s\n    Source: %s\n", b,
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
    buf_printf(o, "    Type: %s (0x%04x)\n", d->etype == 0x0806 ? "ARP" : d->etype == 0x0800 ? "IPv4" : "Unknown",
               d->etype);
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
    if (!strcmp(pr, "DNS"))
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
        else if (!strcmp(k, "eth.addr")) {
            char a1[24], a2[24];
            mac_s(d->dmac, a1);
            mac_s(d->smac, a2);
            r = !strcasecmp(a1, v) || !strcasecmp(a2, v);
        }
    } else {
        sscanf(t, "%39s", k);
        const char *pr = d->ip ? app(d) : "";
        if (!strcmp(k, "arp"))
            r = d->arp;
        else if (!strcmp(k, "ip"))
            r = d->ip;
        else if (!strcmp(k, "icmp"))
            r = d->ip && d->proto == P_ICMP;
        else if (!strcmp(k, "udp"))
            r = d->ip && d->proto == P_UDP;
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
                               "eth.addr", "not", "and", "or", NULL };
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

/* --- showing a capture ----------------------------------------------------------------------- */

static const char *cap_port_name(const Capture *c)
{
    if (c->port < 0 || c->dev >= LAB.ndev)
        return "-";
    return LAB.devs[c->dev].ifs[c->port].name;
}

enum { V_LINES, V_DETAIL, V_HEX, V_IOS_BRIEF };

static void render(const Capture *c, int view, const char *filter, int count, Buf *o)
{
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
        char s[24], t[24];
        if (d.ip) {
            ip_str(d.src, s);
            ip_str(d.dst, t);
        } else if (d.dmac) {
            mac_s(d.smac, s);
            if (is_bcast(d.dmac))
                snprintf(t, sizeof t, "Broadcast");
            else
                mac_s(d.dmac, t);
        } else
            s[0] = t[0] = '\0';
        if (view == V_IOS_BRIEF) {
            buf_printf(o, "%4d %5d %11.6f   %-16s ->  %-16s 0  BE   %s\n", i, c->f[i].len, c->f[i].t, s, t,
                       d.ip ? (d.proto == P_ICMP ? "ICMP" : d.proto == P_TCP ? "TCP" : "UDP") : pr);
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

static int save_pcap(const Capture *c, const char *path, char *err, size_t n)
{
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
        if (!c->used || c->ios)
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
    c->running = 1;
    c->serial = ++serial;
}

void cap_host(const char *args, Buf *o)
{
    char a[8][256];
    int n = 0;
    const char *p = args;
    char filter[256] = "";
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
            buf_adds(o, "ERR capture start DEVICE INTERFACE [in|out|both]\n");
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
        start(c);
        buf_printf(o, "OK capturing on %s %s (%s)\n", d->name, d->ifs[i].name, dirs == 3 ? "both ways" : dirs == 1 ? "in" : "out");
        return;
    }
    if (!strcmp(verb, "list")) {
        int any = 0;
        for (int k = 0; k < NCAP; k++) {
            Capture *c = &C[k];
            if (!c->used || c->port < 0)
                continue;
            any = 1;
            buf_printf(o, "%-20s %-22s %s, %d frames%s\n", c->ios ? c->name : c->name, cap_port_name(c),
                       c->running ? "running" : "stopped", c->n, c->ios ? " (monitor capture on the device)" : "");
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
                if (C[k].used && !C[k].ios && C[k].running) {
                    C[k].running = 0;
                    k2++;
                }
            buf_printf(o, "OK stopped %d capture%s\n", k2, k2 == 1 ? "" : "s");
            return;
        }
        if (!c) {
            buf_adds(o, "ERR no capture there\n");
            return;
        }
        c->running = 0;
        buf_printf(o, "OK stopped %s: %d frames\n", c->name, c->n);
        return;
    }
    if (!strcmp(verb, "clear")) {
        if (n == 1) {
            for (int k = 0; k < NCAP; k++)
                if (C[k].used && !C[k].ios)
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
                          "ssh, tls, syslog, vlan; ip.addr==, ip.src==, ip.dst==, tcp.port==, udp.port==, vlan.id==, "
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
    buf_adds(o, "ERR capture start DEV IF [in|out|both] | stop [DEV IF] | show [DEV IF] [-V] [-x] [-c N] [-Y FILTER] | "
                "save FILE.pcap [DEV IF] | list | clear [DEV IF]\n");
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
        c->running = 0;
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
        outf(s, "Status Information for Capture %s\n  Target Type:\n   Interface: %s, Direction: %s\n   Status : %s\n"
                "  Filter Details:\n   %s\n  Buffer Details:\n   Buffer Type: LINEAR (default)\n   Buffer Size (in MB): 10\n"
                "  Limit Details:\n   Number of Packets to capture: 0 (no limit)\n   Packets captured: %d\n", c->name,
             cap_port_name(c), c->dirs == 3 ? "BOTH" : c->dirs == 1 ? "IN" : "OUT", c->running ? "Active" : "Inactive",
             c->matched ? "Capture all packets" : "(no filter: monitor capture NAME match any)", c->n);
        return 0;
    }
    const char *how = n >= 6 ? v[5] : "";
    Buf o = { 0 };
    if (!strncasecmp(how, "brief", 2) || !how[0])
        render(c, how[0] ? V_IOS_BRIEF : V_LINES, NULL, 0, &o);
    else if (!strncasecmp(how, "detailed", 3))
        render(c, V_DETAIL, NULL, 0, &o);
    else
        render(c, V_HEX, NULL, 0, &o);
    out(s, o.s ? o.s : "");
    buf_free(&o);
    return 0;
}
