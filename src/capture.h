/*
 * Packet captures: where frames are recorded (a device's port, in or out),
 * the bytes each packet is made of, and how a capture is shown (Wireshark's
 * one-line and detailed text, a hex dump) or saved (pcap).
 */
#ifndef CAPTURE_H
#define CAPTURE_H

#include "netsim.h"

typedef struct {
    int dev, port;          /* a physical port */
    int out;                /* 1: leaving by it, 0: arriving */
    int tag;                /* the 802.1Q VLAN on that wire (0: untagged) */
} CapPt;


/* what the packets about to be sent carry (the sender sets it, then clears it) */
typedef struct {
    int echo_os;            /* the pinger: OS_* for a PC, -1 for IOS (the echo's data) */
    int echo_seq;
    int icmp_code;          /* an ICMP error's code */
    Packet inner;           /* ...and the packet it is about */
    int inner_ttl;
    const uint8_t *req, *rep;   /* UDP: the request's and the answer's payloads */
    int req_len, rep_len;
    int tcp_flags;          /* the next TCP segment's flags, numbers and data */
    uint32_t tcp_seq, tcp_ack;
    const uint8_t *tcp_data;
    int tcp_len;
} CapCtx;

/* an IPv6 packet about to be sent: what it carries */
typedef struct {
    uint8_t src[16];
    int type, code;         /* ICMPv6 type and code; type 0: a UDP probe (traceroute) */
    int id, seq, os;        /* an echo's identifier, sequence and sender's system (its data) */
    int sport, dport;
    uint8_t isrc[16], idst[16];     /* an error's quoted packet */
    int itype, isport, idport, ihl;
} Cap6;
extern Cap6 cap6;

enum { TH_FIN = 1, TH_SYN = 2, TH_RST = 4, TH_PSH = 8, TH_ACK = 16 };

extern CapCtx capx;
extern int cap_hold;        /* >0: a check, not traffic: nothing is recorded */

int cap_on(void);
int cap_new_id(void);
void cap_tick(double sec);  /* let time pass on the captures' clock */      /* a packet starts out: its IPv4 identification */
void cap_reset(void);       /* a new lab: no captures */
void cap_record(const CapPt *pts, int n, const uint8_t *frame, int len);
void cap_payload_clear(void);

/* frames, as bytes: each returns the length */
int cap_ip_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, const Packet *p, int ttl);
int cap_arp_frame(uint8_t *b, int op, const uint8_t *smac, uint32_t sip, const uint8_t *tmac, uint32_t tip);
int cap_ip6_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, const uint8_t src[16], const uint8_t dst[16],
                  int hlim, int nh, const uint8_t *pl, int plen, int tclass);
int cap_v6_packet(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, const uint8_t dst[16], int hlim);  /* from cap6 */
int cap_udp_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, uint32_t src, uint32_t dst, int ttl,
                  int sport, int dport, const uint8_t *data, int len);

/* payloads the senders hand over */
int cap_dhcp_msg(uint8_t *b, int type, uint32_t xid, const uint8_t *chaddr, uint32_t ciaddr, uint32_t yiaddr,
                 uint32_t giaddr, uint32_t server, uint32_t mask, uint32_t gw, uint32_t dns, uint32_t want);
void cap_dns_payload(const char *name, int type, const char *ans, int nx);   /* into capx.req/rep */
int cap_dns_last_id(void);      /* the last query's ID on the wire (dig shows it) */

/* the host's `netsim capture ...` and IOS's monitor capture */
void cap_host(const char *args, Buf *out);
int c_moncap(Session *s, char **v, int n, int neg);
int sh_moncap(Session *s, char **v, int n, int neg);
int c_moncap_no(Session *s, char **v, int n, int neg);

/* periodic.c: the frames the protocols' timers send that cross a port, in a window of time */
typedef void (*CapEmit)(void *ctx, double t, const CapPt *pt, const uint8_t *fr, int len);
void cap_periodic(int dev, int port, double from, double to, CapEmit emit, void *ctx);

/* net.c: sending what a capture should see */
int net_flood_pts(Device *d, int i, int ra, CapPt *pts, int max);
extern TcpConn net_last_conn;
extern int net_echo_seq;        /* the next echo's sequence number, when the pinger counts (0: netsim does) */
void net_tcp_send(TcpConn *c, int from_server, int flags, const void *data, int len);
void net_tcp_close(TcpConn *c);
int net_udp_exchange(Device *src, uint32_t dst, int sport, int dport, const uint8_t *req, int rlen,
                     const uint8_t *rep, int plen);
void net_cap_l2(Device *d, int i, Device *to, int ti, int toward_d, const uint8_t *frame, int len);
const uint8_t *if_mac(const Device *d, int i);


/* tcpdump and tshark on a Linux or macOS PC (pc_unix.c calls these) */
void cap_pc_tcpdump(Session *s, char **t, int n, int sudo, int tshark);
int cap_pc_jobs(Session *s, char **t, int n, int sudo);    /* jobs, kill, fg, pkill, killall: 1 if one */
void cap_pc_flush(Session *s);          /* after a command: the background captures' new lines */
void cap_session_gone(Session *s);      /* its shell is gone: so are its jobs */
int cap_save_pc_file(const char *dest, const char *spec, char *err, size_t en);    /* spec: PC:FILE */

#endif
