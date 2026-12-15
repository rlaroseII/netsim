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
int cap_udp_frame(uint8_t *b, const uint8_t *dmac, const uint8_t *smac, uint32_t src, uint32_t dst, int ttl,
                  int sport, int dport, const uint8_t *data, int len);

/* payloads the senders hand over */
int cap_dhcp_msg(uint8_t *b, int type, uint32_t xid, const uint8_t *chaddr, uint32_t ciaddr, uint32_t yiaddr,
                 uint32_t giaddr, uint32_t server, uint32_t mask, uint32_t gw, uint32_t dns, uint32_t want);
void cap_dns_payload(const char *name, int type, const char *ans, int nx);   /* into capx.req/rep */

/* the host's `netsim capture ...` and IOS's monitor capture */
void cap_host(const char *args, Buf *out);
int c_moncap(Session *s, char **v, int n, int neg);
int sh_moncap(Session *s, char **v, int n, int neg);
int c_moncap_no(Session *s, char **v, int n, int neg);

/* net.c: sending what a capture should see */
extern TcpConn net_last_conn;
extern int net_echo_seq;        /* the next echo's sequence number, when the pinger counts (0: netsim does) */
void net_tcp_send(TcpConn *c, int from_server, int flags, const void *data, int len);
void net_tcp_close(TcpConn *c);
int net_udp_exchange(Device *src, uint32_t dst, int sport, int dport, const uint8_t *req, int rlen,
                     const uint8_t *rep, int plen);
void net_cap_l2(Device *d, int i, Device *to, int ti, int toward_d, const uint8_t *frame, int len);
const uint8_t *if_mac(const Device *d, int i);

#endif
