/*
 * netsim: Cisco IOS-style routers, switches and PCs, simulated, for
 * practising the CCNA. One daemon holds a lab (devices, links, configs);
 * consoles and checks talk to it over a Unix socket.
 */
#ifndef NETSIM_H
#define NETSIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

/* --- small helpers (util.c) --------------------------------------------------- */

typedef struct {
    char *s;
    size_t len, cap;
} Buf;

void buf_add(Buf *b, const char *s, size_t n);
void buf_adds(Buf *b, const char *s);
void buf_printf(Buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void buf_free(Buf *b);
char *buf_take(Buf *b);

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t k);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
char *read_file(const char *path);

int ip_parse(const char *s, uint32_t *out);
void ip_str(uint32_t ip, char *buf);            /* buf: 16 */
int mask_valid(uint32_t mask);
int mask_len(uint32_t mask);
uint32_t len_mask(int len);

/* --- IPv6 ------------------------------------------------------------------------ */

typedef struct {
    uint8_t net[16];
    int plen;
    uint8_t nh[16];
    int has_nh;
    int ifidx;              /* -1: none */
    int ad;
    int metric;             /* OSPFv3's cost */
    int inter;              /* OSPFv3: from another area (OI) */
} Route6;

typedef struct {
    uint8_t a[16];
    uint8_t mac[6];
    int ifidx;
    time_t when;
} Nd6;

/* --- the lab ------------------------------------------------------------------------ */

enum { DEV_ROUTER, DEV_SWITCH, DEV_PC };
enum { OS_WINDOWS, OS_LINUX, OS_MAC };   /* a PC's system: its commands and prompt */

enum { SW_ACCESS, SW_TRUNK, SW_DYN_AUTO, SW_DYN_DESIRABLE };

#define MAX_VLAN 4094
#define MAX_IF 40

typedef struct Device Device;

typedef struct {
    char name[32];          /* GigabitEthernet0/0, FastEthernet0/1, Vlan10, ... */
    char shortname[16];     /* Gi0/0, Fa0/1, Vl10 */
    int kind;               /* IF_PHYS, IF_SUB, IF_SVI, IF_LOOP, IF_NIC */
    int parent;             /* a subinterface's physical one, else -1 */
    int exists;             /* (subinterfaces, SVIs and loopbacks come and go) */
    int shutdown;
    char *description;
    uint32_t ip, mask;      /* 0: unassigned */
    int ip_set;             /* 0 unset, 1 manual, 2 NVRAM (the show ip int brief Method) */
    uint8_t mac[6];
    /* where a physical port is cabled: -1 if not */
    int peer_dev, peer_if;
    /* switchport (switches' physical ports) */
    int sw_mode;            /* SW_* (2960 default: dynamic auto) */
    int access_vlan;
    int native_vlan;
    unsigned char *allowed; /* MAX_VLAN + 1 bits as bytes: 1 allowed */
    int nonegotiate;
    /* a router subinterface's 802.1Q VLAN, and whether it is the native one */
    int encap_vlan, encap_native;
    /* speed and duplex as typed (shown in the config) */
    char speed[8], duplex[8];
    /* OSPF on this interface */
    int ospf_cost;          /* 0: from the bandwidth */
    int ospf_prio;          /* 1 */
    int ospf_hello, ospf_dead;  /* 10, 40 (dead: 4 x hello unless set) */
    int ospf_dead_set;
    int ospf_p2p;           /* ip ospf network point-to-point */
    long ospf_area;         /* ip ospf PID area A: the area, else -1 */
    int ospf_pid;
    long ospf6_area;        /* ipv6 ospf PID area A: the area, else -1 */
    int ospf6_pid, ospf6_cost, ospf6_prio, ospf6_prio_set;
    /* filters and NAT */
    char acl_in[32], acl_out[32];   /* ip access-group NAME in/out ("": none) */
    int nat;                /* 0, NAT_INSIDE, NAT_OUTSIDE */
    char helper[4][16];     /* ip helper-address (as typed) */
    int ip_dhcp;            /* ip address dhcp */
    char errdis[24];        /* err-disabled: the cause ("": not) */
    /* spanning tree */
    int stp_portfast;       /* 0 default, 1 spanning-tree portfast, 2 portfast disable */
    int stp_bpduguard;      /* 0 default, 1 enable, 2 disable */
    int stp_cost;           /* 0: from the speed */
    int stp_prio;           /* 128 */
    int stp_guard;          /* spanning-tree guard: 0 none set, 1 root, 2 loop, 3 none */
    int stp_bpdufilter;     /* 0 default, 1 enable, 2 disable */
    /* storm control (broadcast) */
    int storm_bc;           /* the level, in hundredths of a percent (0: none) */
    int storm_action;       /* 0 filter (the default), 1 shutdown, 2 trap */
    int storm_blocking;     /* filtering now: a storm reached it */
    /* EtherChannel: the group and how it was asked for */
    int chan;               /* 0: none */
    int chan_mode;          /* CH_ON, CH_ACTIVE, CH_PASSIVE, CH_DESIRABLE, CH_AUTO */
    /* port security */
    int psec;
    int psec_max;           /* 1 */
    int psec_viol;          /* PSEC_SHUTDOWN, PSEC_RESTRICT, PSEC_PROTECT */
    int psec_sticky;
    uint8_t psec_mac[8][6];
    int psec_kind[8];       /* 0 dynamic, 1 sticky, 2 configured */
    int npsec;
    int psec_count;         /* violations */
    uint8_t psec_last[6];
    int psec_last_vlan;
    /* IPv6 */
    struct {
        uint8_t a[16];
        int plen;
        int eui;            /* typed with eui-64: a is the prefix, the address adds the EUI-64 ID */
    } v6[4];
    int nv6;
    int v6_enable;          /* ipv6 enable: a link-local address with no global one */
    int v6_auto;            /* ipv6 address autoconfig (SLAAC, from a router's RA) */
    int ra_pref;            /* ipv6 nd router-preference: 0 Medium, 1 High, -1 Low */
    char raguard[32];       /* ipv6 nd raguard attach-policy NAME ("default" for none named; "": off) */
    uint8_t v6_ll[16];      /* ipv6 address FE80::X link-local */
    int v6_ll_set;
    /* HSRP: standby groups */
    struct {
        int num;
        uint32_t vip;
        int prio;           /* 100 */
        int preempt;
        int used;
        int track_if[4];    /* standby N track IF [decrement] D: tracked interfaces */
        int track_dec[4];
        int ntrack;
    } hsrp[2];
    int hsrp_ver;           /* standby version: 1 (0 means 1) or 2 */
    /* VRRP: vrrp groups */
    struct {
        int num;
        uint32_t vip;
        int prio;           /* 100 */
        int preempt;        /* on unless "no vrrp N preempt" */
        int used;
        char desc[64];
    } vrrp[2];
    /* CDP and LLDP per interface; DHCP snooping and DAI trust */
    int cdp_off;            /* no cdp enable */
    int unreach_off;        /* no ip unreachables: no ICMP unreachable is sent from it */
    int snoop_trust, dai_trust;
    int snoop_rate;         /* ip dhcp snooping limit rate N (0: none) */
    time_t duplex_since;    /* when a duplex mismatch began (0: none) */
} Iface;

enum { NAT_INSIDE = 1, NAT_OUTSIDE = 2 };
enum { CH_ON = 1, CH_ACTIVE, CH_PASSIVE, CH_DESIRABLE, CH_AUTO };
enum { PSEC_SHUTDOWN, PSEC_RESTRICT, PSEC_PROTECT };

enum { IF_PHYS, IF_SUB, IF_SVI, IF_LOOP, IF_NIC, IF_PO };

typedef struct {
    uint32_t net, mask;
    uint32_t nexthop;       /* 0: an exit interface only */
    int ifidx;              /* -1: by next hop only */
    int ad;                 /* administrative distance (default 1) */
    int permanent;
} StaticRoute;

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    int ifidx;
    time_t when;
} ArpEntry;

/* access lists */
enum { OP_NONE, OP_EQ, OP_NEQ, OP_LT, OP_GT, OP_RANGE };
typedef struct {
    int seq;
    int remark;             /* a remark: text only */
    char *text;
    int permit;
    int proto;              /* 0: ip (any) */
    uint32_t src, swild, dst, dwild;
    int sop, sp1, sp2, dop, dp1, dp2;
    int established, log;
    int itype;              /* -1: any ICMP */
    long hits;
} AclEntry;

typedef struct {
    char name[32];
    int ext;                /* extended */
    int named;              /* ip access-list (else access-list N) */
    AclEntry *e;
    int n;
} Acl;

/* NAT */
typedef struct {
    int proto;              /* 0: the whole address */
    uint32_t local, global;
    int lport, gport;
} NatStatic;

typedef struct {
    char acl[32];
    char pool[32];          /* "" with an interface */
    int ifidx;              /* -1 with a pool */
    int overload;
} NatRule;

typedef struct {
    char name[32];
    uint32_t start, end, mask;
} NatPool;

typedef struct {
    int proto;              /* P_*, 0 for a static entry */
    uint32_t il, ig, ol;    /* inside local, inside global, outside (local = global) */
    int ilp, igp, olp;
    int is_static;
    time_t created, used;
} NatXlate;

/* DHCP: a router's server */
typedef struct {
    char name[32];
    uint32_t net, mask;
    uint32_t gw[4], dns[4];
    int ngw, ndns;
    char domain[64];
    int lease_days, lease_hours;
} DhcpPool;

typedef struct {
    uint32_t lo, hi;
} DhcpExcl;

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    int ifidx;
    time_t when;
    char pool[32];
} DhcpBind;

/* OSPF: one process per router (the CCNA's) */
typedef struct {
    uint32_t net, wild;
    long area;
} OspfNet;

typedef struct {
    int pid;                /* 0: no router ospf */
    uint32_t rid_cfg;       /* router-id, as configured */
    uint32_t rid;           /* the one in use (kept until clear ip ospf process) */
    OspfNet *nets;
    int nnets;
    int passive_default;
    unsigned char passive[MAX_IF];      /* passive-interface (or, with default, no passive) */
    int def_orig, def_orig_always;
    long ref_bw;            /* auto-cost reference-bandwidth, Mb/s (100) */
    time_t started;
} Ospf;

/* a route in a routing table */
typedef struct {
    uint32_t net, mask, nh;
    int ifidx;
    int ad;
    int metric;
    char code;              /* C L S O */
    int ia, e2, cand;       /* O IA, O*E2 (external type 2), * (a default) */
    int nalt;               /* equal-cost paths besides this one */
    uint32_t alt_nh[3];
    int alt_if[3];
    time_t since;
} Route;

typedef struct {
    uint8_t mac[6];
    int vlan;
    int ifidx;
    time_t when;
} MacEntry;

typedef struct {
    char name[32];          /* "": tacacs-server host / radius-server host */
    int radius;
    uint32_t ip;
    int auth_port, acct_port;
    char key[64];
    long req, ok, rej, timeout;
} AaaSrv;

typedef struct {
    char *password;
    int login;              /* 0 none, 1 login (password), 2 login local */
    int exec_timeout_min, exec_timeout_sec;
    int logging_sync;
    int transport_ssh, transport_telnet;
    int set;                /* shown in the config */
    int pw_enc;             /* the password was encrypted (type 7 from now on) */
    char access_class[32];  /* access-class N in */
    int no_login;           /* no login: a vty logs in without asking */
    char auth_list[32];     /* login authentication NAME (aaa new-model; "": default) */
} Line;

struct Device {
    char name[32];          /* the lab's name for it (R1); hostname may differ */
    int type;               /* DEV_* */
    char hostname[64];
    int x, y;               /* where the diagram draws it */
    Iface ifs[MAX_IF];
    int nif;
    /* VLAN database (switches) */
    char *vlan_name[MAX_VLAN + 1];  /* NULL: no such VLAN */
    /* routing */
    StaticRoute *routes;
    int nroutes;
    uint32_t default_gw;    /* switches and PCs */
    int ip_routing;         /* routers 1; 2960 0 */
    /* security and the rest of the config */
    char *enable_secret, *enable_password;
    int password_encryption;
    int enable_password_enc;
    char *banner_motd;
    char banner_delim;
    Line con, vty;
    int domain_lookup;
    char *domain_name;
    int cdp;
    /* NVRAM */
    char *startup;          /* NULL: no startup-config */
    int config_changed;     /* since the last save (reload asks) */
    /* learned */
    ArpEntry *arp;
    int narp;
    MacEntry *macs;
    int nmacs;
    Ospf ospf;
    struct {                /* ipv6 router ospf: OSPFv3 */
        int pid;
        uint32_t rid_cfg, rid;
        int passive_default;
        unsigned char passive[MAX_IF];
    } ospf6;
    /* spanning tree (switches) */
    int stp_rapid;
    unsigned short stp_vprio[MAX_VLAN + 1];     /* 0: 32768 */
    int stp_portfast_default, stp_bpduguard_default;
    int stp_loopguard_default;
    unsigned char stp_off[MAX_VLAN + 1];    /* no spanning-tree vlan N */
    Acl *acls;
    int nacl;
    NatStatic *nat_static;
    int nnat_static;
    NatRule *nat_rules;
    int nnat_rules;
    NatPool *nat_pools;
    int nnat_pools;
    NatXlate *xl;
    int nxl;
    long nat_hits, nat_misses;
    /* what a host answers on: {proto, port} (lab: serve http,dns) */
    int svc[16][2];
    int nsvc;
    int ssh_keys;           /* crypto key generate rsa: the modulus (0: none) */
    int ssh_ver;            /* ip ssh version: 0 (1.99), 1, 2 */
    struct {
        char name[32];
        char *secret;       /* a type 5 string */
        char *password;     /* plain text (shown as 0, or 7 once encrypted) */
        int pw_enc;
        int priv;
    } users[8];
    int nusers;
    /* AAA (aaa new-model): method lists and servers */
    int aaa;
    struct {
        char name[32];      /* "default" or a list name */
        char m[4][32];      /* methods: "group tacacs+", "group radius", "local", "none" */
        int nm;
    } aaa_login[4];
    int naaa_login;
    char aaa_author[4][32]; /* aaa authorization exec default METHODS */
    int naaa_author;
    char *aaa_acct;         /* aaa accounting ... (as typed) */
    AaaSrv aaa_srv[4];
    int naaa_srv;
    char tacacs_key[64], radius_key[64];    /* tacacs-server key / radius-server key */
    /* files: a PC's folder, a router's or switch's flash (what scp and sftp copy) */
    struct {
        char name[64];
        char *data;
    } files[16];
    int nfiles;
    int scp_server;         /* ip scp server enable */
    struct {
        char name[32], pw[32];
    } accts[8];             /* a server PC's SSH/SCP/SFTP accounts (account lines in the lab file) */
    int naccts;
    /* a lab server PC: its TACACS+/RADIUS shared key and users (aaa lines in the lab file) */
    char srv_key[64];
    struct {
        char name[32], pw[32];
        int priv;
    } srv_users[8];
    int nsrv_users;
    DhcpPool *pools;
    int npools;
    DhcpExcl *excl;
    int nexcl;
    DhcpBind *binds;
    int nbinds;
    int dhcp_service_off;   /* no service dhcp */
    /* a PC (or a router interface) that asks DHCP */
    int dhcp;
    uint32_t dhcp_server, dhcp_dns;
    time_t lease_got;
    uint32_t dhcp_gw;       /* a router's: from its server (the S* route, distance 254) */
    /* a PC's own */
    char *pc_dns;
    /* IPv6: forwarding, static routes, the neighbor cache; a PC's static address and gateway */
    int v6_routing;
    Route6 r6[32];
    int nr6;
    Nd6 *nd;
    int nnd;
    int os;                 /* a PC: OS_WINDOWS, OS_LINUX or OS_MAC */
    uint8_t pc_gw6[16];
    int pc_gw6_set;
    /* logging: levels (0-7; -1 off), the buffer, syslog hosts */
    int log_console, log_buffered, log_trap, log_buf_size;
    char *log_buf[64];
    int nlog_buf, log_count, log_trap_count;
    uint32_t log_host[4];
    int nlog_host, log_host_count[4];
    /* a PC that serves syslog: what it was sent */
    char **syslog_rx;
    int nsyslog_rx;
    /* NTP and the clock */
    int ntp_master;         /* the stratum (0: not a master) */
    uint32_t ntp_server[4];
    int nntp_server;
    char tz_name[8];
    int tz_hours, tz_mins;
    /* SNMP */
    struct {
        char name[32];
        int rw;
        char acl[32];
    } snmp_comm[4];
    int nsnmp_comm;
    char *snmp_location, *snmp_contact;
    uint32_t snmp_host[4];
    char snmp_host_comm[4][32];
    int nsnmp_host;
    int snmp_traps;
    /* DNS: name servers and the host table */
    uint32_t name_server[6];
    int nname_server;
    struct {
        char name[64];
        uint32_t ip;
    } hosts[16];
    int nhosts;
    /* LLDP */
    int lldp;
    /* DHCP snooping and dynamic ARP inspection (switches) */
    int snoop;
    int snoop_vlans[16], nsnoop_vlans;
    int snoop_opt82_off;    /* no ip dhcp snooping information option */
    int dai_vlans[16], ndai_vlans;
    struct {
        char name[32];
        int router;         /* device-role router (0: host, the default) */
    } ragp[8];              /* ipv6 nd raguard policy NAME */
    int nragp;
    struct {
        uint8_t mac[6];
        uint32_t ip;
        int vlan, ifidx;
        time_t when;
    } sbind[32];
    int nsbind;
    long dai_fwd, dai_drop;
    /* passwords and logins */
    int pw_min_len;
    int block_for, block_attempts, block_within;
    time_t fails[16];
    int nfails;
    long fails_total;
    time_t quiet_until;
    /* what was typed, for show history: kept per session */
    time_t booted;
};

enum { RR_A = 1, RR_AAAA, RR_CNAME, RR_MX, RR_NS, RR_PTR };

typedef struct {
    char name[64];
    int type;               /* RR_* */
    int pref;               /* MX */
    char value[64];         /* an address, or a name */
} Record;

typedef struct {
    char *name;
    char *file;
    Device *devs;
    int ndev;
    Record *recs;           /* the lab DNS server's zone, beyond its devices: record lines */
    int nrec;
    char *last_path;        /* the last ping's path, for the diagram: "R1 Gi0/0>SW1 Fa0/1>..." */
} Lab;

extern Lab LAB;

/* lab.c */
int lab_load(const char *path, char *err, size_t errlen);
int lab_cable(const char *a, const char *ia, const char *b, const char *ib, char *err, size_t n);
void lab_free(void);
Device *dev_find(const char *name);
int dev_index(const Device *d);
void dev_init(Device *d, const char *name, int type);
void dev_reset_config(Device *d);   /* factory state, cabling and vlan.dat kept */
void vlan_defaults(Device *d);      /* vlan.dat deleted */
void boot_apply(Device *d, const char *config);  /* booted from this config */
int if_find(Device *d, const char *name);       /* full or short name, any case */
int if_add(Device *d, const char *name, int kind, int parent);
void if_names(int type, int slot, int port, char *full, char *shortn); /* helper */

/* net.c: link state, VLANs, forwarding */
int if_up(const Device *d, int i);      /* line protocol up */
int if_link_up(const Device *d, int i); /* status up (not admin down, cabled, peer not shut) */
int sw_oper_mode(const Device *d, int i);  /* SW_ACCESS or SW_TRUNK, negotiated */
int vlan_exists(const Device *d, int v);
void vlan_create(Device *d, int v);
typedef struct {
    int ok;                 /* the reply came back */
    int unreachable;        /* a router said U */
    int arp_miss;           /* the first packet went to ARP (IOS shows ".") */
    char path[600];
    int hops;
    uint32_t hop_ip[32];    /* traceroute: who answered each TTL (0: *) */
    uint8_t from6[16];      /* IPv6: who said unreachable */
    int code6;              /* its ICMPv6 code: 0 no route, 1 prohibited, 3 address */
    int ttl;                /* the reply's TTL as it arrived */
    unsigned char probes[32];   /* traceroute: which of the 3 probes came back (bits) */
    int src_arp_fail;       /* the sender itself found no one (Windows: unreachable from itself) */
    uint32_t from;          /* who said unreachable */
    int admin;              /* ...because an access list said no */
    int ttl_exceeded;       /* a router said its TTL ran out (from: who) */
} PingResult;
/* a packet as the filters see it */
enum { P_ICMP = 1, P_TCP = 6, P_UDP = 17 };
typedef struct {
    uint32_t src, dst;
    int proto;
    int sport, dport;       /* TCP/UDP ports; ICMP: the echo's identifier in sport */
    int itype;              /* ICMP: 8 echo, 0 echo-reply, 3 unreachable, 11 time exceeded */
    int ack;                /* TCP: not the first packet (what "established" matches) */
} Packet;

/* one TCP connection's numbers, for the segments after the handshake */
typedef struct {
    Device *src;            /* the client */
    uint32_t src_ip, dst;
    int sport, dport;
    uint32_t isn_c, isn_s, c_nxt, s_nxt;
    Device *who;            /* the server, and the SYN as it arrived there (after NAT) */
    Packet at;
    int open;
} TcpConn;
void net_ping(Device *src, uint32_t dst, uint32_t src_ip, PingResult *r);
/* a TCP connection or UDP request from src to dst:port: 0 answered, 1 refused
 * (nothing listens), 2 unreachable (r->from says who), 3 no answer */
int net_connect(Device *src, uint32_t dst, int proto, int port, PingResult *r);
/* does the device answer on this port (a router's vty, a server's service) */
int dev_listens(const Device *d, int proto, int port);
void net_trace(Device *src, uint32_t dst, PingResult *r);
int route_lookup(Device *d, uint32_t dst, int *ifidx, uint32_t *nexthop, int *code);
int net_rib(const Device *d, Route *out, int max);          /* the routing table */
int static_default(const Device *d);        /* a usable static default route */
/* the L3 interfaces a broadcast from interface i of d reaches (other devices) */
int segment_peers(Device *d, int i, int *pdev, int *pif, int max);
/* the switches between two interfaces on one segment: each one's port toward d, toward the other end */
int l2_hops(Device *d, int i, int rdev, int rif, int *sw, int *cport, int *sport, int *vlan, int max);
int snoop_on(const Device *sw, int vlan);
int eff_duplex_full(const Device *d, int i);
int duplex_mismatch(const Device *d, int i);

/* ipv6.c */
int ip6_parse(const char *s, uint8_t a[16]);                 /* 0 ok */
int ip6_prefix_parse(const char *s, uint8_t a[16], int *plen);
void ip6_str(const uint8_t a[16], char *out, int upper);     /* out: 40 bytes */
int v6_on(const Iface *f);                                  /* the interface has IPv6 at all */
void v6_ll(const Device *d, int i, uint8_t out[16]);         /* its link-local address */
int v6_addrs(const Device *d, int i, uint8_t out[][16], int *plen, int max);   /* global ones */
int v6_owns(const Device *d, const uint8_t a[16]);
int v6_lookup(Device *d, const uint8_t dst[16], int *ifidx, uint8_t nh[16], int *has_nh);
int v6_rib(const Device *d, Route6 *out, char *code, int max);
int v6_slaac(const Device *d, int i, uint8_t addr[16], uint8_t gw[16]);
int raguard_drops(Device *sw, int port);    /* 1: RA guard drops router advertisements coming in on it */
void raguard_text(Buf *b, const Device *d);
void aaa_reset(Device *d);
void files_free(Device *d);
void aaa_text(Buf *b, const Device *d);
void aaa_server_text(Buf *b, const Device *d);
int aaa_login(Device *d, const char *list, const char *user, const char *pw, int *priv);   /* 1 in, 0 refused */
void raguard_if_text(Buf *b, const Device *d, int i);  /* 1: an RA gave one */
void net_ping6(Device *src, const uint8_t dst[16], PingResult *r);
void net_trace6(Device *src, const uint8_t dst[16], PingResult *r, uint8_t hops[][16]);

/* services.c: logging, NTP, SNMP, DNS, LLDP, logins */
void log_deliver(Device *d, const char *stamped, const char *msg);   /* console filter, buffer, syslog */
int log_console_ok(const Device *d, const char *msg);
int ntp_state(const Device *d, int *stratum, uint32_t *ref, int depth);  /* 1 synchronized */
int dns_query(Device *d, uint32_t server, const char *name, int type, Buf *ans, int *nx,
              uint32_t *srv);
int dns_resolve(Device *d, const char *name, uint32_t *ip, uint32_t *server);  /* 0 ok, -1 no server, -2 no name */
int lldp_neighbor(const Device *d, int i, const Device **nd, int *nif);
int login_blocked(Device *d);
void login_failed(Device *d, const char *user, uint32_t from, int port);

/* hsrp.c */
int hsrp_owner(const Device *d, int i, uint32_t ip, uint8_t mac[6]);   /* 1: d's interface i answers for ip */
void hsrp_snapshot(void);
void hsrp_forget(void);
extern int net_quiet;
void hsrp_report(void);

/* vrrp.c */
int vrrp_used(const Iface *f);
int vrrp_owner(const Device *d, int i, uint32_t ip, uint8_t mac[6]);   /* 1: d's interface i is master for ip */
void vrrp_snapshot(void);
void vrrp_report(void);
void vrrp_forget(void);

/* ospf6.c */
int ospf6_on_if(const Device *d, int i, long *area);
int ospf6_routes(Device *d, Route6 *out, int max);
uint32_t ospf6_rid(Device *d);
void ospf6_settle(void);
void ospf6_forget(void);
void ospf6_clear(Device *d);

/* acl.c */
int acl_check(Device *d, int ifidx, int out, const Packet *p);   /* an interface's list: 1 let through */
Acl *acl_find(Device *d, const char *name);
int acl_match(Device *d, const char *name, const Packet *p, int count);   /* 1 permit, 0 deny, -1 no such list */
void acl_free_all(Device *d);
void nat_free_all(Device *d);
const char *port_name(int proto, int port);
int port_parse(int proto, const char *s);

/* stp.c: spanning tree, EtherChannel, port security */
void stp_changed(void);                     /* the topology may have changed: forget what was worked out */
int stp_forwarding(Device *d, int i, int vlan);     /* frames in VLAN vlan pass port i */
int ec_carrier(Device *d, int i);           /* the port a bundle's frames leave by: 1 yes (or not bundled) */
int ec_bundled(const Device *d, int i);     /* the member is in its bundle */
int ec_po_up(const Device *d, int po);      /* a Port-channel interface: some member bundled */
int psec_allow(Device *d, int i, const uint8_t *mac, int vlan);   /* port security: 1 let in */
void stp_guards(void);
int stp_storm(int vlan);                    /* 1: a broadcast storm in that VLAN (a loop, nothing stops it) */                      /* BPDU guard: ports that hear a switch go err-disabled */

/* dhcp.c */
void dhcp_free_all(Device *d);
/* ask for an address out of interface i of d: 0 got one */
int dhcp_request(Device *d, int i, uint32_t *ip, uint32_t *mask, uint32_t *gw, uint32_t *dns, uint32_t *server);
void dhcp_lab_start(void);  /* DHCP PCs ask when the lab loads */

/* ospf.c */
int ospf_enabled_if(const Device *d, int i, long *area);   /* 1: OSPF runs on it */
int ospf_routes(const Device *d, Route *out, int max);
int ospf_if_cost(const Device *d, int i);
uint32_t ospf_rid(Device *d);
void ospf_clear(Device *d);
void ospf_forget(void);     /* a new lab: route ages start again */
typedef struct {
    int dev, ifidx;         /* on d's interface */
    int ndev, nif;          /* the neighbor and its interface */
    uint32_t nrid;
    int full;               /* FULL (else 2WAY) */
    int nrole;              /* the neighbor's: 0 DROTHER, 1 DR, 2 BDR, 3 point-to-point */
} OspfNbr;
int ospf_neighbors(OspfNbr *out, int max);  /* every adjacency in the lab, both ways */

/* what the timers send, for a capture (periodic.c makes the frames) */
typedef struct {
    uint32_t rid, area, mask;
    uint32_t dr, bdr;       /* OSPFv2: the DR's and BDR's interface addresses; OSPFv3: their router IDs */
    int hello, dead, prio, p2p, ifid;
    uint32_t nbr[16];       /* the router IDs it has heard */
    int nn;
} HelloInfo;
int ospf_hello(Device *d, int i, HelloInfo *h);     /* 1: interface i sends OSPF hellos */
int ospf6_hello(Device *d, int i, HelloInfo *h);
typedef struct {
    int state;              /* HSRP: 16 Active, 8 Standby */
    int num, prio, ver;
    uint32_t vip;
    uint8_t mac[6];         /* the source MAC: the virtual one for the active router or master */
} GroupHello;
int hsrp_hello(Device *d, int i, int g, GroupHello *h);   /* 1: the active or standby router */
int vrrp_advert(Device *d, int i, int g, GroupHello *h);  /* 1: the master */
typedef struct {
    uint64_t root, bridge;
    long cost;
    int port, rapid, age;
} BpduInfo;
int stp_bpdu(Device *d, int i, int v, BpduInfo *b);       /* 1: port i sends BPDUs for VLAN v (designated) */
int ospf_role(const Device *d, int i, uint32_t *dr, uint32_t *dr_ip, uint32_t *bdr, uint32_t *bdr_ip);
void mac_str(const uint8_t *m, char *buf);   /* 0c00.1a2b.3c4d */

/* the CLI (cli.c) */
enum {
    M_USER, M_PRIV, M_CONFIG, M_IF, M_SUBIF, M_RANGE, M_LINE, M_VLAN, M_ROUTER, M_ACL_STD, M_ACL_EXT,
    M_DHCP, M_ROUTER6, M_RAGUARD, M_TACSRV, M_RADSRV,
    M_NMODES
};

typedef struct Session Session;
struct Session {
    int fd;
    Device *dev;
    int mode;
    int cur_if;             /* M_IF / M_SUBIF */
    int range_if[MAX_IF];   /* M_RANGE */
    int nrange;
    int line_kind;          /* M_LINE: 0 con, 1 vty */
    int cur_vlan;           /* M_VLAN */
    char cur_acl[32];       /* M_ACL_STD / M_ACL_EXT: the list */
    char cur_pool[32];      /* M_DHCP: the pool */
    int cur_ragp;           /* M_RAGUARD: the policy */
    int cur_srv;            /* M_TACSRV / M_RADSRV: the server */
    int aaa_priv;           /* the level an AAA login gave */
    /* copy ... scp:|sftp: as it is asked for */
    int xf_sftp, xf_up, xf_what;    /* xf_what: 0 running-config, 1 startup-config, 2 flash */
    char xf_host[64], xf_user[64], xf_rfile[80], xf_lfile[80];
    int script;             /* netsim exec: no prompts, no paging, privileged */
    int pc;                 /* a PC's command prompt */
    /* the line being typed */
    char line[512];
    int len, pos;
    char *hist[20];
    int nhist, hist_at;
    int esc;                /* in an escape sequence */
    char escbuf[8];
    /* asking for something: a password, a [confirm], a filename */
    int asking;
    char ask_cmd[512];
    int ask_step;
    int pw_tries;
    /* --More-- */
    Buf pending;            /* output waiting behind --More-- */
    int more;
    int term_length;        /* 24 (0: no paging) */
    int term_width;
    /* console: waiting for RETURN after "Press RETURN to get started." */
    int waiting_return;
    int logged_in;
    Buf out;                /* what goes to the client */
    int closing;
    int col0;               /* the cursor is at the start of a line */
    int base;               /* where the command being parsed starts in the typed line */
    Buf cmdout;             /* a command's output, before paging */
    int prompt_len;
    /* telnet and ssh: the sessions this one went through to get here */
    struct {
        Device *dev;
        int mode, pc, logged_in;
        uint32_t to;        /* the address it connected to */
        int ssh;
    } hop[4];
    int depth;
    Device *rdev;           /* a device whose login is being asked */
    uint32_t pending_to, pending_from;
    int pending_ssh;
    TcpConn conn;           /* the telnet or ssh connection, for a capture */
    char user[32];
    uint32_t from;          /* this session's source address, on a vty */
};

void cli_begin(Session *s);                 /* the banner, the first prompt */
void cli_key(Session *s, unsigned char c);  /* a key typed on a console */
void cli_run_line(Session *s, const char *line);    /* a whole line (exec, configs) */
void cli_exec_line(Session *s, const char *line);   /* one IOS line, with "| include" and the like */
void cli_apply_config(Device *d, const char *text); /* config text, as from startup */
void cli_prompt(Session *s);
char *config_text(Device *d);               /* show running-config's body */
void sess_out(Session *s, const char *text);        /* \n becomes \r\n */
void sess_printf(Session *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* a message from a device to its consoles (%LINK-3-UPDOWN ...) */
int file_put(Device *d, const char *name, const char *data);  /* xfer.c: a PC's file, a flash file */
int file_find(const Device *d, const char *name);                 /* xfer.c: its index, or -1 */
void dev_log(Device *d, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void dev_log_later(Device *d, int ms, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
/* the server delivers them (server.c) */
void server_broadcast(Device *d, const char *msg);
void server_after(Device *d, int ms, const char *msg);
void server_reload(Device *d);      /* every console of d: back to Press RETURN */
void lab_changed(void);             /* the config changed: save the state soon */

/* show.c */
int show_cmd(Session *s, char **tok, int ntok, const char *line);

/* ssh.c */
void remote_end(Session *s, const char *why);  /* leave the device this session went to */
int pc_remote(Session *s, char **t, int n);    /* a PC's telnet/ssh: 1 handled */

/* pc.c */
void pc_begin(Session *s);
void pc_run_line(Session *s, const char *line);

/* diagram.c */
char *diagram_text(int width, int color);

/* state, kept between daemon runs (lab.c) */
void lab_save_state(void);
int lab_restore_state(void);
void if_snapshot(unsigned char *st);  /* MAX_IF * ndev entries */
void if_report(const unsigned char *before);

#endif
