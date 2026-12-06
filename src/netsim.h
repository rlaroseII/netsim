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

/* --- the lab ------------------------------------------------------------------------ */

enum { DEV_ROUTER, DEV_SWITCH, DEV_PC };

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
} Iface;

enum { IF_PHYS, IF_SUB, IF_SVI, IF_LOOP, IF_NIC };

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

typedef struct {
    uint8_t mac[6];
    int vlan;
    int ifidx;
    time_t when;
} MacEntry;

typedef struct {
    char *password;
    int login;              /* 0 none, 1 login (password), 2 login local */
    int exec_timeout_min, exec_timeout_sec;
    int logging_sync;
    int transport_ssh, transport_telnet;
    int set;                /* shown in the config */
    int pw_enc;             /* the password was encrypted (type 7 from now on) */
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
    /* a PC's own */
    char *pc_dns;
    /* what was typed, for show history: kept per session */
    time_t booted;
};

typedef struct {
    char *name;
    char *file;
    Device *devs;
    int ndev;
    char *last_path;        /* the last ping's path, for the diagram: "R1 Gi0/0>SW1 Fa0/1>..." */
} Lab;

extern Lab LAB;

/* lab.c */
int lab_load(const char *path, char *err, size_t errlen);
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
    int ttl;                /* the reply's TTL as it arrived */
    unsigned char probes[32];   /* traceroute: which of the 3 probes came back (bits) */
    int src_arp_fail;       /* the sender itself found no one (Windows: unreachable from itself) */
    uint32_t from;          /* who said unreachable */
} PingResult;
void net_ping(Device *src, uint32_t dst, uint32_t src_ip, PingResult *r);
void net_trace(Device *src, uint32_t dst, PingResult *r);
int route_lookup(Device *d, uint32_t dst, int *ifidx, uint32_t *nexthop, int *code);
void mac_str(const uint8_t *m, char *buf);   /* 0c00.1a2b.3c4d */

/* the CLI (cli.c) */
enum {
    M_USER, M_PRIV, M_CONFIG, M_IF, M_SUBIF, M_RANGE, M_LINE, M_VLAN,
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
};

void cli_begin(Session *s);                 /* the banner, the first prompt */
void cli_key(Session *s, unsigned char c);  /* a key typed on a console */
void cli_run_line(Session *s, const char *line);    /* a whole line (exec, configs) */
void cli_apply_config(Device *d, const char *text); /* config text, as from startup */
void cli_prompt(Session *s);
char *config_text(Device *d);               /* show running-config's body */
void sess_out(Session *s, const char *text);        /* \n becomes \r\n */
void sess_printf(Session *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* a message from a device to its consoles (%LINK-3-UPDOWN ...) */
void dev_log(Device *d, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void dev_log_later(Device *d, int ms, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
/* the server delivers them (server.c) */
void server_broadcast(Device *d, const char *msg);
void server_after(Device *d, int ms, const char *msg);
void server_reload(Device *d);      /* every console of d: back to Press RETURN */
void lab_changed(void);             /* the config changed: save the state soon */

/* show.c */
int show_cmd(Session *s, char **tok, int ntok, const char *line);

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
