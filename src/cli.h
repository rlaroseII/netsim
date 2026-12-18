/* The IOS command line: the grammar, the matcher, and the commands. */
#ifndef CLI_H
#define CLI_H

#include "netsim.h"

/*
 * A command is a pattern of tokens:
 *   keyword        matched by any unique abbreviation (case ignored)
 *   A.B.C.D        an IPv4 address (or mask)
 *   <lo-hi>        a number in a range
 *   WORD           any one word
 *   LINE           the rest of the line (at least one word)
 *   IF             an interface: a type (abbreviated) and its number,
 *                  joined or apart (gi0/0, gi 0/0, GigabitEthernet0/0)
 *   IFNEW          the same, also one that does not exist yet (interface)
 * Its help has one entry per token, split by |.
 */
typedef struct Cmd Cmd;
typedef int (*CmdFn)(Session *s, char **v, int nv, int neg);

struct Cmd {
    unsigned modes;         /* 1 << M_* */
    unsigned devs;          /* 1 << DEV_*: 0 for both routers and switches */
    const char *syn;
    const char *help;
    CmdFn fn;
    unsigned flags;
};

#define F_NO        1u      /* has a no form */
#define F_HIDDEN    2u      /* matched, but not listed by ? */
#define F_ONLY_NO   4u      /* only in the no form */

#define MODE(m) (1u << (m))
#define EXEC (MODE(M_USER) | MODE(M_PRIV))
#define PRIV MODE(M_PRIV)
#define CONF MODE(M_CONFIG)
#define IFM (MODE(M_IF) | MODE(M_SUBIF) | MODE(M_RANGE))
#define RTR (1u << DEV_ROUTER)
#define SWI (1u << DEV_SWITCH)

extern const Cmd CMDS[];
extern const int NCMDS;

/* cli.c helpers the commands use */
void out(Session *s, const char *text);                 /* output (paged on consoles) */
void outf(Session *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void changed(Session *s);                               /* the config changed */
int parse_vlan_list(const char *s, unsigned char *set, int value);
void type7_encode(const char *plain, char *out, size_t n);
int type7_decode(const char *enc, char *out, size_t n);
void secret_encode(const char *plain, char *out, size_t n);
int secret_decode(const char *enc, char *out, size_t n);
const char *mode_header(int mode);
void go_config_mode(Session *s);
void ask(Session *s, int what, const char *prompt);     /* ask for a line */
void caret_word(Session *s, int n);
const char *line_from_word(int n);
void cli_exec(Session *s, const char *line, int base);
void cli_answer(Session *s, const char *answer);

enum { ASK_NONE, ASK_PASSWORD_ENABLE, ASK_PASSWORD_LOGIN, ASK_CONFIRM_RELOAD,
       ASK_SAVE_RELOAD, ASK_COPY_DEST, ASK_CONFIRM_ERASE, ASK_BANNER, ASK_DELETE_NAME,
       ASK_DELETE_CONFIRM, ASK_COPY_SRCDEST, ASK_SETUP, ASK_CLEAR_OSPF, ASK_CLEAR_OSPF6, ASK_CLEAR_NAT,
       ASK_MODULUS, ASK_VTY_USER, ASK_VTY_PASS, ASK_SSH_PASS,
       ASK_XF_HOST, ASK_XF_USER, ASK_XF_SRC, ASK_XF_DST, ASK_XF_PASS, ASK_XF_FLASHSRC, ASK_XF_PCPASS, ASK_XF_LOCALSRC, ASK_XF_LOCALDST };
void xfer_answer(Session *s, int what, const char *a);
int c_copy_xfer(Session *, char **, int, int);
int c_scp_server(Session *, char **, int, int);
int pc_scp(Session *s, char **t, int n);
void pc_unix_begin(Session *s);         /* pc_unix.c: a Linux or macOS PC */
void pc_unix_prompt(Session *s, char *p, size_t n);
void pc_unix_run(Session *s, char **t, int n);
int pc_curl_cmd(Session *s, const char *url);
int pc_dir(Session *s);
int pc_type_file(Session *s, const char *name);
void pc_scp_finish(Session *s, const char *pw);
void flash_files(Session *s, int first);
int secret_match(const char *stored, const char *plain);
void modulus_answer(Session *s, const char *a);
void remote_answer(Session *s, int what, const char *a);
void vty_forget_session(Session *s);
void users_config_text(Buf *b, const Device *d);
int vty_login(const Line *l);
int c_username(Session *s, char **v, int n, int neg);
int c_crypto_key(Session *s, char **v, int n, int neg);
int c_ssh_version(Session *s, char **v, int n, int neg);
int sh_ip_ssh(Session *s, char **v, int n, int neg);
int c_v6_routing(Session *s, char **v, int n, int neg);
int c_v6_address(Session *s, char **v, int n, int neg);
int c_v6_route(Session *s, char **v, int n, int neg);
int c_ping6(Session *s, char **v, int n, int neg);
int c_trace6(Session *s, char **v, int n, int neg);
int ping6_common(Session *s, const char *dst, int repeat);
int sh_v6_int(Session *s, char **v, int n, int neg);
int sh_v6_int_brief(Session *s, char **v, int n, int neg);
int sh_v6_route(Session *s, char **v, int n, int neg);
int sh_v6_neighbors(Session *s, char **v, int n, int neg);
void v6_if_text(Buf *b, const Device *d, int i);
void v6_route_text(Buf *b, const Device *d);
int c_logging(Session *s, char **v, int n, int neg);
int c_ntp(Session *s, char **v, int n, int neg);
int c_clock_tz(Session *s, char **v, int n, int neg);
int c_snmp(Session *s, char **v, int n, int neg);
int c_name_server(Session *s, char **v, int n, int neg);
int c_ip_host(Session *s, char **v, int n, int neg);
int c_lldp(Session *s, char **v, int n, int neg);
int c_cdp_enable(Session *s, char **v, int n, int neg);
int c_ip_unreachables(Session *s, char **v, int n, int neg);
int c_pw_min(Session *s, char **v, int n, int neg);
int c_block_for(Session *s, char **v, int n, int neg);
int c_snoop(Session *s, char **v, int n, int neg);
int c_snoop_if(Session *s, char **v, int n, int neg);
int c_dai(Session *s, char **v, int n, int neg);
int c_standby(Session *s, char **v, int n, int neg);
int sh_logging(Session *s, char **v, int n, int neg);
int sh_ntp_assoc(Session *s, char **v, int n, int neg);
int sh_ntp_status(Session *s, char **v, int n, int neg);
int sh_snmp(Session *s, char **v, int n, int neg);
int sh_hosts(Session *s, char **v, int n, int neg);
int sh_lldp(Session *s, char **v, int n, int neg);
int sh_login(Session *s, char **v, int n, int neg);
int sh_standby(Session *s, char **v, int n, int neg);
int sh_snoop(Session *s, char **v, int n, int neg);
int sh_dai(Session *s, char **v, int n, int neg);
int sh_clock_tz(Session *s, char **v, int n, int neg);
void logging_top_text(Buf *b, const Device *d);
void logging_host_text(Buf *b, const Device *d);
void clock_text(Buf *b, const Device *d);
void ntp_text(Buf *b, const Device *d);
void snmp_text(Buf *b, const Device *d);
void dns_text(Buf *b, const Device *d);
void login_text(Buf *b, const Device *d);
void snoop_text(Buf *b, const Device *d);
void snoop_if_text(Buf *b, const Device *d, int i);
void hsrp_if_text(Buf *b, const Device *d, int i);
void vrrp_if_text(Buf *b, const Device *d, int i);
void ospf6_text(Buf *b, const Device *d);
void ospf6_if_text(Buf *b, const Device *d, int i);
void pc_type_syslog(Session *s);
void pc_snmp(Session *s, char **t, int n);
void pc_nslookup(Session *s, int n, char **t);
int pw_too_short(Session *s, const char *pw);
int resolve_name(Session *s, const char *name, uint32_t *ip);
int sh_ip_interface(Session *s, char **v, int n, int neg);
int sh_privilege(Session *s, char **v, int n, int neg);
int sh_users(Session *s, char **v, int n, int neg);
int c_telnet(Session *s, char **v, int n, int neg);
int c_ssh(Session *s, char **v, int n, int neg);
void cli_setup_answer(Session *s, const char *a);
const char *sock_path(void);
int server_run(int foreground);

/* ospf_cmds.c */
int c_router_ospf(Session *, char **, int, int);
int c_router_id(Session *, char **, int, int);
int c_ospf_network(Session *, char **, int, int);
int c_passive(Session *, char **, int, int);
int c_def_orig(Session *, char **, int, int);
int c_ref_bw(Session *, char **, int, int);
int c_ip_ospf(Session *, char **, int, int);
int c_clear_ospf(Session *, char **, int, int);
int sh_ospf_nbr(Session *, char **, int, int);
int sh_ospf_int_brief(Session *, char **, int, int);
int sh_ospf_int(Session *, char **, int, int);
int sh_ip_protocols(Session *, char **, int, int);
int sh_ospf(Session *, char **, int, int);
int sh_ospf_db(Session *, char **, int, int);
void ospf_if_text(Buf *b, const Device *d, int i);
void ospf_text(Buf *b, const Device *d);
void *ospf_snapshot(void);
void ospf_report(void *before);

/* acl.c */
int c_access_list(Session *, char **, int, int);
int c_ip_access_list(Session *, char **, int, int);
int c_acl_entry(Session *, char **, int, int);
int c_access_group(Session *, char **, int, int);
int c_access_class(Session *, char **, int, int);
int sh_access_lists(Session *, char **, int, int);
int c_clear_acl(Session *, char **, int, int);
int c_ip_nat_if(Session *, char **, int, int);
int c_nat_static(Session *, char **, int, int);
int c_nat_pool(Session *, char **, int, int);
int c_nat_rule(Session *, char **, int, int);
int sh_nat_xlate(Session *, char **, int, int);
int sh_nat_stats(Session *, char **, int, int);
int c_clear_nat(Session *, char **, int, int);

/* dhcp.c */
int c_dhcp_excluded(Session *, char **, int, int);
int c_dhcp_pool(Session *, char **, int, int);
int c_dhcp_network(Session *, char **, int, int);
int c_dhcp_router(Session *, char **, int, int);
int c_dhcp_dns(Session *, char **, int, int);
int c_dhcp_domain(Session *, char **, int, int);
int c_dhcp_lease(Session *, char **, int, int);
int c_helper(Session *, char **, int, int);
int c_service_dhcp(Session *, char **, int, int);
int c_clear_dhcp(Session *, char **, int, int);
int sh_dhcp_binding(Session *, char **, int, int);
int sh_dhcp_pool(Session *, char **, int, int);
void dhcp_router_if(Device *d, int i);
void dhcp_config_text(Buf *b, const Device *d);
void pc_dhcp_renew(Session *s);
void pc_dhcp_release(Session *s);

/* l2_cmds.c */
int c_stp_mode(Session *, char **, int, int);
int c_stp_prio(Session *, char **, int, int);
int c_stp_default(Session *, char **, int, int);
int c_stp_vlan(Session *, char **, int, int);
int c_storm(Session *, char **, int, int);
int c_ragp(Session *, char **, int, int);
int c_ragp_role(Session *, char **, int, int);
int c_raguard_if(Session *, char **, int, int);
int c_ra_pref(Session *, char **, int, int);
int sh_raguard(Session *, char **, int, int);
int c_aaa_new(Session *, char **, int, int);
int c_aaa_authen(Session *, char **, int, int);
int c_aaa_author(Session *, char **, int, int);
int c_aaa_acct(Session *, char **, int, int);
int c_aaa_server(Session *, char **, int, int);
int c_aaa_srv_addr(Session *, char **, int, int);
int c_aaa_srv_key(Session *, char **, int, int);
int c_aaa_legacy_host(Session *, char **, int, int);
int c_aaa_legacy_key(Session *, char **, int, int);
int c_login_authen(Session *, char **, int, int);
int c_test_aaa(Session *, char **, int, int);
int sh_aaa_servers(Session *, char **, int, int);
int sh_storm(Session *, char **, int, int);
int c_stp_if(Session *, char **, int, int);
int sh_stp(Session *, char **, int, int);
int c_channel_group(Session *, char **, int, int);
int sh_ec_summary(Session *, char **, int, int);
int c_psec(Session *, char **, int, int);
int sh_psec(Session *, char **, int, int);
void stp_config_text(Buf *b, const Device *d);
void l2_if_text(Buf *b, const Device *d, int i);

/* cmds.c */
void do_reload(Device *d);
void sess_reload_notice(Device *d);
#endif
