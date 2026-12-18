/*
 * The lab: devices, their interfaces, the cables between them, and the
 * file that describes them.
 *
 *   lab vlans-basic
 *   device R1 router at 20 0
 *   device SW1 switch at 20 6
 *   device PC1 pc at 0 12 ip 192.168.10.10/24 gw 192.168.10.1
 *   link R1 Gi0/0 SW1 Gi0/1
 *   link SW1 Fa0/1 PC1 eth0
 *   config R1
 *   hostname R1
 *   interface GigabitEthernet0/0
 *    ip address 192.168.10.1 255.255.255.0
 *   end
 *
 * A config block is IOS configuration, applied as if typed in global
 * configuration mode; it ends at a line that is "end" alone.
 */
#define _POSIX_C_SOURCE 200809L
#include "netsim.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

Lab LAB;

static const char *if_types[][2] = {
    { "GigabitEthernet", "Gi" }, { "FastEthernet", "Fa" }, { "Vlan", "Vl" },
    { "Loopback", "Lo" }, { "Port-channel", "Po" }, { "Ethernet", "Et" },
};

static void set_mac(Device *d, int i)
{
    int di = dev_index(d);
    Iface *f = &d->ifs[i];
    static const uint8_t oui[3][3] = { { 0x00, 0x1e, 0x13 }, { 0x00, 0x1b, 0x54 },
                                       { 0x00, 0x50, 0x79 } };
    memcpy(f->mac, oui[d->type], 3);
    f->mac[3] = (uint8_t)(0x60 + di);
    f->mac[4] = (uint8_t)(d->type == DEV_SWITCH && f->kind == IF_SVI ? 0x80 : 0x00);
    f->mac[5] = (uint8_t)(f->kind == IF_SUB ? d->ifs[f->parent].mac[5] : i + 1);
}

int if_add(Device *d, const char *name, int kind, int parent)
{
    if (d->nif >= MAX_IF)
        return -1;
    int i = d->nif++;
    Iface *f = &d->ifs[i];
    memset(f, 0, sizeof *f);
    snprintf(f->name, sizeof f->name, "%s", name);
    snprintf(f->shortname, sizeof f->shortname, "%s", name);
    for (size_t k = 0; k < sizeof if_types / sizeof *if_types; k++) {
        size_t l = strlen(if_types[k][0]);
        if (!strncmp(name, if_types[k][0], l)) {
            snprintf(f->shortname, sizeof f->shortname, "%s%s", if_types[k][1], name + l);
            break;
        }
    }
    f->kind = kind;
    f->parent = parent;
    f->exists = 1;
    f->peer_dev = f->peer_if = -1;
    f->access_vlan = f->native_vlan = 1;
    f->sw_mode = SW_DYN_AUTO;
    f->allowed = xmalloc(MAX_VLAN + 1);
    memset(f->allowed, 1, MAX_VLAN + 1);
    f->shutdown = (kind == IF_PHYS && d->type == DEV_ROUTER) || kind == IF_SVI;
    f->ospf_prio = 1;
    f->ospf_area = -1;
    f->ospf6_area = -1;
    f->stp_prio = 128;
    f->psec_max = 1;
    set_mac(d, i);
    return i;
}

int if_find(Device *d, const char *name)
{
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists &&
            (!strcasecmp(d->ifs[i].name, name) || !strcasecmp(d->ifs[i].shortname, name)))
            return i;
    return -1;
}

int dev_index(const Device *d)
{
    return (int)(d - LAB.devs);
}

Device *dev_find(const char *name)
{
    for (int i = 0; i < LAB.ndev; i++)
        if (!strcasecmp(LAB.devs[i].name, name))
            return &LAB.devs[i];
    return NULL;
}

static void line_clear(Line *l)
{
    free(l->password);
    memset(l, 0, sizeof *l);
    l->exec_timeout_min = 10;
    l->transport_telnet = l->transport_ssh = 1;
}

/* Back to the factory: what a device holds before any configuration. */
void dev_reset_config(Device *d)
{
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        free(f->description);
        f->description = NULL;
        f->ip = f->mask = 0;
        f->ip_set = 0;
        f->sw_mode = SW_DYN_AUTO;
        f->access_vlan = f->native_vlan = 1;
        memset(f->allowed, 1, MAX_VLAN + 1);
        f->nonegotiate = 0;
        f->encap_vlan = f->encap_native = 0;
        f->speed[0] = f->duplex[0] = '\0';
        f->ospf_cost = 0;
        f->ospf_prio = 1;
        f->ospf_hello = f->ospf_dead = f->ospf_dead_set = f->ospf_p2p = 0;
        f->ospf_area = -1;
        f->ospf6_area = -1;
        f->ospf_pid = 0;
        f->acl_in[0] = f->acl_out[0] = '\0';
        f->nat = 0;
        memset(f->helper, 0, sizeof f->helper);
        f->ip_dhcp = 0;
        f->errdis[0] = '\0';
        f->stp_portfast = f->stp_bpduguard = f->stp_cost = 0;
        f->stp_guard = f->stp_bpdufilter = 0;
        f->storm_bc = f->storm_action = f->storm_blocking = 0;
        f->raguard[0] = '\0';
        f->ra_pref = 0;
        memset(f->vrrp, 0, sizeof f->vrrp);
        f->ospf6_pid = f->ospf6_cost = f->ospf6_prio = f->ospf6_prio_set = 0;
        f->stp_prio = 128;
        f->chan = f->chan_mode = 0;
        f->psec = f->psec_sticky = f->npsec = f->psec_count = 0;
        f->psec_max = 1;
        f->psec_viol = PSEC_SHUTDOWN;
        f->nv6 = f->v6_enable = f->v6_auto = f->v6_ll_set = 0;
        memset(f->hsrp, 0, sizeof f->hsrp);
        f->hsrp_ver = 0;
        f->cdp_off = f->snoop_trust = f->dai_trust = f->snoop_rate = 0;
        f->unreach_off = 0;
        f->duplex_since = 0;
        if (f->kind == IF_PO)
            f->exists = 0;
        if (f->kind == IF_SUB || f->kind == IF_LOOP || (f->kind == IF_SVI && strcmp(f->name, "Vlan1")))
            f->exists = 0;
        f->shutdown = (f->kind == IF_PHYS && d->type == DEV_ROUTER) || f->kind == IF_SVI;
    }
    free(d->routes);
    d->routes = NULL;
    d->nroutes = 0;
    d->v6_routing = 0;
    d->nr6 = 0;
    d->log_console = d->log_buffered = 7;
    d->log_trap = 6;
    d->log_buf_size = 4096;
    for (int k = 0; k < d->nlog_buf; k++)
        free(d->log_buf[k]);
    d->nlog_buf = d->log_count = d->log_trap_count = 0;
    d->nlog_host = 0;
    d->ntp_master = d->nntp_server = 0;
    d->tz_name[0] = '\0';
    d->tz_hours = d->tz_mins = 0;
    d->nsnmp_comm = d->nsnmp_host = d->snmp_traps = 0;
    free(d->snmp_location);
    free(d->snmp_contact);
    d->snmp_location = d->snmp_contact = NULL;
    d->nname_server = d->nhosts = 0;
    d->lldp = 0;
    d->snoop = d->nsnoop_vlans = d->snoop_opt82_off = d->ndai_vlans = d->nsbind = 0;
    d->dai_fwd = d->dai_drop = 0;
    d->pw_min_len = d->block_for = d->block_attempts = d->block_within = 0;
    d->nfails = 0;
    d->quiet_until = 0;
    free(d->nd);
    d->nd = NULL;
    d->nnd = 0;
    free(d->ospf.nets);
    memset(&d->ospf, 0, sizeof d->ospf);
    acl_free_all(d);
    nat_free_all(d);
    dhcp_free_all(d);
    d->stp_rapid = d->stp_portfast_default = d->stp_bpduguard_default = 0;
    d->stp_loopguard_default = 0;
    memset(d->stp_off, 0, sizeof d->stp_off);
    d->nragp = 0;
    d->scp_server = 0;
    memset(&d->ospf6, 0, sizeof d->ospf6);
    aaa_reset(d);
    memset(d->stp_vprio, 0, sizeof d->stp_vprio);
    d->ssh_keys = 0;
    d->ssh_ver = 0;
    for (int k = 0; k < d->nusers; k++) {
        free(d->users[k].secret);
        free(d->users[k].password);
    }
    d->nusers = 0;
    d->default_gw = 0;
    d->ip_routing = d->type == DEV_ROUTER;
    free(d->enable_secret);
    free(d->enable_password);
    d->enable_secret = d->enable_password = NULL;
    d->password_encryption = 0;
    free(d->banner_motd);
    d->banner_motd = NULL;
    line_clear(&d->con);
    line_clear(&d->vty);
    d->domain_lookup = 1;
    free(d->domain_name);
    d->domain_name = NULL;
    d->cdp = 1;
    snprintf(d->hostname, sizeof d->hostname, "%s",
             d->type == DEV_ROUTER ? "Router" : d->type == DEV_SWITCH ? "Switch" : d->name);
    d->narp = 0;
    d->nmacs = 0;
    d->config_changed = 0;
}

/* vlan.dat as it comes from the factory */
void vlan_defaults(Device *d)
{
    for (int v = 0; v <= MAX_VLAN; v++) {
        free(d->vlan_name[v]);
        d->vlan_name[v] = NULL;
    }
    if (d->type == DEV_SWITCH) {
        d->vlan_name[1] = xstrdup("default");
        d->vlan_name[1002] = xstrdup("fddi-default");
        d->vlan_name[1003] = xstrdup("token-ring-default");
        d->vlan_name[1004] = xstrdup("fddinet-default");
        d->vlan_name[1005] = xstrdup("trnet-default");
    }
}

/*
 * A device starting from a saved config: what the config does not shut
 * down is up (the config says "shutdown" for each one that is).
 */
void boot_apply(Device *d, const char *config)
{
    int keys = d->ssh_keys;
    ospf_clear(d);          /* a restart gives up DR and BDR */
    dev_reset_config(d);
    if (!config)
        return;
    d->ssh_keys = keys;
    for (int i = 0; i < d->nif; i++)
        d->ifs[i].shutdown = 0;
    cli_apply_config(d, config);
}

void dev_init(Device *d, const char *name, int type)
{
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->type = type;
    d->booted = time(NULL);
    char n[32];
    if (type == DEV_ROUTER) {
        for (int p = 0; p < 3; p++) {
            snprintf(n, sizeof n, "GigabitEthernet0/%d", p);
            if_add(d, n, IF_PHYS, -1);
        }
    } else if (type == DEV_SWITCH) {
        for (int p = 1; p <= 24; p++) {
            snprintf(n, sizeof n, "FastEthernet0/%d", p);
            if_add(d, n, IF_PHYS, -1);
        }
        for (int p = 1; p <= 2; p++) {
            snprintf(n, sizeof n, "GigabitEthernet0/%d", p);
            if_add(d, n, IF_PHYS, -1);
        }
        if_add(d, "Vlan1", IF_SVI, -1);
    } else {
        int i = if_add(d, "eth0", IF_NIC, -1);
        d->ifs[i].shutdown = 0;
    }
    dev_reset_config(d);
    vlan_defaults(d);
    if (type == DEV_PC)
        d->ifs[0].shutdown = 0;
}

void lab_free(void)
{
    for (int i = 0; i < LAB.ndev; i++) {
        Device *d = &LAB.devs[i];
        dev_reset_config(d);
        for (int v = 0; v <= MAX_VLAN; v++)
            free(d->vlan_name[v]);
        for (int k = 0; k < d->nif; k++) {
            free(d->ifs[k].allowed);
            free(d->ifs[k].description);
        }
        free(d->startup);
        free(d->arp);
        free(d->macs);
        free(d->pc_dns);
        files_free(d);
        free(d->aaa_acct);
        free(d->con.password);
        free(d->vty.password);
    }
    free(LAB.devs);
    free(LAB.name);
    free(LAB.file);
    free(LAB.recs);
    LAB.recs = NULL;
    LAB.nrec = 0;
    free(LAB.last_path);
    memset(&LAB, 0, sizeof LAB);
}

static int fail(char *err, size_t n, int line, const char *msg, const char *what)
{
    snprintf(err, n, "line %d: %s%s%s", line, msg, what ? ": " : "", what ? what : "");
    return -1;
}

/* An interface named in a link line, in any spelling IOS accepts. */
static int link_if(Device *d, const char *spec)
{
    int i = if_find(d, spec);
    if (i >= 0)
        return i;
    /* gi0/1, gig0/1, f0/1 ... */
    for (int k = 0; k < d->nif; k++) {
        const char *full = d->ifs[k].name;
        size_t a = 0;
        while (spec[a] && isalpha((unsigned char)spec[a]))
            a++;
        size_t b = 0;
        while (full[b] && isalpha((unsigned char)full[b]))
            b++;
        if (a && a <= b && !strncasecmp(spec, full, a) && !strcmp(spec + a, full + b))
            return k;
    }
    return -1;
}

/* a cable plugged in (or, with b NULL, pulled out of a's port) */
int lab_cable(const char *a, const char *ia, const char *b, const char *ib, char *err, size_t n)
{
    Device *da = dev_find(a);
    if (!da) {
        snprintf(err, n, "no device %s", a);
        return -1;
    }
    int pa = link_if(da, ia);
    if (pa < 0 || (da->ifs[pa].kind != IF_PHYS && da->ifs[pa].kind != IF_NIC)) {
        snprintf(err, n, "%s has no port %s", a, ia);
        return -1;
    }
    if (!b) {
        Iface *f = &da->ifs[pa];
        if (f->peer_dev >= 0) {
            LAB.devs[f->peer_dev].ifs[f->peer_if].peer_dev = -1;
            LAB.devs[f->peer_dev].ifs[f->peer_if].peer_if = -1;
        }
        f->peer_dev = f->peer_if = -1;
        return 0;
    }
    Device *db = dev_find(b);
    if (!db) {
        snprintf(err, n, "no device %s", b);
        return -1;
    }
    int pb = link_if(db, ib);
    if (pb < 0 || (db->ifs[pb].kind != IF_PHYS && db->ifs[pb].kind != IF_NIC)) {
        snprintf(err, n, "%s has no port %s", b, ib);
        return -1;
    }
    if (da->ifs[pa].peer_dev >= 0 || db->ifs[pb].peer_dev >= 0) {
        snprintf(err, n, "a cable is in that port already (netsim unplug first)");
        return -1;
    }
    da->ifs[pa].peer_dev = dev_index(db);
    da->ifs[pa].peer_if = pb;
    db->ifs[pb].peer_dev = dev_index(da);
    db->ifs[pb].peer_if = pa;
    return 0;
}

int lab_load(const char *path, char *err, size_t errlen)
{
    char *text = read_file(path);
    if (!text) {
        snprintf(err, errlen, "%s: %s", path, strerror(errno));
        return -1;
    }
    lab_free();
    ospf_forget();
    stp_changed();
    LAB.file = xstrdup(path);
    int rc = 0, ln = 0;
    Device *cfg = NULL;
    Buf block = {0};
    for (char *line = text, *next; line && *line && rc == 0; line = next) {
        next = strchr(line, '\n');
        if (next)
            *next++ = '\0';
        ln++;
        size_t l = strlen(line);
        if (l && line[l - 1] == '\r')
            line[--l] = '\0';
        if (cfg) {
            if (!strcmp(line, "end")) {
                cli_apply_config(cfg, block.s ? block.s : "");
                buf_free(&block);
                cfg = NULL;
            } else {
                buf_adds(&block, line);
                buf_adds(&block, "\n");
            }
            continue;
        }
        char *p = line;
        while (isspace((unsigned char)*p))
            p++;
        if (!*p || *p == '#')
            continue;
        char *tok[16] = {0};
        int nt = 0;
        for (char *save, *t = strtok_r(p, " \t", &save); t && nt < 16; t = strtok_r(NULL, " \t", &save))
            tok[nt++] = t;
        if (!strcmp(tok[0], "lab") && nt == 2) {
            free(LAB.name);
            LAB.name = xstrdup(tok[1]);
        } else if (!strcmp(tok[0], "device") && nt >= 3) {
            int type = !strcmp(tok[2], "router") ? DEV_ROUTER : !strcmp(tok[2], "switch") ? DEV_SWITCH
                       : !strcmp(tok[2], "pc") ? DEV_PC : -1;
            if (type < 0) {
                rc = fail(err, errlen, ln, "a device is a router, a switch or a pc", tok[2]);
                break;
            }
            if (dev_find(tok[1])) {
                rc = fail(err, errlen, ln, "two devices with one name", tok[1]);
                break;
            }
            LAB.devs = xrealloc(LAB.devs, (size_t)(LAB.ndev + 1) * sizeof *LAB.devs);
            Device *d = &LAB.devs[LAB.ndev++];
            dev_init(d, tok[1], type);
            if (type != DEV_PC)
                snprintf(d->hostname, sizeof d->hostname, "%s",
                         type == DEV_ROUTER ? "Router" : "Switch");
            for (int k = 3; k < nt; k++) {
                if (!strcmp(tok[k], "at") && k + 2 < nt) {
                    d->x = atoi(tok[k + 1]);
                    d->y = atoi(tok[k + 2]);
                    k += 2;
                } else if (!strcmp(tok[k], "ip") && k + 1 < nt && type == DEV_PC) {
                    char *slash = strchr(tok[k + 1], '/');
                    uint32_t ip;
                    if (!slash || (*slash = '\0', ip_parse(tok[k + 1], &ip)) < 0) {
                        rc = fail(err, errlen, ln, "a PC's ip is A.B.C.D/LEN", tok[k + 1]);
                        break;
                    }
                    d->ifs[0].ip = ip;
                    d->ifs[0].mask = len_mask(atoi(slash + 1));
                    d->ifs[0].ip_set = 1;
                    k++;
                } else if (!strcmp(tok[k], "serve") && k + 1 < nt && type == DEV_PC) {
                    /* serve http,dns,tcp/8080 */
                    char *list = tok[k + 1], *sv;
                    for (char *w = strtok_r(list, ",", &sv); w; w = strtok_r(NULL, ",", &sv)) {
                        static const struct { const char *n; int p1, port1, p2, port2; } S[] = {
                            { "http", 6, 80, 0, 0 }, { "https", 6, 443, 0, 0 }, { "dns", 17, 53, 6, 53 },
                            { "ftp", 6, 21, 0, 0 }, { "ssh", 6, 22, 0, 0 }, { "telnet", 6, 23, 0, 0 },
                            { "tftp", 17, 69, 0, 0 }, { "syslog", 17, 514, 0, 0 }, { "ntp", 17, 123, 0, 0 },
                            { "smtp", 6, 25, 0, 0 }, { "tacacs", 6, 49, 0, 0 },
                            { "radius", 17, 1812, 17, 1813 }, { "scp", 6, 22, 0, 0 }, { "sftp", 6, 22, 0, 0 } };
                        int done = 0;
                        for (size_t z = 0; z < sizeof S / sizeof *S; z++)
                            if (!strcmp(w, S[z].n) && d->nsvc < 15) {
                                d->svc[d->nsvc][0] = S[z].p1;
                                d->svc[d->nsvc++][1] = S[z].port1;
                                if (S[z].p2) {
                                    d->svc[d->nsvc][0] = S[z].p2;
                                    d->svc[d->nsvc++][1] = S[z].port2;
                                }
                                done = 1;
                            }
                        int port;
                        if (!done && (sscanf(w, "tcp/%d", &port) == 1 || sscanf(w, "udp/%d", &port) == 1) &&
                            d->nsvc < 16) {
                            d->svc[d->nsvc][0] = w[0] == 't' ? 6 : 17;
                            d->svc[d->nsvc++][1] = port;
                            done = 1;
                        }
                        if (!done) {
                            rc = fail(err, errlen, ln, "a service is http, https, dns, ftp, ssh, scp, sftp, telnet, tftp, "
                                      "syslog, ntp, smtp, tacacs, radius, or tcp/N or udp/N", w);
                            break;
                        }
                    }
                    k++;
                } else if (!strcmp(tok[k], "dhcp") && type == DEV_PC) {
                    d->dhcp = 1;
                } else if (!strcmp(tok[k], "dns") && k + 1 < nt && type == DEV_PC) {
                    uint32_t a;
                    if (ip_parse(tok[k + 1], &a) < 0) {
                        rc = fail(err, errlen, ln, "not an address", tok[k + 1]);
                        break;
                    }
                    free(d->pc_dns);
                    d->pc_dns = xstrdup(tok[k + 1]);
                    k++;
                } else if (!strcmp(tok[k], "ip6") && k + 1 < nt && type == DEV_PC) {
                    Iface *f = &d->ifs[0];
                    if (f->nv6 >= 4 || ip6_prefix_parse(tok[k + 1], f->v6[f->nv6].a, &f->v6[f->nv6].plen) < 0) {
                        rc = fail(err, errlen, ln, "not an IPv6 address/length", tok[k + 1]);
                        break;
                    }
                    f->v6[f->nv6++].eui = 0;
                    k++;
                } else if (!strcmp(tok[k], "gw6") && k + 1 < nt && type == DEV_PC) {
                    if (ip6_parse(tok[k + 1], d->pc_gw6) < 0) {
                        rc = fail(err, errlen, ln, "not an IPv6 address", tok[k + 1]);
                        break;
                    }
                    d->pc_gw6_set = 1;
                    k++;
                } else if (!strcmp(tok[k], "os") && k + 1 < nt && type == DEV_PC) {
                    const char *o = tok[k + 1];
                    if (!strcmp(o, "windows"))
                        d->os = OS_WINDOWS;
                    else if (!strcmp(o, "linux"))
                        d->os = OS_LINUX;
                    else if (!strcmp(o, "mac") || !strcmp(o, "macos"))
                        d->os = OS_MAC;
                    else {
                        rc = fail(err, errlen, ln, "os is windows, linux or mac", o);
                        break;
                    }
                    k++;
                } else if (!strcmp(tok[k], "gw") && k + 1 < nt && type == DEV_PC) {
                    if (ip_parse(tok[k + 1], &d->default_gw) < 0) {
                        rc = fail(err, errlen, ln, "not an address", tok[k + 1]);
                        break;
                    }
                    k++;
                } else {
                    rc = fail(err, errlen, ln, "unknown word in a device line", tok[k]);
                    break;
                }
            }
        } else if (!strcmp(tok[0], "aaa") && nt >= 4) {
            /* aaa SERVER key KEY | aaa SERVER user NAME PASSWORD [PRIV] */
            Device *d = dev_find(tok[1]);
            if (!d || d->type != DEV_PC) {
                rc = fail(err, errlen, ln, "aaa lines are for a pc that serves tacacs or radius", tok[1]);
                break;
            }
            if (!strcmp(tok[2], "key") && nt == 4)
                snprintf(d->srv_key, sizeof d->srv_key, "%s", tok[3]);
            else if (!strcmp(tok[2], "user") && (nt == 5 || nt == 6) && d->nsrv_users < 8) {
                int u = d->nsrv_users++;
                snprintf(d->srv_users[u].name, sizeof d->srv_users[u].name, "%s", tok[3]);
                snprintf(d->srv_users[u].pw, sizeof d->srv_users[u].pw, "%s", tok[4]);
                d->srv_users[u].priv = nt == 6 ? atoi(tok[5]) : 1;
            } else {
                rc = fail(err, errlen, ln, "aaa SERVER key KEY, or aaa SERVER user NAME PASSWORD [PRIVILEGE]", tok[2]);
                break;
            }
        } else if (!strcmp(tok[0], "account") && nt == 4) {
            /* account SERVER NAME PASSWORD: a login for ssh, scp and sftp on a server pc */
            Device *d = dev_find(tok[1]);
            if (!d || d->type != DEV_PC || d->naccts >= 8) {
                rc = fail(err, errlen, ln, "account lines are for a pc (8 at most)", tok[1]);
                break;
            }
            snprintf(d->accts[d->naccts].name, sizeof d->accts[0].name, "%s", tok[2]);
            snprintf(d->accts[d->naccts++].pw, sizeof d->accts[0].pw, "%s", tok[3]);
        } else if (!strcmp(tok[0], "file") && nt == 3) {
            /* file DEVICE NAME: an empty file to start with */
            Device *d = dev_find(tok[1]);
            if (!d || d->nfiles >= 16) {
                rc = fail(err, errlen, ln, "no such device", tok[1]);
                break;
            }
            snprintf(d->files[d->nfiles].name, sizeof d->files[0].name, "%s", tok[2]);
            d->files[d->nfiles++].data = xstrdup("");
        } else if (!strcmp(tok[0], "record")) {
            /* record NAME A|AAAA|CNAME|NS|PTR VALUE | record NAME MX PREF HOST */
            static const char *T[] = { "", "A", "AAAA", "CNAME", "MX", "NS", "PTR" };
            int type = 0;
            for (int z = 1; z < 7 && nt >= 3; z++)
                if (!strcasecmp(tok[2], T[z]))
                    type = z;
            uint32_t a4;
            uint8_t a6[16];
            if (!type || nt != (type == RR_MX ? 5 : 4) ||
                (type == RR_A && ip_parse(tok[3], &a4) < 0) || (type == RR_AAAA && ip6_parse(tok[3], a6) < 0)) {
                rc = fail(err, errlen, ln, "a record is: record NAME A|AAAA|CNAME|NS|PTR VALUE, "
                          "or record NAME MX PREFERENCE HOST", nt >= 3 ? tok[2] : tok[0]);
                break;
            }
            LAB.recs = xrealloc(LAB.recs, (size_t)(LAB.nrec + 1) * sizeof *LAB.recs);
            Record *r = &LAB.recs[LAB.nrec++];
            memset(r, 0, sizeof *r);
            snprintf(r->name, sizeof r->name, "%s", tok[1]);
            r->type = type;
            r->pref = type == RR_MX ? atoi(tok[3]) : 0;
            snprintf(r->value, sizeof r->value, "%s", tok[type == RR_MX ? 4 : 3]);
        } else if (!strcmp(tok[0], "link") && nt == 5) {
            Device *a = dev_find(tok[1]), *b = dev_find(tok[3]);
            if (!a || !b) {
                rc = fail(err, errlen, ln, "no such device", !a ? tok[1] : tok[3]);
                break;
            }
            int ia = link_if(a, tok[2]), ib = link_if(b, tok[4]);
            if (ia < 0 || ib < 0) {
                rc = fail(err, errlen, ln, "no such interface", ia < 0 ? tok[2] : tok[4]);
                break;
            }
            if (a->ifs[ia].peer_dev >= 0 || b->ifs[ib].peer_dev >= 0) {
                rc = fail(err, errlen, ln, "that port is cabled already", NULL);
                break;
            }
            a->ifs[ia].peer_dev = dev_index(b);
            a->ifs[ia].peer_if = ib;
            b->ifs[ib].peer_dev = dev_index(a);
            b->ifs[ib].peer_if = ia;
        } else if (!strcmp(tok[0], "config") && nt == 2) {
            cfg = dev_find(tok[1]);
            if (!cfg) {
                rc = fail(err, errlen, ln, "no such device", tok[1]);
                break;
            }
            if (cfg->type == DEV_PC) {
                rc = fail(err, errlen, ln, "a PC has no config block: use ip and gw", NULL);
                break;
            }
        } else if (!strcmp(tok[0], "startup") && nt == 2) {
            /* startup NAME: what was configured so far is also saved */
            Device *d = dev_find(tok[1]);
            if (!d) {
                rc = fail(err, errlen, ln, "no such device", tok[1]);
                break;
            }
            free(d->startup);
            d->startup = config_text(d);
        } else {
            rc = fail(err, errlen, ln, "not a lab line", tok[0]);
        }
    }
    if (rc == 0 && cfg)
        rc = fail(err, errlen, ln, "a config block with no end", cfg->name);
    buf_free(&block);
    free(text);
    if (rc == 0 && !LAB.name)
        LAB.name = xstrdup("lab");
    for (int i = 0; i < LAB.ndev; i++)
        LAB.devs[i].config_changed = 0;
    if (rc == 0) {
        ospf_forget();      /* every router starts together: a fresh election */
        hsrp_forget();
        stp_guards();
        dhcp_lab_start();
    }
    return rc;
}

/* --- state kept between daemon runs ------------------------------------------- */

static char *state_path(void)
{
    const char *base = getenv("XDG_STATE_HOME");
    const char *home = getenv("HOME");
    Buf b = {0};
    if (base && *base)
        buf_printf(&b, "%s/netsim", base);
    else
        buf_printf(&b, "%s/.local/state/netsim", home ? home : "/tmp");
    mkdir(b.s, 0700);
    buf_adds(&b, "/state");
    return buf_take(&b);
}

static void put_block(Buf *b, const char *tag, const char *dev, const char *text)
{
    buf_printf(b, "%s %s %zu\n", tag, dev, strlen(text));
    buf_adds(b, text);
    buf_adds(b, "\n");
}

void lab_save_state(void)
{
    if (!LAB.file)
        return;
    Buf b = {0};
    buf_printf(&b, "netsim-state 1\nfile %s\n", LAB.file);
    /* the cables as they are now (netsim plug and unplug change them) */
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nif; k++) {
            Iface *f = &LAB.devs[i].ifs[k];
            if (f->peer_dev > i || (f->peer_dev == i && f->peer_if > k))
                buf_printf(&b, "cable %s %s %s %s\n", LAB.devs[i].name, f->shortname, LAB.devs[f->peer_dev].name,
                           LAB.devs[f->peer_dev].ifs[f->peer_if].shortname);
        }
    buf_adds(&b, "cables-end x\n");
    for (int i = 0; i < LAB.ndev; i++) {
        Device *d = &LAB.devs[i];
        if (d->type == DEV_PC) {
            char ip[16], gw[16];
            ip_str(d->ifs[0].ip, ip);
            ip_str(d->default_gw, gw);
            buf_printf(&b, "pc %s %s %d %s\n", d->name, ip, mask_len(d->ifs[0].mask), gw);
            /* its IPv6: the addresses and the gateway as they are now */
            buf_printf(&b, "pc6 %s", d->name);
            for (int k = 0; k < d->ifs[0].nv6; k++) {
                char a[48];
                ip6_str(d->ifs[0].v6[k].a, a, 0);
                buf_printf(&b, " %s/%d", a, d->ifs[0].v6[k].plen);
            }
            if (d->pc_gw6_set) {
                char a[48];
                ip6_str(d->pc_gw6, a, 0);
                buf_printf(&b, " gw6 %s", a);
            }
            buf_adds(&b, "\n");
            buf_printf(&b, "pcdns %s %s\n", d->name, d->pc_dns ? d->pc_dns : "-");
            continue;
        }
        char *run = config_text(d);
        put_block(&b, "running", d->name, run);
        free(run);
        if (d->startup)
            put_block(&b, "startup", d->name, d->startup);
        if (d->type == DEV_SWITCH) {
            /* vlan.dat: not part of either config */
            Buf v = {0};
            for (int id = 1; id <= MAX_VLAN; id++)
                if (d->vlan_name[id])
                    buf_printf(&v, "%d %s\n", id, d->vlan_name[id]);
            put_block(&b, "vlans", d->name, v.s ? v.s : "");
            buf_free(&v);
        }
    }
    /* RSA keys live outside the configuration, as in NVRAM's private-config */
    for (int i = 0; i < LAB.ndev; i++)
        if (LAB.devs[i].ssh_keys)
            buf_printf(&b, "keys %s %d\n", LAB.devs[i].name, LAB.devs[i].ssh_keys);
    /* files: a PC's folder, a device's flash */
    for (int i = 0; i < LAB.ndev; i++)
        for (int k = 0; k < LAB.devs[i].nfiles; k++) {
            buf_printf(&b, "file %s %zu %s\n", LAB.devs[i].name, strlen(LAB.devs[i].files[k].data), LAB.devs[i].files[k].name);
            buf_adds(&b, LAB.devs[i].files[k].data);
            buf_adds(&b, "\n");
        }
    char *path = state_path();
    Buf tmp = {0};
    buf_printf(&tmp, "%s.tmp", path);
    FILE *f = fopen(tmp.s, "w");
    if (f) {
        fwrite(b.s, 1, b.len, f);
        if (fclose(f) == 0)
            rename(tmp.s, path);
    }
    buf_free(&tmp);
    free(path);
    buf_free(&b);
}

int lab_restore_state(void)
{
    char *path = state_path();
    char *text = read_file(path);
    free(path);
    if (!text || strncmp(text, "netsim-state 1\nfile ", 20)) {
        free(text);
        return -1;
    }
    char *p = text + 20;
    char *nl = strchr(p, '\n');
    if (!nl) {
        free(text);
        return -1;
    }
    *nl = '\0';
    char err[300];
    if (lab_load(p, err, sizeof err) < 0) {
        free(text);
        return -1;
    }
    p = nl + 1;
    int cables_reset = 0;
    while (*p) {
        char tag[16], name[64];
        size_t n = 0;
        if (sscanf(p, "%15s %63s", tag, name) != 2)
            break;
        Device *d = dev_find(name);
        nl = strchr(p, '\n');
        if (!nl)
            break;
        if (!strcmp(tag, "cable") || !strcmp(tag, "cables-end")) {
            if (!cables_reset) {
                /* the saved cables replace the lab file's */
                for (int i = 0; i < LAB.ndev; i++)
                    for (int k = 0; k < LAB.devs[i].nif; k++)
                        LAB.devs[i].ifs[k].peer_dev = LAB.devs[i].ifs[k].peer_if = -1;
                cables_reset = 1;
            }
            char a[64], ia[32], bb[64], ib[32], e[100];
            if (!strcmp(tag, "cable") && sscanf(p, "cable %63s %31s %63s %31s", a, ia, bb, ib) == 4)
                lab_cable(a, ia, bb, ib, e, sizeof e);
            p = nl + 1;
            continue;
        }
        if (!strcmp(tag, "pcdns")) {
            char a[32];
            if (d && sscanf(p, "pcdns %*s %31s", a) == 1) {
                free(d->pc_dns);
                d->pc_dns = strcmp(a, "-") ? xstrdup(a) : NULL;
            }
            p = nl + 1;
            continue;
        }
        if (!strcmp(tag, "pc6")) {
            if (d) {
                Iface *f = &d->ifs[0];
                f->nv6 = 0;
                d->pc_gw6_set = 0;
                char line[400];
                snprintf(line, sizeof line, "%.*s", (int)(nl - p), p);
                char *save, *w = strtok_r(line, " ", &save);
                w = strtok_r(NULL, " ", &save);
                while ((w = strtok_r(NULL, " ", &save))) {
                    if (!strcmp(w, "gw6")) {
                        w = strtok_r(NULL, " ", &save);
                        if (w && ip6_parse(w, d->pc_gw6) == 0)
                            d->pc_gw6_set = 1;
                    } else if (f->nv6 < 4 && ip6_prefix_parse(w, f->v6[f->nv6].a, &f->v6[f->nv6].plen) == 0)
                        f->v6[f->nv6++].eui = 0;
                }
            }
            p = nl + 1;
            continue;
        }
        if (!strcmp(tag, "keys")) {
            if (d)
                sscanf(p, "keys %*s %d", &d->ssh_keys);
            p = nl + 1;
            continue;
        }
        if (!strcmp(tag, "pc")) {
            char ip[32], gw[32];
            int len;
            if (d && sscanf(p, "pc %*s %31s %d %31s", ip, &len, gw) == 3) {
                ip_parse(ip, &d->ifs[0].ip);
                d->ifs[0].mask = len_mask(len);
                d->ifs[0].ip_set = d->ifs[0].ip != 0;
                ip_parse(gw, &d->default_gw);
            }
            p = nl + 1;
            continue;
        }
        if (sscanf(p, "%*s %*s %zu", &n) != 1)
            break;
        char *body = nl + 1;
        if (strlen(body) < n)
            break;
        char *chunk = xstrndup(body, n);
        if (d && !strcmp(tag, "running")) {
            boot_apply(d, chunk);
        } else if (d && !strcmp(tag, "file")) {
            char fname[64];
            if (sscanf(p, "file %*s %*u %63s", fname) == 1) {
                int k;
                for (k = 0; k < d->nfiles; k++)
                    if (!strcmp(d->files[k].name, fname))
                        break;
                if (k == d->nfiles && k < 16) {
                    d->nfiles++;
                    snprintf(d->files[k].name, sizeof d->files[k].name, "%s", fname);
                    d->files[k].data = NULL;
                }
                if (k < 16) {
                    free(d->files[k].data);
                    d->files[k].data = xstrdup(chunk);
                }
            }
        } else if (d && !strcmp(tag, "startup")) {
            free(d->startup);
            d->startup = xstrdup(chunk);
        } else if (d && !strcmp(tag, "vlans")) {
            for (int id = 0; id <= MAX_VLAN; id++) {
                free(d->vlan_name[id]);
                d->vlan_name[id] = NULL;
            }
            for (char *l = chunk, *nx; l && *l; l = nx) {
                nx = strchr(l, '\n');
                if (nx)
                    *nx++ = '\0';
                int id;
                char nm[64];
                if (sscanf(l, "%d %63s", &id, nm) == 2 && id >= 1 && id <= MAX_VLAN)
                    d->vlan_name[id] = xstrdup(nm);
            }
        }
        free(chunk);
        p = body + n;
        if (*p == '\n')
            p++;
    }
    for (int i = 0; i < LAB.ndev; i++)
        LAB.devs[i].config_changed = 0;
    free(text);
    ospf_forget();
    return 0;
}
