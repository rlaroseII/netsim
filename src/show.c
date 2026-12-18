/*
 * show commands, in the layouts IOS prints, and the running-config.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

int cdp_neighbor(const Device *d, int i, const Device **nd, int *nif);

/* --- small things ---------------------------------------------------------------------------- */

static const char *status_str(const Device *d, int i)
{
    if (d->ifs[i].shutdown)
        return "administratively down";
    return if_link_up(d, i) ? "up" : "down";
}

/* 1-3,10,20 */
static void vlan_list_str(const unsigned char *set, int (*keep)(const Device *, int), const Device *d, Buf *b)
{
    int first = 1;
    for (int v = 1; v <= MAX_VLAN; v++) {
        if (!set[v] || (keep && !keep(d, v)))
            continue;
        int e = v;
        while (e + 1 <= MAX_VLAN && set[e + 1] && (!keep || keep(d, e + 1)))
            e++;
        buf_printf(b, "%s%d", first ? "" : ",", v);
        if (e > v)
            buf_printf(b, "-%d", e);
        first = 0;
        v = e;
    }
    if (first)
        buf_adds(b, "none");
}

static int all_allowed(const unsigned char *a)
{
    for (int v = 1; v <= MAX_VLAN; v++)
        if (!a[v])
            return 0;
    return 1;
}

static const char *cdp_ifname(const char *name, char *buf)
{
    /* Gig 0/0, Fas 0/1 */
    const char *p = name;
    while (*p && !(*p >= '0' && *p <= '9'))
        p++;
    snprintf(buf, 24, "%.3s %s", name, p);
    return buf;
}

/* --- running-config -------------------------------------------------------------------------------- */

void acl_config_text(Buf *b, const Device *d);
void nat_config_text(Buf *b, const Device *d);

static void line_text(Buf *b, const Device *d, const Line *l, const char *head, int vty_default_login)
{
    buf_printf(b, "%s\n", head);
    if (l->access_class[0])
        buf_printf(b, " access-class %s in\n", l->access_class);
    if (l->exec_timeout_min != 10 || l->exec_timeout_sec)
        buf_printf(b, " exec-timeout %d %d\n", l->exec_timeout_min, l->exec_timeout_sec);
    if (l->password) {
        if (l->pw_enc) {
            char e[256];
            type7_encode(l->password, e, sizeof e);
            buf_printf(b, " password 7 %s\n", e);
        } else
            buf_printf(b, " password %s\n", l->password);
    }
    if (l->logging_sync)
        buf_adds(b, " logging synchronous\n");
    if (l->auth_list[0])
        buf_printf(b, " login authentication %s\n", l->auth_list);
    if (d->aaa) {
        /* under aaa new-model the line's login is its list's */
    } else if (l->login == 2)
        buf_adds(b, " login local\n");
    else if (l->login == 1 || (vty_default_login && !l->no_login))
        buf_adds(b, " login\n");
    else if (vty_default_login)
        buf_adds(b, " no login\n");
    (void)0;
    if (vty_default_login && !(l->transport_ssh && l->transport_telnet)) {
        if (l->transport_ssh && !l->transport_telnet)
            buf_adds(b, " transport input ssh\n");
        else if (!l->transport_ssh && l->transport_telnet)
            buf_adds(b, " transport input telnet\n");
        else
            buf_adds(b, " transport input none\n");
    }
    (void)d;
}

static void iface_text(Buf *b, const Device *d, int i)
{
    const Iface *f = &d->ifs[i];
    buf_printf(b, "interface %s\n", f->name);
    if (f->description)
        buf_printf(b, " description %s\n", f->description);
    if (d->type == DEV_SWITCH && (f->kind == IF_PHYS || f->kind == IF_PO)) {
        if (f->access_vlan != 1)
            buf_printf(b, " switchport access vlan %d\n", f->access_vlan);
        if (f->native_vlan != 1)
            buf_printf(b, " switchport trunk native vlan %d\n", f->native_vlan);
        if (!all_allowed(f->allowed)) {
            Buf l = {0};
            vlan_list_str(f->allowed, NULL, d, &l);
            buf_printf(b, " switchport trunk allowed vlan %s\n", l.s);
            buf_free(&l);
        }
        if (f->sw_mode == SW_ACCESS)
            buf_adds(b, " switchport mode access\n");
        else if (f->sw_mode == SW_TRUNK)
            buf_adds(b, " switchport mode trunk\n");
        else if (f->sw_mode == SW_DYN_DESIRABLE)
            buf_adds(b, " switchport mode dynamic desirable\n");
        if (f->nonegotiate)
            buf_adds(b, " switchport nonegotiate\n");
        l2_if_text(b, d, i);
        snoop_if_text(b, d, i);
        raguard_if_text(b, d, i);
        if (f->shutdown)
            buf_adds(b, " shutdown\n");
        if (f->duplex[0])
            buf_printf(b, " duplex %s\n", f->duplex);
        if (f->speed[0])
            buf_printf(b, " speed %s\n", f->speed);
        buf_adds(b, "!\n");
        return;
    }
    if (f->kind == IF_SUB && f->encap_vlan)
        buf_printf(b, " encapsulation dot1Q %d%s\n", f->encap_vlan, f->encap_native ? " native" : "");
    if (f->ip_dhcp) {
        buf_adds(b, " ip address dhcp\n");
    } else if (f->ip_set) {
        char ip[16], m[16];
        ip_str(f->ip, ip);
        ip_str(f->mask, m);
        buf_printf(b, " ip address %s %s\n", ip, m);
    } else
        buf_adds(b, " no ip address\n");
    for (int k = 0; k < 4 && f->helper[k][0]; k++)
        buf_printf(b, " ip helper-address %s\n", f->helper[k]);
    if (f->acl_in[0])
        buf_printf(b, " ip access-group %s in\n", f->acl_in);
    if (f->acl_out[0])
        buf_printf(b, " ip access-group %s out\n", f->acl_out);
    if (f->nat)
        buf_printf(b, " ip nat %s\n", f->nat == NAT_INSIDE ? "inside" : "outside");
    ospf_if_text(b, d, i);
    hsrp_if_text(b, d, i);
    vrrp_if_text(b, d, i);
    if (f->shutdown)
        buf_adds(b, " shutdown\n");
    if (f->kind == IF_PHYS && d->type == DEV_ROUTER) {
        buf_printf(b, " duplex %s\n", f->duplex[0] ? f->duplex : "auto");
        buf_printf(b, " speed %s\n", f->speed[0] ? f->speed : "auto");
    }
    v6_if_text(b, d, i);
    ospf6_if_text(b, d, i);
    if (f->unreach_off)
        buf_adds(b, " no ip unreachables\n");
    if (f->cdp_off)
        buf_adds(b, " no cdp enable\n");
    buf_adds(b, "!\n");
}

char *config_text(Device *d)
{
    Buf b = {0};
    int sw = d->type == DEV_SWITCH;
    buf_adds(&b, "!\n");
    buf_printf(&b, "version %s\n", sw ? "15.0" : "15.2");
    if (sw)
        buf_adds(&b, "no service pad\n");
    buf_adds(&b, "service timestamps debug datetime msec\nservice timestamps log datetime msec\n");
    buf_printf(&b, "%sservice password-encryption\n", d->password_encryption ? "" : "no ");
    buf_printf(&b, "!\nhostname %s\n!\nboot-start-marker\nboot-end-marker\n!\n", d->hostname);
    logging_top_text(&b, d);
    if (d->enable_secret || d->enable_password) {
        if (d->enable_secret)
            buf_printf(&b, "enable secret 5 %s\n", d->enable_secret);
        if (d->enable_password) {
            if (d->enable_password_enc) {
                char e[256];
                type7_encode(d->enable_password, e, sizeof e);
                buf_printf(&b, "enable password 7 %s\n", e);
            } else
                buf_printf(&b, "enable password %s\n", d->enable_password);
        }
        buf_adds(&b, "!\n");
    }
    aaa_text(&b, d);
    clock_text(&b, d);
    login_text(&b, d);
    users_config_text(&b, d);
    if (d->nexcl || d->npools || d->dhcp_service_off)
        buf_adds(&b, "!\n");
    dhcp_config_text(&b, d);
    if (sw)
        buf_adds(&b, "system mtu routing 1500\n");
    buf_adds(&b, "!\n");
    if (!d->domain_lookup)
        buf_adds(&b, sw ? "no ip domain-lookup\n" : "no ip domain lookup\n");
    if (d->domain_name)
        buf_printf(&b, sw ? "ip domain-name %s\n" : "ip domain name %s\n", d->domain_name);
    dns_text(&b, d);
    if (d->scp_server)
        buf_adds(&b, "ip scp server enable\n");
    if (sw) {
        snoop_text(&b, d);
        raguard_text(&b, d);
    }
    if (!sw)
        buf_adds(&b, d->v6_routing ? "ip cef\nipv6 unicast-routing\nipv6 cef\n" : "ip cef\nno ipv6 cef\n");
    buf_adds(&b, "!\n");
    if (!d->cdp)
        buf_adds(&b, "no cdp run\n!\n");
    if (d->lldp)
        buf_adds(&b, "lldp run\n!\n");
    if (sw) {
        stp_config_text(&b, d);
        buf_adds(&b, "!\nvlan internal allocation policy ascending\n!\n");
    }
    /* loopbacks, then physical ports (each with its subinterfaces), then the rest */
    for (int pass = 0; pass < 3; pass++)
        for (int i = 0; i < d->nif; i++) {
            const Iface *f = &d->ifs[i];
            int p = f->kind == IF_LOOP || f->kind == IF_PO ? 0 : f->kind == IF_PHYS ? 1 : f->kind == IF_SUB ? -1 : 2;
            if (!f->exists || p != pass)
                continue;
            iface_text(&b, d, i);
            if (pass == 1)
                for (int k = 0; k < d->nif; k++)
                    if (d->ifs[k].exists && d->ifs[k].kind == IF_SUB && d->ifs[k].parent == i)
                        iface_text(&b, d, k);
        }
    if (sw) {
        if (d->default_gw) {
            char g[16];
            ip_str(d->default_gw, g);
            buf_printf(&b, "ip default-gateway %s\n", g);
        }
        buf_adds(&b, "ip http server\nip http secure-server\n!\n");
        if (d->nacl) {
            acl_config_text(&b, d);
            buf_adds(&b, "!\n");
        }
        logging_host_text(&b, d);
        snmp_text(&b, d);
    } else {
        ospf_text(&b, d);
        ospf6_text(&b, d);
        buf_adds(&b, "ip forward-protocol nd\n!\nno ip http server\nno ip http secure-server\n!\n");
        nat_config_text(&b, d);
        for (int i = 0; i < d->nroutes; i++) {
            const StaticRoute *r = &d->routes[i];
            char n[16], m[16], h[16];
            ip_str(r->net, n);
            ip_str(r->mask, m);
            ip_str(r->nexthop, h);
            buf_printf(&b, "ip route %s %s", n, m);
            if (r->ifidx >= 0)
                buf_printf(&b, " %s", d->ifs[r->ifidx].name);
            if (r->nexthop)
                buf_printf(&b, " %s", h);
            if (r->ad != 1)
                buf_printf(&b, " %d", r->ad);
            buf_adds(&b, "\n");
        }
        if (d->nroutes || d->nnat_rules || d->nnat_static || d->nnat_pools)
            buf_adds(&b, "!\n");
        if (d->nr6) {
            v6_route_text(&b, d);
            buf_adds(&b, "!\n");
        }
        if (d->nacl) {
            acl_config_text(&b, d);
            buf_adds(&b, "!\n");
        }
        logging_host_text(&b, d);
        snmp_text(&b, d);
        buf_adds(&b, "control-plane\n!\n");
    }
    if (d->naaa_srv || d->tacacs_key[0] || d->radius_key[0]) {
        aaa_server_text(&b, d);
        buf_adds(&b, "!\n");
    }
    if (d->banner_motd)
        buf_printf(&b, "banner motd ^C%s^C\n", d->banner_motd);
    buf_adds(&b, "!\n");
    line_text(&b, d, &d->con, "line con 0", 0);
    if (!sw)
        buf_adds(&b, "line aux 0\n");
    line_text(&b, d, &d->vty, "line vty 0 4", 1);
    if (sw)
        line_text(&b, d, &d->vty, "line vty 5 15", 1);
    buf_adds(&b, "!\n");
    if (!sw)
        buf_adds(&b, "scheduler allocate 20000 1000\n");
    ntp_text(&b, d);
    buf_adds(&b, "!\nend\n");
    return buf_take(&b);
}

int sh_run(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    char *t = config_text(s->dev);
    outf(s, "Building configuration...\n\nCurrent configuration : %zu bytes\n%s\n", strlen(t), t);
    free(t);
    return 0;
}

int sh_run_if(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    int i = if_find(s->dev, v[3]);
    if (i < 0)
        return 0;
    Buf b = {0};
    iface_text(&b, s->dev, i);
    /* without the trailing "!" */
    if (b.len >= 2)
        b.s[b.len - 2] = '\0';
    outf(s, "Building configuration...\n\nCurrent configuration : %zu bytes\n!\n%send\n\n", strlen(b.s) + 1, b.s);
    buf_free(&b);
    return 0;
}

int sh_start(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    if (!d->startup) {
        out(s, "startup-config is not present\n");
        return 0;
    }
    outf(s, "Using %zu out of %d bytes\n%s\n", strlen(d->startup), d->type == DEV_SWITCH ? 65536 : 262136,
         d->startup);
    return 0;
}

/* --- interfaces ------------------------------------------------------------------------------------ */

int sh_ip_int_brief(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    int w = d->type == DEV_SWITCH ? 22 : 26;
    outf(s, "%-*s %-15s %-3s %-6s %-21s %s\n", w, "Interface", "IP-Address", "OK?", "Method", "Status", "Protocol");
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            if (!f->exists || f->kind == IF_NIC)
                continue;
            /* a 2960 lists its VLAN interfaces first */
            int first = d->type == DEV_SWITCH ? f->kind == IF_SVI : 1;
            if (first != (pass == 0))
                continue;
            char ip[16] = "unassigned";
            if (f->ip_set)
                ip_str(f->ip, ip);
            const char *m = f->ip_set == 3 ? "DHCP" : f->ip_set == 2 ? "NVRAM" : f->ip_set ? "manual" : f->ip_dhcp ? "DHCP" : "unset";
            outf(s, "%-*s %-15s %-3s %-6s %-21s %-8s\n", w, f->name, ip, "YES", m, status_str(d, i),
                 if_up(d, i) ? "up" : "down");
        }
    return 0;
}

static const char *media(const Device *d, const Iface *f)
{
    (void)d;
    return !strncmp(f->name, "Gig", 3) ? "1000" : "100";
}

static void show_one_if(Session *s, int i)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[i];
    char mac[16];
    mac_str(f->mac, mac);
    if (f->errdis[0])
        outf(s, "%s is down, line protocol is down (err-disabled) \n", f->name);
    else
        outf(s, "%s is %s, line protocol is %s \n", f->name, status_str(d, i), if_up(d, i) ? "up" : "down");
    const char *hw = f->kind == IF_LOOP ? "Loopback" : f->kind == IF_SVI ? "EtherSVI"
                     : d->type == DEV_ROUTER ? "CN Gigabit Ethernet"
                     : !strncmp(f->name, "Gig", 3) ? "Gigabit Ethernet" : "Fast Ethernet";
    if (f->kind == IF_LOOP)
        outf(s, "  Hardware is %s\n", hw);
    else
        outf(s, "  Hardware is %s, address is %s (bia %s)\n", hw, mac, mac);
    if (f->description)
        outf(s, "  Description: %s\n", f->description);
    if (f->ip_set) {
        char ip[16];
        ip_str(f->ip, ip);
        outf(s, "  Internet address is %s/%d\n", ip, mask_len(f->mask));
    }
    int gig = !strncmp(f->name, "Gig", 3);
    outf(s, "  MTU 1500 bytes, BW %s Kbit/sec, DLY %s usec, \n", f->kind == IF_LOOP ? "8000000" : gig ? "1000000" : "100000",
         f->kind == IF_LOOP ? "5000" : gig ? "10" : "100");
    out(s, "     reliability 255/255, txload 1/255, rxload 1/255\n");
    if (f->kind == IF_SUB)
        outf(s, "  Encapsulation 802.1Q Virtual LAN, Vlan ID  %d.\n", f->encap_vlan);
    else
        outf(s, "  Encapsulation ARPA, loopback not set\n");
    if (f->kind == IF_PHYS) {
        out(s, "  Keepalive set (10 sec)\n");
        int up = if_link_up(d, i);
        const char *dup = f->duplex[0] && strcmp(f->duplex, "auto") ? (!strcmp(f->duplex, "full") ? "Full-duplex" : "Half-duplex")
                          : up ? (eff_duplex_full(d, i) ? "Full-duplex" : "Half-duplex") : "Auto-duplex";
        const char *spd = f->speed[0] ? f->speed : up ? media(d, f) : NULL;
        if (spd)
            outf(s, "  %s, %sMb/s, media type is 10/100%sBaseTX\n", dup, spd, gig ? "/1000" : "");
        else
            outf(s, "  %s, Auto-speed, media type is 10/100%sBaseTX\n", dup, gig ? "/1000" : "");
        out(s, "  input flow-control is off, output flow-control is unsupported \n");
        out(s, "  ARP type: ARPA, ARP Timeout 04:00:00\n");
        out(s, "  Last input never, output never, output hang never\n"
               "  Last clearing of \"show interface\" counters never\n"
               "  Input queue: 0/75/0/0 (size/max/drops/flushes); Total output drops: 0\n"
               "  Queueing strategy: fifo\n"
               "  Output queue: 0/40 (size/max)\n"
               "  5 minute input rate 0 bits/sec, 0 packets/sec\n"
               "  5 minute output rate 0 bits/sec, 0 packets/sec\n");
        /* a duplex mismatch: the half side counts late collisions, the full side CRC errors */
        long e = 0;
        if (duplex_mismatch(d, i))
            e = 7 + 3 * (long)(f->duplex_since ? time(NULL) - f->duplex_since : 0);
        int half = !eff_duplex_full(d, i);
        long crc = e && !half ? e : 0, late = e && half ? e : 0;
        outf(s, "     %ld packets input, %ld bytes, 0 no buffer\n", 40 + 2 * e, (40 + 2 * e) * 64);
        outf(s, "     Received 12 broadcasts (0 multicasts)\n"
                "     %ld runts, 0 giants, 0 throttles \n"
                "     %ld input errors, %ld CRC, %ld frame, 0 overrun, 0 ignored\n"
                "     0 watchdog, 0 multicast, 0 pause input\n"
                "     0 input packets with dribble condition detected\n",
             crc / 3, crc, crc, crc / 2);
        outf(s, "     %ld packets output, %ld bytes, 0 underruns\n"
                "     %ld output errors, %ld collisions, 0 interface resets\n"
                "     0 unknown protocol drops\n"
                "     0 babbles, %ld late collision, 0 deferred\n",
             40 + e, (40 + e) * 64, late, late * 2, late);
        out(s, 
               "     0 lost carrier, 0 no carrier, 0 pause output\n"
               "     0 output buffer failures, 0 output buffers swapped out\n");
    } else {
        out(s, "  ARP type: ARPA, ARP Timeout 04:00:00\n");
        out(s, "  Last input never, output never, output hang never\n"
               "  Last clearing of \"show interface\" counters never\n");
    }
}

int sh_interfaces(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (n == 3) {
        int i = if_find(d, v[2]);
        if (i >= 0)
            show_one_if(s, i);
        return 0;
    }
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists && d->ifs[i].kind != IF_NIC)
            show_one_if(s, i);
    return 0;
}

static void show_ip_if(Session *s, int i)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[i];
    if (f->errdis[0])
        outf(s, "%s is down, line protocol is down (err-disabled) \n", f->name);
    else
        outf(s, "%s is %s, line protocol is %s \n", f->name, status_str(d, i), if_up(d, i) ? "up" : "down");
    if (!f->ip_set) {
        out(s, "  Internet protocol processing disabled\n");
        return;
    }
    char ip[16];
    ip_str(f->ip, ip);
    outf(s, "  Internet address is %s/%d\n", ip, mask_len(f->mask));
    out(s, "  Broadcast address is 255.255.255.255\n");
    outf(s, "  Address determined by %s\n", f->ip_dhcp ? "DHCP" : "non-volatile memory");
    out(s, "  MTU is 1500 bytes\n");
    if (!f->helper[0][0])
        out(s, "  Helper address is not set\n");
    else {
        int nh = 0;
        while (nh < 4 && f->helper[nh][0])
            nh++;
        outf(s, "  Helper address%s %s", nh > 1 ? "es are" : " is", f->helper[0]);
        for (int k = 1; k < nh; k++)
            outf(s, "\n                    %s", f->helper[k]);
        out(s, "\n");
    }
    out(s, "  Directed broadcast forwarding is disabled\n");
    long area;
    if (d->ospf.pid && ospf_enabled_if(d, i, &area))
        out(s, "  Multicast reserved groups joined: 224.0.0.5 224.0.0.6\n");
    out(s, "  Outgoing Common access list is not set \n");
    outf(s, "  Outgoing access list is %s\n", f->acl_out[0] ? f->acl_out : "not set");
    out(s, "  Inbound Common access list is not set \n");
    outf(s, "  Inbound  access list is %s\n", f->acl_in[0] ? f->acl_in : "not set");
    out(s, "  Proxy ARP is enabled\n"
           "  Local Proxy ARP is disabled\n"
           "  Security level is default\n"
           "  Split horizon is enabled\n"
           "  ICMP redirects are always sent\n");
    outf(s, "  ICMP unreachables are %s sent\n", f->unreach_off ? "never" : "always");
    out(s, "  ICMP mask replies are never sent\n"
           "  IP fast switching is enabled\n"
           "  IP Flow switching is disabled\n"
           "  IP CEF switching is enabled\n"
           "  IP CEF switching turbo vector\n"
           "  IP Null turbo vector\n"
           "  Associated unicast routing topologies:\n"
           "        Topology \"base\", operation state is ");
    out(s, if_up(d, i) ? "UP\n" : "DOWN\n");
    out(s, "  IP multicast fast switching is enabled\n"
           "  IP multicast distributed fast switching is disabled\n"
           "  IP route-cache flags are Fast, CEF\n"
           "  Router Discovery is disabled\n"
           "  IP output packet accounting is disabled\n"
           "  IP access violation accounting is disabled\n"
           "  TCP/IP header compression is disabled\n"
           "  RTP/IP header compression is disabled\n"
           "  Probe proxy name replies are disabled\n"
           "  Policy routing is disabled\n");
    if (f->nat == NAT_INSIDE || f->nat == NAT_OUTSIDE)
        outf(s, "  Network address translation is enabled, interface in domain %s\n",
             f->nat == NAT_INSIDE ? "inside" : "outside");
    else
        out(s, "  Network address translation is disabled\n");
    out(s, "  BGP Policy Mapping is disabled\n"
           "  Input features: MCI Check\n"
           "  IPv4 WCCP Redirect outbound is disabled\n"
           "  IPv4 WCCP Redirect inbound is disabled\n"
           "  IPv4 WCCP Redirect exclude is disabled\n");
}

int sh_ip_interface(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (n == 4) {
        int i = if_find(d, v[3]);
        if (i >= 0)
            show_ip_if(s, i);
        return 0;
    }
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].exists && d->ifs[i].kind != IF_NIC)
            show_ip_if(s, i);
    return 0;
}

int sh_int_desc(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    outf(s, "%-30s %-14s %-8s %s\n", "Interface", "Status", "Protocol", "Description");
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        if (!f->exists || f->kind == IF_NIC)
            continue;
        const char *st = f->shutdown ? "admin down" : if_link_up(d, i) ? "up" : "down";
        outf(s, "%-30s %-14s %-8s %s\n", f->shortname, st, if_up(d, i) ? "up" : "down",
             f->description ? f->description : "");
    }
    return 0;
}

int sh_int_status(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    outf(s, "\n%-9s %-18s %-12s %-10s %6s %6s %s\n", "Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type ");
    for (int i = 0; i < d->nif; i++) {
        Iface *f = &d->ifs[i];
        if (f->kind != IF_PHYS)
            continue;
        int up = if_link_up(d, i);
        const char *st = f->errdis[0] ? "err-disabled" : f->shutdown ? "disabled" : up ? "connected" : "notconnect";
        if (up && sw_oper_mode(d, i) == SW_ACCESS && !vlan_exists(d, f->access_vlan))
            st = "inactive";
        char vl[12];
        if (sw_oper_mode(d, i) == SW_TRUNK && up)
            snprintf(vl, sizeof vl, "trunk");
        else
            snprintf(vl, sizeof vl, "%d", f->access_vlan);
        int gig = !strncmp(f->name, "Gig", 3);
        char dup[8], spd[8];
        if (f->duplex[0])
            snprintf(dup, sizeof dup, "%s", f->duplex);
        else
            snprintf(dup, sizeof dup, "%s", up ? (eff_duplex_full(d, i) ? "a-full" : "a-half") : "auto");
        if (f->speed[0])
            snprintf(spd, sizeof spd, "%s", f->speed);
        else if (up)
            snprintf(spd, sizeof spd, "a-%s", gig ? "1000" : "100");
        else
            snprintf(spd, sizeof spd, "auto");
        char name[19];
        snprintf(name, sizeof name, "%s", f->description ? f->description : "");
        outf(s, "%-9s %-18s %-12s %-10s %6s %6s %s\n", f->shortname, name, st, vl, dup, spd,
             gig ? "10/100/1000BaseTX" : "10/100BaseTX");
    }
    return 0;
}

static int active_vlan(const Device *d, int v)
{
    return vlan_exists(d, v) && (v < 1002 || v > 1005);
}

/* a trunk as show interfaces trunk lists it: a bundle by its Port-channel, its members not at all;
 * *m is the interface whose state counts (a Port-channel's first bundled member) */
static int trunk_row(Device *d, int i, int *m)
{
    Iface *f = &d->ifs[i];
    *m = i;
    if (f->kind == IF_PO) {
        int n = atoi(f->name + 12);
        *m = -1;
        for (int k = 0; k < d->nif && *m < 0; k++)
            if (d->ifs[k].chan == n && ec_bundled(d, k))
                *m = k;
        return *m >= 0 && if_up(d, *m) && sw_oper_mode(d, *m) == SW_TRUNK;
    }
    return f->kind == IF_PHYS && !(f->chan && ec_bundled(d, i)) && if_up(d, i) && sw_oper_mode(d, i) == SW_TRUNK;
}

int sh_int_trunk(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    int any = 0, m;
    for (int i = 0; i < d->nif; i++)
        if (trunk_row(d, i, &m))
            any = 1;
    if (!any)
        return 0;
    static const char *modes[] = { "off", "on", "auto", "desirable" };
    outf(s, "\n%-12s%-17s%-15s%-14s%s\n", "Port", "Mode", "Encapsulation", "Status", "Native vlan");
    for (int i = 0; i < d->nif; i++) {
        if (!trunk_row(d, i, &m))
            continue;
        Iface *f = &d->ifs[m];
        outf(s, "%-12s%-17s%-15s%-14s%d\n", d->ifs[i].shortname, f->nonegotiate ? "on" : modes[f->sw_mode],
             "802.1q", "trunking", f->native_vlan);
    }
    const char *heads[] = { "Vlans allowed on trunk", "Vlans allowed and active in management domain",
                            "Vlans in spanning tree forwarding state and not pruned" };
    for (int h = 0; h < 3; h++) {
        outf(s, "\n%-12s%s\n", "Port", heads[h]);
        for (int i = 0; i < d->nif; i++) {
            if (!trunk_row(d, i, &m))
                continue;
            Buf b = {0};
            vlan_list_str(d->ifs[m].allowed, h ? active_vlan : NULL, d, &b);
            outf(s, "%-12s%s\n", d->ifs[i].shortname, b.s);
            buf_free(&b);
        }
    }
    return 0;
}

static void switchport_one(Session *s, int i)
{
    Device *d = s->dev;
    Iface *f = &d->ifs[i];
    static const char *admin[] = { "static access", "trunk", "dynamic auto", "dynamic desirable" };
    int up = if_link_up(d, i);
    int om = sw_oper_mode(d, i);
    outf(s, "Name: %s\n", f->shortname);
    out(s, "Switchport: Enabled\n");
    outf(s, "Administrative Mode: %s\n", admin[f->sw_mode]);
    outf(s, "Operational Mode: %s\n", !up ? "down" : om == SW_TRUNK ? "trunk" : "static access");
    out(s, "Administrative Trunking Encapsulation: dot1q\n");
    if (up)
        outf(s, "Operational Trunking Encapsulation: %s\n", om == SW_TRUNK ? "dot1q" : "native");
    outf(s, "Negotiation of Trunking: %s\n", f->nonegotiate || f->sw_mode == SW_ACCESS ? "Off" : "On");
    outf(s, "Access Mode VLAN: %d (%s)\n", f->access_vlan,
         vlan_exists(d, f->access_vlan) ? d->vlan_name[f->access_vlan] : "Inactive");
    outf(s, "Trunking Native Mode VLAN: %d (%s)\n", f->native_vlan,
         vlan_exists(d, f->native_vlan) ? d->vlan_name[f->native_vlan] : "Inactive");
    out(s, "Administrative Native VLAN tagging: enabled\nVoice VLAN: none\n"
           "Administrative private-vlan host-association: none \n"
           "Administrative private-vlan mapping: none \n"
           "Administrative private-vlan trunk native VLAN: none\n"
           "Administrative private-vlan trunk Native VLAN tagging: enabled\n"
           "Administrative private-vlan trunk encapsulation: dot1q\n"
           "Administrative private-vlan trunk normal VLANs: none\n"
           "Administrative private-vlan trunk associations: none\n"
           "Administrative private-vlan trunk mappings: none\n"
           "Operational private-vlan: none\n");
    Buf b = {0};
    if (all_allowed(f->allowed))
        buf_adds(&b, "ALL");
    else
        vlan_list_str(f->allowed, NULL, d, &b);
    outf(s, "Trunking VLANs Enabled: %s\n", b.s);
    buf_free(&b);
    out(s, "Pruning VLANs Enabled: 2-1001\nCapture Mode Disabled\nCapture VLANs Allowed: ALL\n\n"
           "Protected: false\nUnknown unicast blocked: disabled\nUnknown multicast blocked: disabled\n"
           "Appliance trust: none\n");
}

int sh_int_switchport(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (n == 4) {
        int i = if_find(d, v[2]);
        if (i >= 0 && d->ifs[i].kind == IF_PHYS)
            switchport_one(s, i);
        return 0;
    }
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].kind == IF_PHYS)
            switchport_one(s, i);
    return 0;
}

/* --- VLANs and MACs --------------------------------------------------------------------------------- */

int sh_vlan(Session *s, char **v, int n, int neg)
{
    (void)v, (void)neg;
    Device *d = s->dev;
    out(s, "\nVLAN Name                             Status    Ports\n"
           "---- -------------------------------- --------- -------------------------------\n");
    for (int id = 1; id <= MAX_VLAN; id++) {
        if (!d->vlan_name[id])
            continue;
        const char *st = id >= 1002 && id <= 1005 ? "act/unsup" : "active";
        Buf line = {0};
        buf_printf(&line, "%-4d %-32s %-9s ", id, d->vlan_name[id], st);
        int col = 0;
        for (int i = 0; i < d->nif; i++) {
            Iface *f = &d->ifs[i];
            if (f->kind != IF_PHYS || f->access_vlan != id)
                continue;
            if (if_link_up(d, i) && sw_oper_mode(d, i) == SW_TRUNK)
                continue;
            if (col == 4) {
                buf_adds(&line, "\n                                                ");
                col = 0;
            }
            buf_printf(&line, "%s%s", col ? ", " : "", f->shortname);
            col++;
        }
        outf(s, "%s\n", line.s);
        buf_free(&line);
    }
    if (n == 3)
        return 0;
    out(s, "\nVLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2\n"
           "---- ----- ---------- ----- ------ ------ -------- ---- -------- ------ ------\n");
    for (int id = 1; id <= MAX_VLAN; id++) {
        if (!d->vlan_name[id])
            continue;
        const char *type = id == 1002 ? "fddi" : id == 1003 ? "tr" : id == 1004 ? "fdnet" : id == 1005 ? "trnet" : "enet";
        outf(s, "%-4d %-5s %-10d %-5d -      -      -        %-4s -        0      0   \n", id, type, 100000 + id,
             1500, id == 1004 ? "ieee" : id == 1005 ? "ibm" : "-");
    }
    out(s, "\nRemote SPAN VLANs\n------------------------------------------------------------------------------\n\n\n"
           "Primary Secondary Type              Ports\n"
           "------- --------- ----------------- ------------------------------------------\n\n");
    return 0;
}

int sh_mac(Session *s, char **v, int n, int neg)
{
    (void)v, (void)neg;
    Device *d = s->dev;
    out(s, "          Mac Address Table\n-------------------------------------------\n\n"
           "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n");
    int total = 0;
    if (n == 3) {
        static const char *cpu[] = { "0100.0ccc.cccc", "0100.0ccc.cccd" };
        for (int k = 0; k < 2; k++, total++)
            outf(s, " All    %s    STATIC      CPU\n", cpu[k]);
        for (int k = 0; k <= 0x10; k++, total++)
            outf(s, " All    0180.c200.%04x    STATIC      CPU\n", k);
        out(s, " All    ffff.ffff.ffff    STATIC      CPU\n");
        total++;
    }
    /* by VLAN, then address */
    for (int vl = 1; vl <= MAX_VLAN; vl++)
        for (int i = 0; i < d->nmacs; i++) {
            MacEntry *e = &d->macs[i];
            if (e->vlan != vl)
                continue;
            char m[16];
            mac_str(e->mac, m);
            outf(s, "%4d    %s    DYNAMIC     %s\n", e->vlan, m, d->ifs[e->ifidx].shortname);
            total++;
        }
    outf(s, "Total Mac Addresses for this criterion: %d\n", total);
    return 0;
}

int sh_arp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    out(s, "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n");
    /* own addresses and learned ones, by address */
    uint32_t ips[512];
    int kind[512], idx[512], k = 0;
    for (int i = 0; i < d->nif && k < 512; i++)
        if (d->ifs[i].exists && d->ifs[i].ip_set && if_up(d, i) && d->ifs[i].kind != IF_LOOP) {
            ips[k] = d->ifs[i].ip;
            kind[k] = 0;
            idx[k++] = i;
        }
    for (int i = 0; i < d->narp && k < 512; i++) {
        ips[k] = d->arp[i].ip;
        kind[k] = 1;
        idx[k++] = i;
    }
    for (int a = 0; a < k; a++)
        for (int b = a + 1; b < k; b++)
            if (ips[b] < ips[a]) {
                uint32_t t = ips[a];
                ips[a] = ips[b];
                ips[b] = t;
                int x = kind[a];
                kind[a] = kind[b];
                kind[b] = x;
                x = idx[a];
                idx[a] = idx[b];
                idx[b] = x;
            }
    time_t now = time(NULL);
    for (int a = 0; a < k; a++) {
        char ip[16], m[16], age[24];
        ip_str(ips[a], ip);
        int ifi;
        if (kind[a] == 0) {
            ifi = idx[a];
            mac_str(d->ifs[ifi].mac, m);
            snprintf(age, sizeof age, "-");
        } else {
            ArpEntry *e = &d->arp[idx[a]];
            ifi = e->ifidx;
            mac_str(e->mac, m);
            snprintf(age, sizeof age, "%ld", (long)((now - e->when) / 60));
        }
        outf(s, "%-10s%-16s%9s   %-14s  %-5s  %s\n", "Internet", ip, age, m, "ARPA", d->ifs[ifi].name);
    }
    return 0;
}

/* --- routing table -------------------------------------------------------------------------------------- */

static uint32_t classful(uint32_t net)
{
    uint32_t a = net >> 24;
    return a < 128 ? 0xff000000u : a < 192 ? 0xffff0000u : a < 224 ? 0xffffff00u : 0xffffffffu;
}

static void route_age(time_t since, char *b, size_t n)
{
    long t = (long)(time(NULL) - since);
    if (t < 0)
        t = 0;
    if (t < 86400)
        snprintf(b, n, "%02ld:%02ld:%02ld", t / 3600, t / 60 % 60, t % 60);
    else
        snprintf(b, n, "%ldd%02ldh", t / 86400, t / 3600 % 24);
}

static void route_line(Session *s, Device *d, const Route *r, int sub, int show_len)
{
    char c[8];
    if (r->code == 'O')
        snprintf(c, sizeof c, "O%s%s", r->cand ? "*" : r->ia ? " " : "", r->e2 ? "E2" : r->ia ? "IA" : "");
    else
        snprintf(c, sizeof c, "%c%s", r->code, r->cand ? "*" : "");
    char ip[16], h[16];
    ip_str(r->net, ip);
    Buf b = {0};
    buf_printf(&b, "%-*s%s", sub ? 9 : 6, c, ip);
    if (show_len)
        buf_printf(&b, "/%d", mask_len(r->mask));
    if (r->code == 'O') {
        char age[24];
        route_age(r->since, age, sizeof age);
        size_t col = b.len + 1;
        ip_str(r->nh, h);
        buf_printf(&b, " [%d/%d] via %s, %s, %s", r->ad, r->metric, h, age, d->ifs[r->ifidx].name);
        for (int k = 0; k < r->nalt; k++) {
            ip_str(r->alt_nh[k], h);
            buf_printf(&b, "\n%*s[%d/%d] via %s, %s, %s", (int)col, "", r->ad, r->metric, h, age,
                       d->ifs[r->alt_if[k]].name);
        }
    } else if (r->code == 'S' && r->nh) {
        ip_str(r->nh, h);
        buf_printf(&b, " [%d/0] via %s", r->ad, h);
        if (r->ifidx >= 0)
            buf_printf(&b, ", %s", d->ifs[r->ifidx].name);
    } else {
        buf_printf(&b, " is directly connected, %s", r->ifidx >= 0 ? d->ifs[r->ifidx].name : "");
    }
    outf(s, "%s\n", b.s);
    buf_free(&b);
}

/* show ip route A.B.C.D: the route the router would use for that address
 * (the longest prefix that holds it), in detail. */
static void route_entry(Session *s, Device *d, const Route *r)
{
    char net[16], h[16], age[24];
    ip_str(r->net, net);
    route_age(r->since, age, sizeof age);
    int len = mask_len(r->mask);
    outf(s, "Routing entry for %s/%d%s\n", net, len,
         len < mask_len(classful(r->net)) ? ", supernet" : "");
    const char *dev_if = r->ifidx >= 0 ? d->ifs[r->ifidx].name : "";
    if (r->code == 'C' || r->code == 'L') {
        outf(s, "  Known via \"connected\", distance 0, metric 0 (connected%s)\n",
             r->code == 'C' ? ", via interface" : "");
        out(s, "  Routing Descriptor Blocks:\n");
        outf(s, "  * directly connected, via %s\n", dev_if);
        out(s, "      Route metric is 0, traffic share count is 1\n");
        return;
    }
    if (r->code == 'S') {
        outf(s, "  Known via \"static\", distance %d, metric 0%s\n", r->ad,
             r->cand ? ", candidate default path" : "");
        out(s, "  Routing Descriptor Blocks:\n");
        if (r->nh) {
            ip_str(r->nh, h);
            outf(s, "  * %s%s%s\n", h, r->ifidx >= 0 ? ", via " : "", dev_if);
        } else {
            outf(s, "  * directly connected, via %s\n", dev_if);
        }
        out(s, "      Route metric is 0, traffic share count is 1\n");
        return;
    }
    outf(s, "  Known via \"ospf %d\", distance %d, metric %d%s%s\n", d->ospf.pid, r->ad,
         r->metric, r->e2 ? ", type extern 2, forward metric 1" : r->ia ? ", type inter area"
         : ", type intra area", r->cand ? ", candidate default path" : "");
    ip_str(r->nh, h);
    outf(s, "  Last update from %s on %s, %s ago\n", h, dev_if, age);
    out(s, "  Routing Descriptor Blocks:\n");
    for (int k = -1; k < r->nalt; k++) {
        uint32_t nh = k < 0 ? r->nh : r->alt_nh[k];
        int ifi = k < 0 ? r->ifidx : r->alt_if[k];
        ip_str(nh, h);
        outf(s, "  %c %s, %s ago, via %s\n", k < 0 ? '*' : ' ', h, age, d->ifs[ifi].name);
        outf(s, "      Route metric is %d, traffic share count is 1\n", r->metric);
    }
}

int sh_ip_route_addr(Session *s, char **v, int n, int neg)
{
    (void)n, (void)neg;
    Device *d = s->dev;
    uint32_t a;
    if (d->type != DEV_ROUTER || ip_parse(v[3], &a) != 0) {
        out(s, "% Network not in table\n");
        return 0;
    }
    Route rt[256];
    int nr = net_rib(d, rt, 256), best = -1;
    for (int i = 0; i < nr; i++)
        if ((a & rt[i].mask) == rt[i].net && (best < 0 || rt[i].mask > rt[best].mask))
            best = i;
    if (best < 0)
        out(s, "% Network not in table\n");
    else
        route_entry(s, d, &rt[best]);
    return 0;
}

int sh_ip_route(Session *s, char **v, int n, int neg)
{
    (void)neg;
    Device *d = s->dev;
    if (d->type != DEV_ROUTER) {
        if (d->default_gw) {
            char g[16];
            ip_str(d->default_gw, g);
            outf(s, "Default gateway is %s\n", g);
        } else
            out(s, "Default gateway is not set\n");
        out(s, "\nHost               Gateway           Last Use    Total Uses  Interface\n"
               "ICMP redirect cache is empty\n");
        return 0;
    }
    char filter = 0;
    if (n == 4)
        filter = v[3][0] == 's' ? 'S' : v[3][0] == 'o' ? 'O' : 'C';
    out(s, "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n"
           "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area \n"
           "       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n"
           "       E1 - OSPF external type 1, E2 - OSPF external type 2\n"
           "       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2\n"
           "       ia - IS-IS inter area, * - candidate default, U - per-user static route\n"
           "       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP\n"
           "       + - replicated route, % - next hop override\n\n");
    Route rt[256];
    int nr = net_rib(d, rt, 256);
    int def = -1;
    for (int i = 0; i < nr; i++)
        if (rt[i].mask == 0 && rt[i].net == 0)
            def = i;
    if (def >= 0) {
        char h[16];
        ip_str(rt[def].nh, h);
        outf(s, "Gateway of last resort is %s to network 0.0.0.0\n\n", rt[def].nh ? h : "0.0.0.0");
    } else
        out(s, "Gateway of last resort is not set\n\n");
    int ord[256];
    for (int i = 0; i < nr; i++)
        ord[i] = i;
    for (int a = 0; a < nr; a++)
        for (int b = a + 1; b < nr; b++) {
            int x = ord[a], y = ord[b];
            if (rt[y].net < rt[x].net || (rt[y].net == rt[x].net && rt[y].mask < rt[x].mask)) {
                ord[a] = y;
                ord[b] = x;
            }
        }
#define PICK(r) (!filter || (r).code == filter || (filter == 'C' && (r).code == 'L'))
    int done[256] = { 0 };
    for (int a = 0; a < nr; a++) {
        int i = ord[a];
        if (done[i])
            continue;
        uint32_t cm = classful(rt[i].net);
        if (rt[i].mask < cm) {
            if (PICK(rt[i]))
                route_line(s, d, &rt[i], 0, 1);
            done[i] = 1;
            continue;
        }
        /* everything in this classful network */
        uint32_t major = rt[i].net & cm;
        int grp[256], ng = 0;
        for (int b = a; b < nr; b++) {
            int j = ord[b];
            if (!done[j] && (rt[j].net & cm) == major && rt[j].mask >= cm)
                grp[ng++] = j;
        }
        uint32_t masks[32];
        int nm = 0;
        for (int g = 0; g < ng; g++) {
            int seen = 0;
            for (int q = 0; q < nm; q++)
                if (masks[q] == rt[grp[g]].mask)
                    seen = 1;
            if (!seen && nm < 32)
                masks[nm++] = rt[grp[g]].mask;
        }
        char mj[16];
        ip_str(major, mj);
        /* the header counts the whole table; a filter only picks the lines */
        int pick[256], np = 0;
        for (int g = 0; g < ng; g++)
            if (PICK(rt[grp[g]]))
                pick[np++] = grp[g];
        for (int g = 0; g < ng; g++)
            done[grp[g]] = 1;
        done[i] = 1;
        if (!np)
            continue;
        if (ng == 1 && rt[grp[0]].mask == cm) {
            route_line(s, d, &rt[grp[0]], 0, 1);
            continue;
        }
        if (nm == 1)
            outf(s, "      %s/%d is subnetted, %d subnet%s\n", mj, mask_len(cm), ng, ng == 1 ? "" : "s");
        else
            outf(s, "      %s/%d is variably subnetted, %d subnets, %d masks\n", mj, mask_len(cm), ng, nm);
        for (int g = 0; g < np; g++)
            route_line(s, d, &rt[pick[g]], 1, nm > 1);
    }
#undef PICK
    return 0;
}

/* --- the rest ----------------------------------------------------------------------------------------- */

int sh_version(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    long up = (long)(time(NULL) - d->booted) / 60;
    if (d->type == DEV_SWITCH) {
        out(s, "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE4, RELEASE SOFTWARE (fc1)\n"
               "(simulated by netsim)\n\n"
               "ROM: Bootstrap program is C2960 boot loader\n"
               "BOOTLDR: C2960 Boot Loader (C2960-HBOOT-M) Version 12.2(53r)SEY3, RELEASE SOFTWARE (fc1)\n\n");
        outf(s, "%s uptime is %ld minute%s\n", d->hostname, up, up == 1 ? "" : "s");
        out(s, "System returned to ROM by power-on\n"
               "System image file is \"flash:c2960-lanbasek9-mz.150-2.SE4.bin\"\n\n"
               "cisco WS-C2960-24TT-L (PowerPC405) processor (revision B0) with 65536K bytes of memory.\n"
               "24 FastEthernet interfaces\n2 Gigabit Ethernet interfaces\n\n"
               "64K bytes of flash-simulated non-volatile configuration memory.\n");
        char m[16];
        mac_str(d->ifs[0].mac, m);
        outf(s, "Base ethernet MAC Address       : %c%c:%c%c:%c%c:%c%c:%c%c:%c%c\n", m[0], m[1], m[2], m[3], m[5],
             m[6], m[7], m[8], m[10], m[11], m[12], m[13]);
        out(s, "Model number                    : WS-C2960-24TT-L\n\n"
               "Configuration register is 0xF\n\n");
        return 0;
    }
    out(s, "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.2(4)M4, RELEASE SOFTWARE (fc2)\n"
           "(simulated by netsim)\n\n"
           "ROM: System Bootstrap, Version 15.0(1r)M15, RELEASE SOFTWARE (fc1)\n\n");
    outf(s, "%s uptime is %ld minute%s\n", d->hostname, up, up == 1 ? "" : "s");
    out(s, "System returned to ROM by power-on\n"
           "System image file is \"flash0:c2900-universalk9-mz.SPA.152-4.M4.bin\"\n\n"
           "Cisco CISCO2911/K9 (revision 1.0) with 491520K/32768K bytes of memory.\n"
           "3 Gigabit Ethernet interfaces\n"
           "255K bytes of non-volatile configuration memory.\n"
           "250880K bytes of ATA System CompactFlash 0 (Read/Write)\n\n"
           "Configuration register is 0x2102\n\n");
    return 0;
}

int sh_history(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    for (int i = 0; i < s->nhist; i++)
        outf(s, "  %s\n", s->hist[i]);
    /* the command running now is in history too */
    return 0;
}

int sh_cdp(Session *s, char **v, int n, int neg)
{
    (void)v, (void)neg;
    Device *d = s->dev;
    if (!d->cdp) {
        out(s, "% CDP is not enabled\n");
        return 0;
    }
    if (n == 4) {
        for (int i = 0; i < d->nif; i++) {
            const Device *p;
            int pi;
            if (!cdp_neighbor(d, i, &p, &pi))
                continue;
            out(s, "-------------------------\n");
            outf(s, "Device ID: %s\nEntry address(es): \n", p->hostname);
            for (int k = 0; k < p->nif; k++)
                if (p->ifs[k].exists && p->ifs[k].ip_set && (k == pi || p->ifs[k].kind == IF_SVI)) {
                    char ip[16];
                    ip_str(p->ifs[k].ip, ip);
                    outf(s, "  IP address: %s\n", ip);
                    break;
                }
            outf(s, "Platform: %s,  Capabilities: %s\n",
                 p->type == DEV_ROUTER ? "Cisco CISCO2911/K9" : "cisco WS-C2960-24TT-L",
                 p->type == DEV_ROUTER ? "Router Source-Route-Bridge Switch IGMP " : "Switch IGMP ");
            outf(s, "Interface: %s,  Port ID (outgoing port): %s\n", d->ifs[i].name, p->ifs[pi].name);
            outf(s, "Holdtime : %d sec\n\n", 120 + rand() % 60);
            outf(s, "Version :\n%s\n\n", p->type == DEV_ROUTER
                 ? "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.2(4)M4, RELEASE SOFTWARE (fc2)"
                 : "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE4, RELEASE SOFTWARE (fc1)");
            outf(s, "advertisement version: 2\n");
            if (p->type == DEV_SWITCH)
                outf(s, "Native VLAN: %d\nDuplex: full\n", p->ifs[pi].native_vlan);
            out(s, "\n");
        }
        out(s, "\n");
        return 0;
    }
    out(s, "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n"
           "                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone, \n"
           "                  D - Remote, C - CVTA, M - Two-port Mac Relay \n\n"
           "Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n");
    int total = 0;
    for (int i = 0; i < d->nif; i++) {
        const Device *p;
        int pi;
        if (!cdp_neighbor(d, i, &p, &pi))
            continue;
        char a[24], b[24];
        outf(s, "%-17s%-18s%-11d%9s   %-9s %s\n", p->hostname, cdp_ifname(d->ifs[i].name, a), 120 + rand() % 60,
             p->type == DEV_ROUTER ? "R B S I" : "S I", p->type == DEV_ROUTER ? "CISCO2911" : "WS-C2960-",
             cdp_ifname(p->ifs[pi].name, b));
        total++;
    }
    outf(s, "\nTotal cdp entries displayed : %d\n", total);
    return 0;
}

int sh_clock(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    gmtime_r(&ts.tv_sec, &tm);
    char b[64];
    strftime(b, sizeof b, "%H:%M:%S", &tm);
    char d2[64];
    strftime(d2, sizeof d2, "%a %b %e %Y", &tm);
    outf(s, "*%s.%03ld UTC %s\n", b, ts.tv_nsec / 1000000, d2);
    return 0;
}

int sh_flash(Session *s, char **v, int n, int neg)
{
    (void)v, (void)n, (void)neg;
    Device *d = s->dev;
    int vlans = 0;
    for (int i = 2; i <= MAX_VLAN; i++)
        if (d->vlan_name[i] && (i < 1002 || i > 1005))
            vlans++;
    if (d->type == DEV_ROUTER) {
        out(s, "Directory of flash0:/\n\n");
        out(s, "    1  -rw-    97794040  Mar 1 1993 00:03:53 +00:00  c2900-universalk9-mz.SPA.152-4.M4.bin\n");
        flash_files(s, 2);
        out(s, "\n256487424 bytes total (158687232 bytes free)\n");
        return 0;
    }
    out(s, "Directory of flash:/\n\n");
    outf(s, "    2  -rwx     %4d   Mar 1 1993 00:07:13 +00:00  multiple-fs\n", 1048);
    if (vlans)
        outf(s, "    3  -rwx     %4d   Mar 1 1993 00:07:13 +00:00  vlan.dat\n", 616 + 120 * vlans);
    out(s, "    4  -rwx  4670455   Mar 1 1993 00:03:53 +00:00  c2960-lanbasek9-mz.150-2.SE4.bin\n");
    if (d->startup)
        outf(s, "    5  -rwx     %4zu   Mar 1 1993 00:07:13 +00:00  config.text\n", strlen(d->startup));
    flash_files(s, 6);
    out(s, "\n32514048 bytes total (24543232 bytes free)\n");
    return 0;
}
