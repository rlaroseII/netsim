# netsim

Cisco IOS-style routers, switches and PCs, simulated on your own computer,
for practising the CCNA. No IOS images, no virtual machines: one small C
program.

```
netsim start labs/roas.lab      # start the simulator with a lab
netsim console R1               # R1's console (Ctrl-] leaves)
netsim exec SW1 'show vlan brief'
netsim diagram --watch          # the lab, drawn, live
netsim stop
```

It is written from Cisco's public documentation and the RFCs, not from
IOS itself. The command line follows IOS closely: abbreviations, `?` and
Tab, the caret under the first character that can not be part of a
command, `% Incomplete command.`, `% Ambiguous command:`, the
`Translating "..."` of a mistyped word, `--More--`, `do`, `no`, the
`%LINK-3-UPDOWN` and `%SYS-5-CONFIG_I` messages, and `show` output in
IOS's layouts. A command IOS has and netsim does not simulate says so.

## What it simulates

- **Routers** (an ISR with Gi0/0 to Gi0/2): interfaces and subinterfaces
  (802.1Q), static routes with distances (floating statics, defaults,
  recursive next hops), connected and local routes, ARP and proxy ARP,
  ping (`.!!!!` while ARP resolves, `U.U.U`), traceroute.
- **Switches** (a 2960, Fa0/1-24 and Gi0/1-2): VLANs in vlan.dat, access
  and trunk ports, DTP (auto, desirable, nonegotiate), native and allowed
  VLANs, MAC learning, the VLAN 1 interface and a default gateway, CDP's
  native VLAN mismatch.
- **Both**: hostname, enable secret and password, line passwords and
  login, service password-encryption (type 7), banner motd, logging
  synchronous, exec-timeout, running and startup configs, copy, write,
  erase, reload (with the setup dialog when there is no startup-config).
- **OSPF** (one process): network statements and `ip ospf N area A`,
  areas (O IA), router-id rules, passive interfaces, costs and reference
  bandwidth, priorities and DR/BDR, timers, point-to-point, ECMP,
  default-information originate (O*E2), the neighbor and interface shows,
  adjacency logs.
- **ACLs**: standard and extended, numbered and named, sequence numbers,
  ports, `established`, ICMP types, hit counts, `ip access-group`,
  `access-class` on vtys.
- **NAT**: static, dynamic pools, PAT (overload), the translation table.
- **DHCP**: server pools and exclusions, relay (`ip helper-address`),
  router and PC clients.
- **Spanning tree**: PVST+ and Rapid PVST+, root election, priorities and
  root primary/secondary, portfast, BPDU guard and err-disable, root guard
  and loop guard (`*ROOT_Inc`, `*LOOP_Inc`, `show spanning-tree
  inconsistentports`), BPDU filter, `no spanning-tree vlan N`.
- **Broadcast storms**: a loop that spanning tree does not block (it is
  off, or BPDUs are filtered) storms: ARP drowns, pings fail, switches log
  MAC flapping. **Storm control** (`storm-control broadcast level`,
  `action shutdown|trap`, `show storm-control`) filters it or err-disables
  the port.
  **EtherChannel**: LACP, PAgP and on. **Port security**: maximum,
  sticky, violation modes.
- **Remote access**: usernames, RSA keys, `ip ssh version`, `login local`,
  `transport input`, telnet and ssh between devices (and from PCs), show
  users, show ip ssh.
- **AAA**: `aaa new-model`, login method lists (`group tacacs+`, `group
  radius`, `local`, `none`; default and named, `login authentication` on
  the vtys), `aaa authorization exec` (the level a login starts at), TACACS+
  and RADIUS servers (`tacacs server`, `radius server`, and the older
  `tacacs-server host`, `radius-server host`), `test aaa group`, `show aaa
  servers`. A server that answers decides; one that does not (down, or a
  key that does not match) passes the login to the next method.
- **File copies**: `copy running-config|startup-config|flash: scp:|sftp:`
  and back into running-config, startup-config or flash:, `ip scp server
  enable` (with the AAA it needs), `dir`, `show flash:`; PCs' `scp`, `dir`
  and `type`.
- **IPv6 first-hop security**: RA guard (`ipv6 nd raguard policy`,
  `device-role host|router`, `attach-policy`), `ipv6 nd router-preference`
  (a rogue router that sets High wins the hosts until RA guard drops it).
- **IPv6**: global, EUI-64 and link-local addresses, `ipv6 unicast-routing`,
  SLAAC on PCs, static routes (next hop, interface, link-local, floating),
  neighbor discovery, ping and traceroute, `show ipv6 interface [brief]`,
  `route`, `neighbors`.
- **OSPFv3**: `ipv6 router ospf`, `ipv6 ospf PID area A` on interfaces,
  router ID (with the NORTRID message when there is none), passive
  interfaces, cost, priority, DR/BDR (not preempted), loopbacks as /128,
  `show ipv6 ospf [neighbor|interface [brief]]`, `show ipv6 route ospf`,
  `clear ipv6 ospf process`, adjacency logs.
- **HSRP**: groups, priority, preempt, version 2, interface tracking
  (`standby N track IF [decrement]`), failover, `show standby [brief]`.
- **VRRP** (version 2, `vrrp N ip`): priority, preemption (on by default),
  the address owner at 255, the 0000.5e00.01XX MAC, failover, `show vrrp
  [brief]`.
- **Reading the routing table**: `show ip route A.B.C.D` (the longest
  prefix that holds the address, in detail), and IOS's output filters on
  any show: `| include`, `| exclude`, `| begin`, `| section`.
- **Services**: NTP (`ntp server`, `ntp master`, `clock timezone`,
  associations and status), syslog (`logging host`, `trap`, `console`,
  `buffered`, `show logging`), SNMP (communities with ACLs, location,
  contact, traps), DNS (`ip name-server`, `ip host`, `show hosts`; the lab's
  server answers A, AAAA, CNAME, MX, NS and PTR), LLDP, CDP per interface.
- **Layer 2 security**: DHCP snooping (trust, option 82, the binding table,
  a rogue server's offers dropped) and dynamic ARP inspection.
- **Troubleshooting**: duplex mismatches (late collisions, CRC errors,
  CDP's message, lost packets), speed mismatches.
- **Logins**: `security passwords min-length`, `login block-for`.
- **PCs**: a Windows command prompt: `ipconfig` (and `/renew`,
  `/release`), `ping`, `tracert`, `arp -a`, `nslookup`, `netsh` (IPv4,
  IPv6, DNS servers), `nslookup -type=`, `ssh`, `scp`, `telnet`, `curl`, Net-SNMP's `snmpget`,
  `snmpwalk`, `snmpset`; a PC that serves syslog keeps `syslog.txt`.
- **Linux and macOS PCs** (`os linux` or `os mac` on the device line;
  `ping` and `traceroute` take IPv6 addresses, and `ping6`/`traceroute6`):
  Linux's `ip addr|route|neigh|link` (and `-br`, `-6`), `ifconfig`,
  `hostname -I`, `/etc/resolv.conf`, `resolvectl`, `sudo dhclient [-v] [-r]`,
  `sudo ip addr add|del|flush`, `sudo ip route add|del default via`;
  macOS's `ifconfig`, `ipconfig getifaddr|getpacket en0`, `networksetup
  -getinfo|-setmanual|-setdhcp|-getdnsservers|-setdnsservers Ethernet`,
  `netstat -rn`, `route -n get default`, `arp -a`, `scutil --dns`; on both,
  `ping` (`-c`), `traceroute` (UDP), `dig` (`+short`, `-x`, `@server`, a
  type), BIND's `nslookup`, `curl`, `ssh`, `scp`, `ls`, `rm`, and packet
  capture as on a server: `sudo tcpdump` (`-i`, `-n`/`-nn`, `-c`, `-w`,
  `-r`, `-v`, `-e`, `-D`, a filter, `&`), `tshark -r FILE [-Y F] [-V]`
  (Linux), `jobs`, `kill %1`, `fg`, `sudo pkill tcpdump` (see Captures).
  Changes need `sudo`. They answer pings with TTL 64 (Windows: 128).
- **Packet captures**: tcpdump and tshark on the Linux and macOS PCs,
  IOS-XE's Embedded Packet Capture (`monitor capture
  NAME interface IF both|in|out`, `match any`, `start`, `stop`, `clear`,
  `export flash:NAME.pcap`, `show monitor capture NAME buffer
  brief|detailed|dump [display-filter "FILTER"]`), and the host's `netsim
  capture` on any port of any device, a PC's `eth0` included (see below).

Cables can be moved while a lab runs: `netsim unplug DEV PORT` and
`netsim plug DEV PORT DEV PORT`.

Not simulated: EIGRP, RIP, BGP, IPv6 access lists, DHCPv6, GLBP,
wireless controllers (none is configured in the CCNA), TFTP and FTP copies.
A capture does not see LACP or PAgP, DTP, VTP, or OSPF's database exchange
(only its hellos). OSPFv3 keeps one path per prefix
(no equal-cost pair), and VRRP has no object tracking. A switch with
spanning tree off for a VLAN floods the BPDUs it gets, as real ones do, so
the switches around it still see each other (and one that hears its own
BPDUs back blocks a backup port); where several switches meet through one
with it off, each port pairs with the nearest it hears, with no roles for a
shared segment.

## A lab file

```
lab roas
device R1 router at 21 0
device SW1 switch at 20 7
device PC1 pc at 0 14 ip 192.168.10.11/24 gw 192.168.10.1
link R1 Gi0/0 SW1 Gi0/1
link SW1 Fa0/1 PC1 eth0
config SW1
hostname SW1
vlan 10
 name SALES
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 10
end
```

`at X Y` places a device in the diagram (columns, rows). A PC's line also
takes `ip A/P`, `gw`, `dns`, `dhcp`, `ip6 A/P`, `gw6`, `serve` and
`os windows|linux|mac` (Windows unless it says). A `config`
block is IOS configuration, typed in global configuration mode, until
`end`.

A PC can serve: `serve http,https,dns,ftp,ssh,scp,sftp,telnet,tftp,syslog,
ntp,smtp,tacacs,radius,tcp/N,udp/N`. More lines for servers:

```
record www.example.com CNAME web.example.com    # the DNS server's zone:
record web.example.com A 10.3.3.80              # A, AAAA, CNAME, NS, PTR,
record example.com MX 10 mail.example.com       # and MX with a preference
aaa SRV1 key S3cret                             # TACACS+/RADIUS shared key
aaa SRV1 user netadmin Adm1nPass 15             # a user and its privilege
account SRV1 backup Backup123                   # an ssh/scp/sftp login
file PC1 notes.txt                              # an empty file to start
```

Every device is in the zone already, by its lab name and hostname (A from
its first IPv4 address, AAAA from its first global IPv6 one, PTR back).

## Captures

Where a real network captures, netsim does too: on a server with tcpdump,
on a Cisco router or switch with Embedded Packet Capture, and anywhere else
with a tap (the host's `netsim capture`, what a SPAN port or a tap gives
you on real gear).

On a Linux or macOS PC, as on a server:

```
sudo tcpdump -i eth0 -nn -w dns.pcap port 53 &   # [1] 2417, listening on eth0, ...
dig www.example.com                              # the traffic
kill %1                                          # 2 packets captured ... [1]+  Done
tcpdump -nn -r dns.pcap                          # reading a file needs no root
tshark -r dns.pcap -Y "dns.flags.response == 1"  # Wireshark's filters on it (Linux)
sudo tcpdump -nn icmp &                          # no -w: its lines come out as packets arrive
sudo tcpdump -nn -c 5 stp                        # in the foreground: until -c, or ten seconds, then ^C
```

Capturing needs root (`sudo`), as it does on a real one; `jobs`, `kill %1`,
`fg` and `sudo pkill tcpdump` end a background capture, which prints its
counts as tcpdump does. Without `-w`, the lines a background capture has
come out after each command's output and on Enter, where they would appear
between prompts. A foreground capture holds the terminal, so netsim lets
ten seconds of lab time pass (or until `-c`) and stops it as Ctrl-C would.
A file `-w` writes is the PC's (`ls`, `rm`, `scp`), and is whole once the
capture stops (tcpdump buffers); `netsim capture save out.pcap PC2:dns.pcap`
copies it to your own machine, where scp would fetch it from a server.
tcpdump prints its own format (`Flags [S.]`, `30360+ A? www.example.com.`,
`BOOTP/DHCP, Request from ...`, `-v`'s TTL and DHCP options), tshark
Wireshark's.

On a router or switch, Embedded Packet Capture (IOS-XE; a 2960's IOS has
only SPAN, so the switch's EPC stands in for a SPAN session to a laptop):

```
monitor capture CAP interface GigabitEthernet0/1 both
monitor capture CAP match any
monitor capture CAP start
show monitor capture CAP buffer brief
show monitor capture CAP buffer display-filter "dhcp"
monitor capture CAP stop
monitor capture CAP export flash:cap.pcap
```

Anywhere, from the host (a tap):

```
netsim capture start PC1 eth0          # or R1 Gi0/0, SW1 Gi0/1: any port (in|out|both)
netsim capture start PC1 eth0 -f "port 53 or arp"   # keep only what tcpdump's filter takes
netsim exec PC1 "ping 10.2.2.100"
netsim capture show                    # a line a frame, as tshark prints them
netsim capture show -V -c 2            # every field (tshark -V)
netsim capture show -x -Y "icmp"       # the bytes; -Y takes Wireshark's filters, last
netsim capture save ping.pcap          # open it in Wireshark
netsim capture wait 60                 # let a minute pass on the captures' clock
netsim capture list | stop | clear
```

A capture records each frame that crosses the port as the bytes a real one
carries: ARP, IPv4 with each hop's TTL, ICMP (echo, unreachable, time
exceeded), UDP (DHCP's Discover/Offer/Request/ACK and a relay's unicast
legs, DNS questions and answers, syslog messages) and TCP (the handshake, a
refusal's reset, HTTP, TLS's hellos, Telnet's login in the clear and SSH's
key exchange and sealed packets), with 802.1Q tags on trunks. IPv6: ping
and traceroute, Neighbor Solicitations and Advertisements, router
advertisements. A router that has to ARP for the next hop drops the packet
that was waiting, as IOS does, and the capture shows it.

It also records what the protocols' timers send, from their state at the
time: spanning tree's BPDUs every 2 seconds (IEEE's, and PVST+'s per VLAN
on a trunk, tagged; RST BPDUs in rapid-pvst; none from a root or blocked
port, or one with BPDU filter), HSRP hellos every 3 (the active router from
the virtual MAC), VRRP advertisements every second (the master only), OSPF
and OSPFv3 hellos every hello interval (none from a passive interface),
LLDP every 30, CDP every 60, and router advertisements every 200 (RA guard
stops them). The first of each comes within 2 seconds of the start; `wait`
moves the clock on without waiting.

A capture filter (`-f`, last on the line) is tcpdump's: what does not match
is never kept, the timers' frames included. netsim takes the part of
pcap-filter people type: `[src|dst] host A`, `[src|dst] net A/P` (or `A
mask M`), `[tcp|udp] [src|dst] port N` (or a name: `domain`, `http`),
`portrange A-B`, `ether [src|dst] host MAC`, `broadcast`, `multicast`, the
protocols (`ip ip6 arp tcp udp icmp icmp6 stp`), `vlan [N]`, `less N`,
`greater N`, `tcp[tcpflags]` and `icmp[icmptype]` with `&` and a comparison
(`tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn`), with `not`, `and`, `or`
(equal precedence, left to right, as tcpdump has them) and parentheses;
`host A or B` repeats the qualifier. Names are not looked up. A filter
tcpdump would refuse is refused, with why.

A connection whose first SYN dies (a router on the way has to ARP, or
something drops it without a word) tries again after a second, then two,
four..., as TCP does, and a resolver's query a few times; a capture shows
the retries at those times. A router that cannot deliver says so with ICMP
unreachable (code 13 when an access list said no) unless its incoming
interface has `no ip unreachables`: then there is only silence and the
retries. A packet in a routing loop goes round until its TTL runs out, and
time exceeded comes back (Windows: `TTL expired in transit.`, Linux: `Time
to live exceeded`, IOS's ping: `&`). When two DHCP servers hear a
Discover, both offer and the client takes the first, as with a rogue
server; DHCP snooping stops the untrusted one's.

Display filters (`-Y` for `show` and tshark, EPC's display-filter): `arp`, `icmp`, `udp`, `tcp`, `dns`, `dhcp`, `http`, `telnet`,
`ssh`, `tls`, `syslog`, `vlan`, `stp`, `cdp`, `lldp`, `ospf`, `hsrp`,
`vrrp`, `ipv6`, `icmpv6`, `ip.addr==`,
`ip.src==`, `ip.dst==`, `tcp.port==`, `udp.port==`, `vlan.id==`, `ip.ttl==`,
`icmp.type==`, `icmp.code==`, `arp.opcode==`, `ip.proto==`, `tcp.srcport==`,
`tcp.dstport==`, `udp.srcport==`, `udp.dstport==`, `tcp.flags.syn==`,
`tcp.flags.ack==`, `tcp.flags.reset==`, `tcp.flags.fin==`,
`dns.flags.response==`, `dns.flags.rcode==`, `dns.qry.name==`, `dns.id==`,
`dhcp.option.dhcp==` (1 Discover ... 5 ACK), joined with `&&`, `||`, `!`.

## Build

```
make
make check          # the tests (python3)
make install        # /usr/local/bin, or PREFIX=~/.local
```

C11 and POSIX, nothing else. One daemon per user, on
`$XDG_RUNTIME_DIR/netsim.sock` (or `NETSIM_SOCKET`); what the devices hold
is kept in `$XDG_STATE_HOME/netsim/state` between runs.

`netsim exec -e DEV` fails when IOS rejects a line: a lab's solutions can
be tested with it.

## License

MIT. Cisco and IOS are trademarks of Cisco Systems, Inc.; netsim is not
affiliated with Cisco.
