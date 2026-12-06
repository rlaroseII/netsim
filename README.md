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
- **PCs**: a Windows command prompt: `ipconfig`, `ping`, `tracert`,
  `arp -a`, `netsh ... set address`.

Not yet: dynamic routing (OSPF), STP, EtherChannel, ACLs, NAT, DHCP,
IPv6, ssh/telnet between devices.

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

`at X Y` places a device in the diagram (columns, rows). A `config`
block is IOS configuration, typed in global configuration mode, until
`end`.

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
