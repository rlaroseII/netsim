"""netsim's tests: the IOS behaviour a CCNA student meets, checked against
what IOS documents and prints. Run: python3 tests/test_netsim.py"""
import os, shutil, subprocess, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from con import Console, clean

NETSIM = os.path.join(HERE, '..', 'netsim')
TMP = tempfile.mkdtemp(prefix='netsim-test-')
ENV = dict(os.environ, NETSIM_SOCKET=os.path.join(TMP, 'sock'), XDG_STATE_HOME=os.path.join(TMP, 'state'))


def ns(*args, input=None):
    r = subprocess.run([NETSIM, *args], env=ENV, input=input, capture_output=True, text=True, timeout=20)
    return r.stdout + r.stderr


def lab(text):
    path = os.path.join(TMP, 'lab%d.lab' % time.time_ns())
    with open(path, 'w') as f:
        f.write(text)
    out = ns('load', path)
    assert out.startswith('OK'), out
    return path


def ex(dev, *lines):
    return ns('exec', dev, *lines)


TWO_PCS = """lab two
device R1 router at 16 0
device SW1 switch at 15 7
device PC1 pc at 0 14 ip 192.168.1.10/24 gw 192.168.1.1
device PC2 pc at 30 14 ip 192.168.1.20/24 gw 192.168.1.1
link R1 Gi0/0 SW1 Gi0/1
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
"""

R1_UP = """config R1
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
end
"""

ROAS = """lab roas
device R1 router at 22 0
device SW1 switch at 10 7
device SW2 switch at 34 7
device PC1 pc at 0 14 ip 192.168.10.10/24 gw 192.168.10.1
device PC2 pc at 18 14 ip 192.168.20.10/24 gw 192.168.20.1
device PC3 pc at 30 14 ip 192.168.10.11/24 gw 192.168.10.1
link R1 Gi0/0 SW1 Gi0/1
link SW1 Gi0/2 SW2 Gi0/2
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
link SW2 Fa0/1 PC3 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 no shutdown
interface GigabitEthernet0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
interface GigabitEthernet0/0.20
 encapsulation dot1Q 20
 ip address 192.168.20.1 255.255.255.0
end
config SW1
hostname SW1
vlan 10
vlan 20
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 10
interface FastEthernet0/2
 switchport mode access
 switchport access vlan 20
interface GigabitEthernet0/1
 switchport mode trunk
interface GigabitEthernet0/2
 switchport mode trunk
end
config SW2
hostname SW2
vlan 10
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 10
interface GigabitEthernet0/2
 switchport mode trunk
end
"""


def setUpModule():
    out = ns('start')
    assert 'not' not in out, out


def tearDownModule():
    ns('stop')


class Parser(unittest.TestCase):
    """What IOS says when a line is wrong, and abbreviations."""

    @classmethod
    def setUpClass(cls):
        lab(TWO_PCS)

    def test_caret_under_first_bad_character(self):
        # "itnerface": "i" can start a command here, "it" cannot (IOS puts
        # the caret under the t)
        out = ex('R1', 'configure terminal', 'itnerface gi0/0')
        self.assertIn(' ^\n% Invalid input detected at \'^\' marker.\n\n', out)
        line = out.split('\n')
        caret = [l for l in line if l.strip() == '^'][0]
        self.assertEqual(caret.index('^'), 1)

    def test_caret_on_a_later_word(self):
        out = ex('R1', 'show ip itnerface brief')
        caret = [l for l in out.split('\n') if l.strip() == '^'][0]
        self.assertEqual(caret.index('^'), len('show ip i'))

    def test_incomplete(self):
        self.assertEqual(ex('R1', 'configure terminal', 'interface'),
                         'Enter configuration commands, one per line.  End with CNTL/Z.\n% Incomplete command.\n\n')

    def test_ambiguous(self):
        self.assertEqual(ex('R1', 's'), '% Ambiguous command:  "s"\n')
        self.assertEqual(ex('R1', 'co'), '% Ambiguous command:  "co"\n')

    def test_abbreviations(self):
        out = ex('R1', 'sh ip int br')
        self.assertIn('Interface                  IP-Address      OK? Method Status                Protocol', out)
        out = ex('R1', 'conf t', 'int g0/1', 'desc to nowhere', 'do sh run int g0/1')
        self.assertIn(' description to nowhere\n', out)

    def test_unknown_word_is_a_host(self):
        out = ex('R1', 'foo')
        self.assertEqual(out, 'Translating "foo"...domain server (255.255.255.255)\n'
                              '% Unknown command or computer name, or unable to find computer address\n')
        out = ex('R1', 'conf t', 'no ip domain-lookup', 'end', 'foo')
        self.assertIn('Translating "foo"\n% Unknown command', out)
        ex('R1', 'conf t', 'ip domain-lookup', 'end')

    def test_global_command_from_a_submode(self):
        out = ex('R1', 'conf t', 'int g0/2', 'hostname R9', 'do show run | i hostname')
        out = ex('R1', 'show running-config')
        self.assertIn('hostname R9\n', out)
        ex('R1', 'conf t', 'hostname R1')

    def test_no_forms(self):
        ex('R1', 'conf t', 'int g0/2', 'description x', 'no description')
        self.assertNotIn('description', ex('R1', 'show running-config interface g0/2'))


class Interfaces(unittest.TestCase):

    def setUp(self):
        lab(TWO_PCS + R1_UP)

    def test_brief(self):
        out = ex('R1', 'show ip interface brief')
        self.assertIn('GigabitEthernet0/0         192.168.1.1     YES NVRAM  up                    up      \n', out)
        self.assertIn('GigabitEthernet0/1         unassigned      YES unset  administratively down down    \n', out)
        out = ex('SW1', 'show ip interface brief').split('\n')
        self.assertTrue(out[0].startswith('Interface              IP-Address'))
        self.assertTrue(out[1].startswith('Vlan1 '))

    def test_address_errors(self):
        out = ex('R1', 'conf t', 'int g0/1', 'ip address 192.168.1.5 255.255.255.0')
        self.assertIn('% 192.168.1.0 overlaps with GigabitEthernet0/0\n', out)
        out = ex('R1', 'conf t', 'int g0/1', 'ip address 10.0.0.0 255.255.255.0')
        self.assertIn('Bad mask /24 for address 10.0.0.0\n', out)
        out = ex('R1', 'conf t', 'int g0/1', 'ip address 10.0.0.1 255.0.255.0')
        self.assertIn('Bad mask 0xFF00FF00 for address 10.0.0.1\n', out)

    def test_subinterface_needs_encapsulation(self):
        out = ex('R1', 'conf t', 'int g0/1.5', 'ip address 10.5.5.1 255.255.255.0')
        self.assertIn('% Configuring IP routing on a LAN subinterface is only allowed if that subinterface '
                      'is already configured as part of an IEEE 802.10, IEEE 802.1Q, or ISL vLAN.', out)

    def test_switchport_on_a_router_is_invalid(self):
        out = ex('R1', 'conf t', 'int g0/1', 'switchport mode access')
        self.assertIn("% Invalid input detected at '^' marker.", out)


class Ping(unittest.TestCase):

    def setUp(self):
        lab(TWO_PCS + R1_UP)

    def test_first_ping_waits_for_arp(self):
        out = ex('R1', 'ping 192.168.1.10')
        self.assertIn('Sending 5, 100-byte ICMP Echos to 192.168.1.10, timeout is 2 seconds:\n.!!!!\n', out)
        self.assertIn('Success rate is 80 percent (4/5)', out)
        out = ex('R1', 'ping 192.168.1.10')
        self.assertIn('!!!!!\nSuccess rate is 100 percent (5/5)', out)

    def test_nobody_there(self):
        out = ex('R1', 'ping 192.168.1.99')
        self.assertIn('.....\nSuccess rate is 0 percent (0/5)\n', out)

    def test_pc_ping(self):
        out = ex('PC1', 'ping 192.168.1.20')
        self.assertIn('Reply from 192.168.1.20: bytes=32 time<1ms TTL=128', out)
        self.assertIn('Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),', out)

    def test_pc_without_gateway_route(self):
        ex('PC1', 'netsh interface ipv4 set address "Ethernet0" static 192.168.1.10 255.255.255.0')
        out = ex('PC1', 'ping 10.1.1.1')
        self.assertIn('PING: transmit failed. General failure.', out)

    def test_router_says_unreachable(self):
        out = ex('PC1', 'ping 10.1.1.1')
        self.assertIn('Reply from 192.168.1.1: Destination host unreachable.', out)

    def test_shutdown_breaks_it(self):
        ex('R1', 'conf t', 'int g0/0', 'shutdown')
        out = ex('PC1', 'ping 192.168.1.1')
        self.assertIn('Reply from 192.168.1.10: Destination host unreachable.', out)


class Vlans(unittest.TestCase):

    def setUp(self):
        lab(ROAS)

    def test_inter_vlan(self):
        out = ex('PC1', 'ping 192.168.20.10')
        self.assertIn('Reply from 192.168.20.10: bytes=32 time<1ms TTL=127', out)
        out = ex('PC1', 'ping 192.168.10.11')
        self.assertIn('TTL=128', out)

    def test_access_vlan_created(self):
        out = ex('SW1', 'conf t', 'int fa0/5', 'switchport access vlan 30')
        self.assertIn('% Access VLAN does not exist. Creating vlan 30\n', out)
        self.assertIn('30   VLAN0030                         active    Fa0/5', ex('SW1', 'show vlan brief'))

    def test_wrong_vlan_cuts_off(self):
        ex('SW2', 'conf t', 'int fa0/1', 'switchport access vlan 20')
        out = ex('PC3', 'ping 192.168.10.10')
        self.assertNotIn('bytes=32', out)

    def test_allowed_list_cuts_off(self):
        ex('SW1', 'conf t', 'int g0/2', 'switchport trunk allowed vlan 1,20')
        self.assertNotIn('bytes=32', ex('PC3', 'ping 192.168.10.10'))
        ex('SW1', 'conf t', 'int g0/2', 'switchport trunk allowed vlan add 10')
        self.assertIn('bytes=32', ex('PC3', 'ping 192.168.10.10'))

    def test_trunk_show(self):
        out = ex('SW1', 'show interfaces trunk')
        self.assertIn('Gi0/2       on               802.1q         trunking      1\n', out)
        self.assertIn('Gi0/2       1,10,20\n', out)

    def test_vlans_are_not_in_the_config(self):
        self.assertNotIn('\nvlan 10', ex('SW1', 'show running-config'))

    def test_dtp(self):
        def mode(a, b, nonego=False):
            lab("""lab dtp
device SW1 switch at 0 0
device SW2 switch at 20 0
link SW1 Gi0/1 SW2 Gi0/1
config SW1
interface GigabitEthernet0/1
 switchport mode %s
%s
end
config SW2
interface GigabitEthernet0/1
 switchport mode %s
end
""" % (a, ' switchport nonegotiate' if nonego else '', b))
            out = ex('SW2', 'show interfaces g0/1 switchport')
            return [l for l in out.split('\n') if l.startswith('Operational Mode')][0].split(': ')[1]
        self.assertEqual(mode('dynamic auto', 'dynamic auto'), 'static access')
        self.assertEqual(mode('dynamic auto', 'dynamic desirable'), 'trunk')
        self.assertEqual(mode('trunk', 'dynamic auto'), 'trunk')
        self.assertEqual(mode('trunk', 'dynamic desirable', True), 'static access')
        self.assertEqual(mode('access', 'dynamic desirable'), 'static access')


class Routing(unittest.TestCase):

    def setUp(self):
        lab("""lab two-routers
device R1 router at 0 0
device R2 router at 20 0
device PC1 pc at 0 8 ip 10.1.1.10/24 gw 10.1.1.1
device PC2 pc at 20 8 ip 10.2.2.10/24 gw 10.2.2.1
link R1 Gi0/0 R2 Gi0/0
link R1 Gi0/1 PC1 eth0
link R2 Gi0/1 PC2 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.1.1.1 255.255.255.0
 no shutdown
end
config R2
hostname R2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.2.1 255.255.255.0
 no shutdown
end
""")

    def test_needs_routes_both_ways(self):
        self.assertNotIn('bytes=32', ex('PC1', 'ping 10.2.2.10'))
        ex('R1', 'conf t', 'ip route 10.2.2.0 255.255.255.0 10.0.12.2')
        self.assertNotIn('bytes=32', ex('PC1', 'ping 10.2.2.10'))
        ex('R2', 'conf t', 'ip route 0.0.0.0 0.0.0.0 10.0.12.1')
        self.assertIn('Reply from 10.2.2.10: bytes=32 time<1ms TTL=126', ex('PC1', 'ping 10.2.2.10'))

    def test_route_table(self):
        ex('R1', 'conf t', 'ip route 10.2.2.0 255.255.255.0 10.0.12.2', 'ip route 0.0.0.0 0.0.0.0 10.0.12.2')
        out = ex('R1', 'show ip route')
        self.assertIn('Gateway of last resort is 10.0.12.2 to network 0.0.0.0\n\n'
                      'S*    0.0.0.0/0 [1/0] via 10.0.12.2\n'
                      '      10.0.0.0/8 is variably subnetted, 5 subnets, 3 masks\n'
                      'C        10.0.12.0/30 is directly connected, GigabitEthernet0/0\n'
                      'L        10.0.12.1/32 is directly connected, GigabitEthernet0/0\n'
                      'C        10.1.1.0/24 is directly connected, GigabitEthernet0/1\n'
                      'L        10.1.1.1/32 is directly connected, GigabitEthernet0/1\n'
                      'S        10.2.2.0/24 [1/0] via 10.0.12.2\n', out)

    def test_route_errors(self):
        out = ex('R1', 'conf t', 'ip route 10.2.2.1 255.255.255.0 10.0.12.2')
        self.assertIn('%Inconsistent address and mask\n', out)
        out = ex('R1', 'conf t', 'ip route 10.2.2.0 255.255.255.0 10.0.12.1')
        self.assertIn("%Invalid next hop address (it's this router)\n", out)

    def test_floating_static(self):
        ex('R1', 'conf t', 'ip route 10.2.2.0 255.255.255.0 10.0.12.2 200', 'ip route 10.2.2.0 255.255.255.0 10.1.1.99')
        out = ex('R1', 'show ip route static')
        self.assertIn('S        10.2.2.0/24 [1/0] via 10.1.1.99', out)
        self.assertNotIn('[200/0]', out)

    def test_traceroute(self):
        ex('R1', 'conf t', 'ip route 10.2.2.0 255.255.255.0 10.0.12.2')
        ex('R2', 'conf t', 'ip route 10.1.1.0 255.255.255.0 10.0.12.1')
        ex('PC1', 'ping 10.2.2.10')
        out = ex('PC1', 'tracert 10.2.2.10')
        self.assertIn('10.1.1.1', out)
        self.assertIn('10.0.12.2', out)
        self.assertIn('10.2.2.10', out)
        self.assertIn('Trace complete.', out)


class Config(unittest.TestCase):

    def setUp(self):
        lab(TWO_PCS + R1_UP)

    def test_save_and_reload(self):
        out = ex('R1', 'copy running-config startup-config')
        self.assertEqual(out, 'Building configuration...\n[OK]\n')
        ex('R1', 'conf t', 'hostname CHANGED')
        ex('R1', 'reload')
        out = ex('R1', 'show running-config')
        self.assertIn('hostname R1\n', out)
        self.assertIn(' ip address 192.168.1.1 255.255.255.0\n', out)

    def test_config_round_trip(self):
        ex('R1', 'conf t', 'banner motd #Authorized access only#', 'enable secret class',
           'line con 0', 'password cisco', 'login', 'logging synchronous', 'exec-timeout 0 0',
           'ip route 10.0.0.0 255.0.0.0 192.168.1.254', 'service password-encryption')
        first = ex('R1', 'show running-config')
        self.assertIn('banner motd ^CAuthorized access only^C\n', first)
        self.assertIn(' password 7 ', first)
        self.assertIn('enable secret 5 $1$', first)
        ex('R1', 'write memory')
        ex('R1', 'reload')
        self.assertEqual(ex('R1', 'show running-config'), first)

    def test_erase(self):
        ex('R1', 'write')
        out = ex('R1', 'erase startup-config')
        self.assertIn('[OK]\nErase of nvram: complete\n', out)
        self.assertEqual(ex('R1', 'show startup-config'), 'startup-config is not present\n')

    def test_vlans_survive_erase(self):
        ex('SW1', 'conf t', 'vlan 50', 'name KEEP')
        ex('SW1', 'erase startup-config')
        ex('SW1', 'reload')
        self.assertIn('50   KEEP', ex('SW1', 'show vlan brief'))
        ex('SW1', 'delete flash:vlan.dat')
        ex('SW1', 'reload')
        self.assertNotIn('KEEP', ex('SW1', 'show vlan brief'))


class Consoles(unittest.TestCase):
    """What a student sees on the console."""

    def setUp(self):
        lab(TWO_PCS + R1_UP)
        self.c = Console(NETSIM, 'R1', ENV)

    def tearDown(self):
        self.c.close()

    def test_help(self):
        c = self.c
        c.line('')
        c.line('enable')
        out = clean(c.send('show ip ?'))
        self.assertRegex(out, r'\n  interface +IP interface status and configuration\n')
        self.assertRegex(out, r'\n  route +IP routing table\n')
        out = clean(c.send('\x15sh?'))
        self.assertIn('sh?\nshow\n\nR1#sh', out)

    def test_ambiguous_help(self):
        c = self.c
        c.line('')
        c.line('en')
        c.line('conf t')
        c.line('int g0/1')
        out = clean(c.send('ip ad ?'))
        self.assertIn('% Ambiguous command:  "ip ad "', out)

    def test_tab(self):
        c = self.c
        c.line('')
        out = c.send('en\t')
        self.assertTrue(out.endswith('able '), repr(out))

    def test_enable_secret(self):
        ex('R1', 'conf t', 'enable secret class')
        c = self.c
        c.line('')
        self.assertIn('Password:', clean(c.line('enable')))
        c.line('wrong')
        c.line('wrong')
        self.assertIn('% Bad secrets', clean(c.line('wrong')))
        c.line('enable')
        self.assertIn('R1#', clean(c.line('class')))

    def test_line_password(self):
        ex('R1', 'conf t', 'line con 0', 'password cisco', 'login')
        self.c.close()
        c = self.c = Console(NETSIM, 'R1', ENV)
        out = clean(c.line(''))
        self.assertIn('User Access Verification\n\nPassword:', out)
        self.assertIn('R1>', clean(c.line('cisco')))

    def test_link_messages(self):
        c = self.c
        c.line('')
        c.line('en')
        c.line('conf t')
        c.line('int g0/0')
        out = clean(c.line('shutdown', 2.0))
        self.assertIn('%LINK-5-CHANGED: Interface GigabitEthernet0/0, changed state to administratively down', out)
        self.assertIn('%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/0, changed state to down', out)
        out = clean(c.line('no shutdown', 2.5))
        self.assertIn('%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to up', out)
        out = clean(c.send('\x1a', 1.0))
        self.assertIn('%SYS-5-CONFIG_I: Configured from console by console', out)

    def test_more(self):
        c = self.c
        c.line('')
        c.line('en')
        out = c.line('show running-config')
        self.assertIn(' --More-- ', out)
        out = c.send('q')
        self.assertTrue(clean(out).rstrip().endswith('R1#'), out)

    def test_reload_asks(self):
        c = self.c
        c.line('')
        c.line('en')
        c.line('conf t')
        c.line('hostname X')
        c.send('\x1a')
        out = clean(c.line('reload'))
        self.assertIn('System configuration has been modified. Save? [yes/no]:', out)
        out = clean(c.line('no'))
        self.assertIn('Proceed with reload? [confirm]', out)
        out = clean(c.line('', 0.5))
        self.assertIn('Would you like to enter the initial configuration dialog? [yes/no]:', out)
        out = clean(c.line('no'))
        self.assertIn('Press RETURN to get started!', out)


OSPF_LAN = """lab ospf-lan
device R1 router at 0 0
device R2 router at 12 0
device R3 router at 24 0
device R4 router at 36 0
device SW1 switch at 18 8
link R1 Gi0/0 SW1 Fa0/1
link R2 Gi0/0 SW1 Fa0/2
link R3 Gi0/0 SW1 Fa0/3
link R4 Gi0/0 SW1 Fa0/4
"""
for i in range(1, 5):
    OSPF_LAN += """config R%d
hostname R%d
interface Loopback0
 ip address %d.%d.%d.%d 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.0.%d 255.255.255.0
 no shutdown
router ospf 1
 network 10.0.0.0 0.0.0.255 area 0
 network %d.%d.%d.%d 0.0.0.0 area 0
end
""" % (i, i, i, i, i, i, i, i, i, i, i)


class Ospf(unittest.TestCase):

    def test_dr_bdr_and_2way(self):
        lab(OSPF_LAN)
        out = ex('R1', 'show ip ospf neighbor')
        # the highest router IDs (loopbacks): R4 DR, R3 BDR; R1 and R2 stay 2WAY
        self.assertRegex(out, r'4\.4\.4\.4 +1 +FULL/DR ')
        self.assertRegex(out, r'3\.3\.3\.3 +1 +FULL/BDR ')
        self.assertRegex(out, r'2\.2\.2\.2 +1 +2WAY/DROTHER ')
        self.assertIn('Neighbor ID     Pri   State           Dead Time   Address         Interface', out)

    def test_two_alone_then_together(self):
        # each alone is DR of its own; when their hellos agree, one stays DR, the other is BDR
        lab(OSPF_LINE)
        ex('R1', 'conf t', 'int g0/0', 'ip ospf hello-interval 5')
        ex('R1', 'conf t', 'int g0/0', 'no ip ospf hello-interval')
        mine = [l.split()[5] for l in ex('R1', 'show ip ospf interface brief').split('\n') if l.startswith('Gi0/0 ')][0]
        theirs = [l for l in ex('R1', 'show ip ospf neighbor').split('\n') if l.endswith('GigabitEthernet0/0')][0]
        self.assertEqual({mine, theirs.split()[2].split('/')[1]}, {'DR', 'BDR'})
        self.assertIn('O        10.0.12.0/30', ex('R3', 'show ip route ospf') + ex('R3', 'show ip route'))

    def test_ip_ospf_makes_the_process(self):
        lab(OSPF_LAN)
        ex('R1', 'conf t', 'no router ospf 1', 'interface range g0/0 - 1', 'ip ospf 1 area 0')
        self.assertIn('router ospf 1\n', ex('R1', 'show running-config'))
        self.assertRegex(ex('R1', 'show ip ospf neighbor'), r'FULL')

    def test_priority(self):
        lab(OSPF_LAN)
        ex('R4', 'conf t', 'int g0/0', 'ip ospf priority 0')
        ex('R1', 'conf t', 'int g0/0', 'ip ospf priority 200')
        # priority 0 gives up the DR's job (the BDR takes it); 200 preempts nothing
        out = ex('R2', 'show ip ospf neighbor')
        self.assertRegex(out, r'3\.3\.3\.3 +1 +FULL/DR ')
        self.assertRegex(out, r'1\.1\.1\.1 +200 +FULL/DROTHER ')
        self.assertRegex(ex('R1', 'show ip ospf neighbor'), r'4\.4\.4\.4 +0 +2WAY/DROTHER ')
        self.assertIn('State BDR, Priority 1', ex('R2', 'show ip ospf interface g0/0'))
        # until the DR and the BDR restart
        ex('R3', 'clear ip ospf process', 'yes')
        ex('R2', 'clear ip ospf process', 'yes')
        self.assertRegex(ex('R3', 'show ip ospf neighbor'), r'1\.1\.1\.1 +200 +FULL/DR ')
        self.assertRegex(ex('R4', 'show ip ospf interface brief'), r'Gi0/0 +1 +0 +10\.0\.0\.4/24 +1 +DROTH')

    def test_routes_and_loopbacks(self):
        lab(OSPF_LAN)
        out = ex('R1', 'show ip route ospf')
        self.assertRegex(out, r'O        4\.4\.4\.4 \[110/2\] via 10\.0\.0\.4, \d\d:\d\d:\d\d, GigabitEthernet0/0')

    def test_router_id(self):
        lab(OSPF_LAN)
        out = ex('R1', 'conf t', 'router ospf 1', 'router-id 9.9.9.9')
        self.assertIn('% OSPF: Reload or use "clear ip ospf process" command, for this to take effect', out)
        self.assertIn('Router ID 1.1.1.1', ex('R1', 'show ip protocols'))
        ex('R1', 'clear ip ospf process', 'yes')
        self.assertIn('Router ID 9.9.9.9', ex('R1', 'show ip protocols'))
        self.assertIn('9.9.9.9', ex('R2', 'show ip ospf neighbor'))

    def test_mismatches(self):
        lab(OSPF_LAN)
        ex('R2', 'conf t', 'int g0/0', 'ip ospf hello-interval 5')
        self.assertNotIn('2.2.2.2', ex('R1', 'show ip ospf neighbor'))
        lab(OSPF_LAN)
        ex('R2', 'conf t', 'router ospf 1', 'no network 10.0.0.0 0.0.0.255 area 0', 'network 10.0.0.0 0.0.0.255 area 1')
        self.assertNotIn('2.2.2.2', ex('R1', 'show ip ospf neighbor'))
        lab(OSPF_LAN)
        ex('R2', 'conf t', 'router ospf 1', 'passive-interface g0/0')
        self.assertNotIn('2.2.2.2', ex('R1', 'show ip ospf neighbor'))
        self.assertIn('Passive Interface(s):\n    GigabitEthernet0/0\n', ex('R2', 'show ip protocols'))

    def test_config_and_reload(self):
        lab(OSPF_LAN)
        ex('R1', 'conf t', 'int g0/0', 'ip ospf cost 50', 'router ospf 1', 'router-id 1.1.1.1', 'passive-interface lo0')
        run = ex('R1', 'show running-config')
        self.assertIn('router ospf 1\n router-id 1.1.1.1\n passive-interface Loopback0\n'
                      ' network 10.0.0.0 0.0.0.255 area 0\n network 1.1.1.1 0.0.0.0 area 0\n!\n', run)
        self.assertIn(' ip ospf cost 50\n', run)
        ex('R1', 'write', 'reload')
        self.assertEqual(ex('R1', 'show running-config'), run)
        self.assertRegex(ex('R1', 'show ip route ospf'), r'\[110/51\]')


OSPF_LINE = """lab ospf-line
device R1 router at 2 0
device R2 router at 22 0
device R3 router at 42 0
device PC1 pc at 0 8 ip 10.1.1.10/24 gw 10.1.1.1
device PC3 pc at 40 8 ip 10.3.3.10/24 gw 10.3.3.1
link R1 Gi0/0 R2 Gi0/0
link R2 Gi0/1 R3 Gi0/1
link R1 Gi0/1 R3 Gi0/0
link R1 Gi0/2 PC1 eth0
link R3 Gi0/2 PC3 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.13.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.1.1.1 255.255.255.0
 no shutdown
router ospf 1
 router-id 1.1.1.1
 network 10.0.0.0 0.255.255.255 area 0
 passive-interface GigabitEthernet0/2
end
config R2
hostname R2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 2.2.2.2
 network 10.0.0.0 0.255.255.255 area 0
end
config R3
hostname R3
interface GigabitEthernet0/0
 ip address 10.0.13.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.23.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.3.3.1 255.255.255.0
 no shutdown
router ospf 1
 router-id 3.3.3.3
 network 10.0.0.0 0.255.255.255 area 0
 passive-interface GigabitEthernet0/2
end
"""


class OspfPaths(unittest.TestCase):

    def setUp(self):
        lab(OSPF_LINE)

    def test_shortest_and_equal_cost(self):
        out = ex('R1', 'show ip route ospf')
        self.assertRegex(out, r'O        10\.3\.3\.0/24 \[110/2\] via 10\.0\.13\.2, [\d:]+, GigabitEthernet0/1\n')
        self.assertRegex(out, r'O        10\.0\.23\.0/30 \[110/2\] via 10\.0\.12\.2, [\d:]+, GigabitEthernet0/0\n'
                              r' {22}\[110/2\] via 10\.0\.13\.2, [\d:]+, GigabitEthernet0/1\n')
        self.assertIn('bytes=32', ex('PC1', 'ping 10.3.3.10'))

    def test_cost_moves_the_path(self):
        ex('R1', 'conf t', 'int g0/1', 'ip ospf cost 10')
        self.assertRegex(ex('R1', 'show ip route ospf'), r'10\.3\.3\.0/24 \[110/3\] via 10\.0\.12\.2')

    def test_failover(self):
        ex('R1', 'conf t', 'int g0/1', 'shutdown')
        self.assertRegex(ex('R1', 'show ip route ospf'), r'10\.3\.3\.0/24 \[110/3\] via 10\.0\.12\.2')
        self.assertIn('bytes=32', ex('PC1', 'ping 10.3.3.10'))

    def test_default_originate(self):
        ex('R1', 'conf t', 'int lo1', 'ip address 203.0.113.2 255.255.255.255', 'ip route 0.0.0.0 0.0.0.0 Loopback1',
           'router ospf 1', 'default-information originate')
        out = ex('R3', 'show ip route')
        self.assertIn('Gateway of last resort is 10.0.13.1 to network 0.0.0.0', out)
        self.assertRegex(out, r'O\*E2  0\.0\.0\.0/0 \[110/1\] via 10\.0\.13\.1, [\d:]+, GigabitEthernet0/0')

    def test_inter_area(self):
        ex('R3', 'conf t', 'router ospf 1', 'no network 10.0.0.0 0.255.255.255 area 0',
           'network 10.0.13.0 0.0.0.3 area 0', 'network 10.0.23.0 0.0.0.3 area 0', 'network 10.3.3.0 0.0.0.255 area 1')
        self.assertRegex(ex('R1', 'show ip route ospf'), r'O IA     10\.3\.3\.0/24 \[110/2\]')

    def test_network_type_mismatch(self):
        ex('R2', 'conf t', 'int g0/1', 'ip ospf network point-to-point')
        self.assertIn('2.2.2.2', ex('R3', 'show ip ospf neighbor'))
        self.assertNotRegex(ex('R3', 'show ip route ospf'), r'via 10\.0\.23\.1')

    def test_adjacency_messages(self):
        c = Console(NETSIM, 'R1', ENV)
        try:
            c.line('')
            c.line('en')
            c.line('conf t')
            c.line('int g0/0')
            out = clean(c.line('shutdown', 2.5))
            self.assertIn('%OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from FULL to DOWN, '
                          'Neighbor Down: Interface down or detached', out)
            out = clean(c.line('no shutdown', 5))
            self.assertIn('%OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/0 from LOADING to FULL, '
                          'Loading Done', out)
        finally:
            c.close()


NAT_LAB = """lab nat
device R1 router at 16 0
device ISP router at 40 0
device SW1 switch at 15 7
device PC1 pc at 2 14 ip 192.168.1.10/24 gw 192.168.1.1
device PC2 pc at 28 14 ip 192.168.1.20/24 gw 192.168.1.1
device WEB pc at 54 7 ip 198.51.100.10/24 gw 198.51.100.1 serve http,dns
link R1 Gi0/0 SW1 Gi0/1
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
link R1 Gi0/1 ISP Gi0/1
link ISP Gi0/2 WEB eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 203.0.113.2 255.255.255.252
 no shutdown
ip route 0.0.0.0 0.0.0.0 203.0.113.1
end
config ISP
hostname ISP
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.0
 no shutdown
end
"""


class Acls(unittest.TestCase):

    def setUp(self):
        lab(NAT_LAB)
        ex('ISP', 'conf t', 'ip route 192.168.1.0 255.255.255.0 203.0.113.2')

    def test_standard(self):
        ex('R1', 'conf t', 'access-list 10 deny host 192.168.1.20', 'access-list 10 permit any',
           'int g0/1', 'ip access-group 10 out')
        self.assertIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))
        out = ex('PC2', 'ping 198.51.100.10')
        self.assertIn('Reply from 192.168.1.1: Destination net unreachable.', out)
        out = ex('R1', 'show access-lists')
        self.assertIn('Standard IP access list 10\n    10 deny   192.168.1.20 (4 matches)\n    20 permit any', out)

    def test_wildcard_is_masked(self):
        ex('R1', 'conf t', 'access-list 5 permit 192.168.1.77 0.0.0.255')
        self.assertIn('access-list 5 permit 192.168.1.0 0.0.0.255\n', ex('R1', 'show running-config'))
        self.assertIn('    10 permit 192.168.1.0, wildcard bits 0.0.0.255', ex('R1', 'show access-lists 5'))

    def test_extended_named(self):
        ex('R1', 'conf t', 'ip access-list extended NOWEB', 'deny tcp 192.168.1.0 0.0.0.255 any eq 80',
           'permit ip any any', 'int g0/0', 'ip access-group NOWEB in')
        self.assertIn('Failed to connect to 198.51.100.10 port 80', ex('PC1', 'curl http://198.51.100.10/'))
        self.assertIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))
        out = ex('R1', 'show ip access-lists NOWEB')
        self.assertIn('Extended IP access list NOWEB\n    10 deny tcp 192.168.1.0 0.0.0.255 any eq www (', out)
        run = ex('R1', 'show running-config')
        self.assertIn('ip access-list extended NOWEB\n deny tcp 192.168.1.0 0.0.0.255 any eq www\n permit ip any any\n', run)
        self.assertIn(' ip access-group NOWEB in\n', run)

    def test_sequence_numbers(self):
        ex('R1', 'conf t', 'ip access-list standard L', 'permit host 1.1.1.1', 'permit host 3.3.3.3',
           '15 permit host 2.2.2.2', 'no 10')
        out = ex('R1', 'show access-lists L')
        self.assertIn('    15 permit 2.2.2.2\n    20 permit 3.3.3.3\n', out)
        self.assertNotIn('1.1.1.1', out)

    def test_implicit_deny(self):
        ex('R1', 'conf t', 'access-list 101 permit tcp any any eq www', 'int g0/0', 'ip access-group 101 in')
        self.assertIn('served by WEB', ex('PC1', 'curl http://198.51.100.10/'))
        self.assertNotIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))

    def test_established(self):
        ex('R1', 'conf t', 'access-list 110 permit tcp any 192.168.1.0 0.0.0.255 established',
           'int g0/1', 'ip access-group 110 in')
        self.assertIn('served by WEB', ex('PC1', 'curl http://198.51.100.10/'))
        self.assertNotIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))

    def test_bad_syntax(self):
        out = ex('R1', 'conf t', 'access-list 101 permit tcp any any eq notaport')
        self.assertIn("% Invalid input detected at '^' marker.", out)
        caret = [l for l in out.split('\n') if l.strip() == '^'][0]
        self.assertEqual(caret.index('^'), len('access-list 101 permit tcp any any eq '))


class Nat(unittest.TestCase):

    def setUp(self):
        lab(NAT_LAB)
        ex('R1', 'conf t', 'access-list 1 permit 192.168.1.0 0.0.0.255', 'int g0/0', 'ip nat inside',
           'int g0/1', 'ip nat outside')

    def test_without_nat_no_way_back(self):
        self.assertNotIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))

    def test_overload(self):
        ex('R1', 'conf t', 'ip nat inside source list 1 interface g0/1 overload')
        self.assertIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))
        self.assertIn('served by WEB', ex('PC2', 'curl http://198.51.100.10/'))
        out = ex('R1', 'show ip nat translations')
        self.assertIn('Pro Inside global      Inside local       Outside local      Outside global\n', out)
        self.assertRegex(out, r'icmp 203\.0\.113\.2:\d+ +192\.168\.1\.10:\d+ +198\.51\.100\.10:\d+')
        self.assertRegex(out, r'tcp 203\.0\.113\.2:\d+ +192\.168\.1\.20:\d+ +198\.51\.100\.10:80 ')
        ex('R1', 'clear ip nat translation *')
        self.assertNotIn('192.168', ex('R1', 'show ip nat translations'))

    def test_static(self):
        ex('R1', 'conf t', 'ip nat inside source static 192.168.1.20 203.0.113.5')
        ex('ISP', 'conf t', 'ip route 203.0.113.5 255.255.255.255 203.0.113.2')
        self.assertIn('bytes=32', ex('PC2', 'ping 198.51.100.10'))
        self.assertIn('bytes=32', ex('WEB', 'ping 203.0.113.5'))
        self.assertIn('--- 203.0.113.5        192.168.1.20       ---                ---', ex('R1', 'show ip nat translations'))
        self.assertIn('ip nat inside source static 192.168.1.20 203.0.113.5\n', ex('R1', 'show running-config'))
        self.assertIn('Network address translation is enabled, interface in domain inside',
                      ex('R1', 'show ip interface g0/0'))
        self.assertIn('Outgoing access list is not set', ex('R1', 'show ip interface g0/0'))

    def test_pool_runs_out(self):
        ex('R1', 'conf t', 'ip nat pool ONE 203.0.113.9 203.0.113.9 netmask 255.255.255.252',
           'ip nat inside source list 1 pool ONE')
        ex('ISP', 'conf t', 'ip route 203.0.113.8 255.255.255.252 203.0.113.2')
        self.assertIn('bytes=32', ex('PC1', 'ping 198.51.100.10'))
        self.assertNotIn('bytes=32', ex('PC2', 'ping 198.51.100.10'))


DHCP_LAB = """lab dhcp
device R1 router at 16 0
device R2 router at 40 0
device SW1 switch at 15 7
device PC1 pc at 2 14 dhcp
device PC2 pc at 28 14 dhcp
device PC9 pc at 54 7 dhcp
link R1 Gi0/0 SW1 Gi0/1
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
link R1 Gi0/1 R2 Gi0/1
link R2 Gi0/2 PC9 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.12.1 255.255.255.252
 no shutdown
ip route 192.168.9.0 255.255.255.0 10.0.12.2
end
config R2
hostname R2
interface GigabitEthernet0/1
 ip address 10.0.12.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 192.168.9.1 255.255.255.0
 no shutdown
ip route 192.168.1.0 255.255.255.0 10.0.12.1
end
"""

POOLS = ('conf t', 'ip dhcp excluded-address 192.168.1.1 192.168.1.10', 'ip dhcp pool LAN',
         'network 192.168.1.0 255.255.255.0', 'default-router 192.168.1.1', 'dns-server 8.8.8.8',
         'ip dhcp pool FAR', 'network 192.168.9.0 255.255.255.0', 'default-router 192.168.9.1')


class Dhcp(unittest.TestCase):

    def setUp(self):
        lab(DHCP_LAB)

    def test_no_server(self):
        out = ex('PC1', 'ipconfig /renew')
        self.assertIn('unable to contact your DHCP server. Request has timed out.', out)
        self.assertIn('Autoconfiguration IPv4 Address. . : 169.254.', ex('PC1', 'ipconfig'))

    def test_server_and_exclusions(self):
        ex('R1', *POOLS)
        out = ex('PC1', 'ipconfig /renew')
        self.assertIn('IPv4 Address. . . . . . . . . . . : 192.168.1.11\n', out)
        self.assertIn('Default Gateway . . . . . . . . . : 192.168.1.1\n', out)
        self.assertIn('bytes=32', ex('PC1', 'ping 192.168.1.1'))
        out = ex('R1', 'show ip dhcp binding')
        self.assertRegex(out, r'192\.168\.1\.11 +01[0-9a-f]{2}\.[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{2} +.* Automatic  Active     GigabitEthernet0/0')
        run = ex('R1', 'show running-config')
        self.assertIn('ip dhcp excluded-address 192.168.1.1 192.168.1.10\n', run)
        self.assertIn('ip dhcp pool LAN\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1 \n'
                      ' dns-server 8.8.8.8 \n', run)

    def test_relay(self):
        ex('R1', *POOLS)
        self.assertIn('unable to contact', ex('PC9', 'ipconfig /renew'))
        ex('R2', 'conf t', 'int g0/2', 'ip helper-address 10.0.12.1')
        out = ex('PC9', 'ipconfig /renew', 'ipconfig /all')
        self.assertIn('IPv4 Address. . . . . . . . . . . : 192.168.9.2', out)
        self.assertIn('DHCP Server . . . . . . . . . . . : 10.0.12.1', out)

    def test_release(self):
        ex('R1', *POOLS)
        ex('PC1', 'ipconfig /renew')
        ex('PC1', 'ipconfig /release')
        self.assertNotIn('192.168.1.11', ex('R1', 'show ip dhcp binding'))

    def test_router_client(self):
        ex('R1', *POOLS[:1], 'ip dhcp pool WAN', 'network 10.0.12.0 255.255.255.252', 'default-router 10.0.12.1')
        ex('R2', 'conf t', 'int g0/1', 'no ip address', 'ip address dhcp')
        out = ex('R2', 'show ip interface brief', 'show ip route')
        self.assertRegex(out, r'GigabitEthernet0/1 +10\.0\.12\.2 +YES DHCP ')
        self.assertIn('S*    0.0.0.0/0 [254/0] via 10.0.12.1', out)


STP_LAB = """lab stp
device SW1 switch at 20 0
device SW2 switch at 4 8
device SW3 switch at 36 8
device PC1 pc at 2 16 ip 10.0.0.1/24
device PC3 pc at 38 16 ip 10.0.0.3/24
link SW1 Gi0/1 SW2 Gi0/1
link SW1 Gi0/2 SW3 Gi0/1
link SW2 Gi0/2 SW3 Gi0/2
link SW2 Fa0/23 SW3 Fa0/23
link SW2 Fa0/24 SW3 Fa0/24
link SW2 Fa0/1 PC1 eth0
link SW3 Fa0/1 PC3 eth0
"""
for _sw in ('SW1', 'SW2', 'SW3'):
    STP_LAB += "config %s\nhostname %s\ninterface range GigabitEthernet0/1 - 2\n switchport mode trunk\nend\n" % (_sw, _sw)


def ports(dev, vlan=1):
    out = ex(dev, 'show spanning-tree vlan %d' % vlan)
    return {l.split()[0]: (l.split()[1], l.split()[2]) for l in out.split('\n')
            if l[:2] in ('Fa', 'Gi', 'Po') and len(l.split()) > 3}


class SpanningTree(unittest.TestCase):

    def setUp(self):
        lab(STP_LAB)

    def test_lowest_mac_is_root_and_loops_block(self):
        out = ex('SW1', 'show spanning-tree vlan 1')
        self.assertIn('             This bridge is the root\n', out)
        self.assertIn('Interface           Role Sts Cost      Prio.Nbr Type\n', out)
        self.assertEqual(ports('SW3')['Gi0/2'], ('Altn', 'BLK'))
        self.assertEqual(ports('SW3')['Fa0/23'], ('Altn', 'BLK'))
        self.assertEqual(ports('SW2')['Gi0/2'], ('Desg', 'FWD'))
        self.assertIn('Packets: Sent = 4, Received = 4', ex('PC1', 'ping 10.0.0.3'))

    def test_root_primary(self):
        ex('SW3', 'conf t', 'spanning-tree vlan 1 root primary')
        out = ex('SW3', 'show spanning-tree vlan 1')
        self.assertIn('This bridge is the root', out)
        self.assertIn('Bridge ID  Priority    24577  (priority 24576 sys-id-ext 1)', out)
        self.assertIn('spanning-tree vlan 1 priority 24576\n', ex('SW3', 'show running-config'))
        self.assertEqual(ports('SW1')['Gi0/2'], ('Root', 'FWD'))

    def test_priority_increments(self):
        out = ex('SW1', 'conf t', 'spanning-tree vlan 1 priority 1000')
        self.assertIn('% Bridge Priority must be in increments of 4096.', out)

    def test_cut_the_root_port(self):
        ex('SW3', 'conf t', 'int g0/1', 'shutdown')
        self.assertEqual(ports('SW3')['Gi0/2'], ('Root', 'FWD'))
        self.assertIn('Received = 4', ex('PC1', 'ping 10.0.0.3'))

    def test_portfast_and_bpduguard(self):
        out = ex('SW2', 'conf t', 'int fa0/23', 'spanning-tree portfast', 'spanning-tree bpduguard enable')
        self.assertIn('%Warning: portfast should only be enabled on ports connected to a single', out)
        self.assertIn('err-disabled', ex('SW2', 'show interfaces status'))
        self.assertIn('FastEthernet0/23 is down, line protocol is down (err-disabled)', ex('SW2', 'show interfaces fa0/23'))
        ex('SW2', 'conf t', 'int fa0/23', 'no spanning-tree bpduguard enable', 'shutdown', 'no shutdown')
        self.assertNotIn('err-disabled', ex('SW2', 'show interfaces status'))
        self.assertIn('P2p Edge', ex('SW1', 'conf t', 'int g0/1', 'spanning-tree portfast', 'do show spanning-tree') or
                      ex('SW1', 'show spanning-tree'))

    def test_rapid(self):
        ex('SW1', 'conf t', 'spanning-tree mode rapid-pvst')
        self.assertIn('Spanning tree enabled protocol rstp', ex('SW1', 'show spanning-tree'))
        self.assertIn('Switch is in rapid-pvst mode', ex('SW1', 'show spanning-tree summary'))


def logs(dev, wait=0.6):
    time.sleep(wait)
    return ex(dev, 'show logging')


class StpGuards(unittest.TestCase):
    """Root guard, loop guard, BPDU filter, spanning tree off, storm control."""

    def setUp(self):
        lab(STP_LAB)

    def test_root_guard(self):
        ex('SW1', 'conf t', 'int range g0/1 - 2', 'spanning-tree guard root')
        self.assertIn(' spanning-tree guard root\n', ex('SW1', 'show running-config interface g0/1'))
        out = ex('SW3', 'conf t', 'spanning-tree vlan 1 priority 0')
        out = logs('SW1')
        self.assertIn('%SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port GigabitEthernet0/2 on VLAN0001.', out)
        sw1 = ex('SW1', 'show spanning-tree vlan 1')
        self.assertIn('This bridge is the root', sw1)
        self.assertRegex(sw1, r'Gi0/2 +Desg BKN\* \d+ +128\.\d+ +P2p \*ROOT_Inc')
        out = ex('SW1', 'show spanning-tree inconsistentports')
        self.assertIn('VLAN0001             GigabitEthernet0/2       Root Inconsistent', out)
        self.assertIn('Number of inconsistent ports (segments) in the system : 2', out)
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))
        ex('SW3', 'conf t', 'no spanning-tree vlan 1 priority 0')
        self.assertIn('ROOTGUARD_UNBLOCK: Root guard unblocking port GigabitEthernet0/2', logs('SW1'))
        self.assertIn('in the system : 0', ex('SW1', 'show spanning-tree inconsistentports'))

    def test_bpdu_loss_without_loop_guard_storms(self):
        self.assertEqual(ports('SW3')['Gi0/2'], ('Altn', 'BLK'))
        ex('SW2', 'conf t', 'int g0/2', 'spanning-tree bpdufilter enable')
        self.assertEqual(ports('SW3')['Gi0/2'], ('Desg', 'FWD'))
        self.assertIn('%SW_MATM-4-MACFLAP_NOTIF: Host', logs('SW3'))
        self.assertNotIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))
        ex('SW2', 'conf t', 'int g0/2', 'no spanning-tree bpdufilter enable')
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))

    def test_loop_guard(self):
        ex('SW3', 'conf t', 'spanning-tree loopguard default')
        self.assertIn('Loopguard Default                       is enabled', ex('SW3', 'show spanning-tree summary'))
        self.assertIn('spanning-tree loopguard default\n', ex('SW3', 'show running-config'))
        ex('SW2', 'conf t', 'int g0/2', 'spanning-tree bpdufilter enable')
        self.assertIn(' spanning-tree bpdufilter enable\n', ex('SW2', 'show running-config interface g0/2'))
        self.assertRegex(ex('SW3', 'show spanning-tree vlan 1'), r'Gi0/2 +Desg BKN\* .*\*LOOP_Inc')
        self.assertIn('LOOPGUARD_BLOCK: Loop guard blocking port GigabitEthernet0/2 on VLAN0001.', logs('SW3'))
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))
        ex('SW2', 'conf t', 'int g0/2', 'no spanning-tree bpdufilter enable')
        self.assertEqual(ports('SW3')['Gi0/2'], ('Altn', 'BLK'))
        self.assertIn('LOOPGUARD_UNBLOCK', logs('SW3'))

    def test_bpdufilter_stops_bpduguard(self):
        ex('SW2', 'conf t', 'int fa0/23', 'spanning-tree bpdufilter enable', 'spanning-tree bpduguard enable')
        self.assertNotIn('err-disabled', ex('SW2', 'show interfaces status'))

    def test_spanning_tree_off_storms(self):
        for sw in ('SW1', 'SW2', 'SW3'):
            ex(sw, 'conf t', 'no spanning-tree vlan 1')
        self.assertIn('no spanning-tree vlan 1\n', ex('SW2', 'show running-config'))
        self.assertIn('Spanning tree instance(s) for vlan 1 does not exist.', ex('SW1', 'show spanning-tree vlan 1'))
        self.assertNotIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))
        ex('SW2', 'conf t', 'spanning-tree vlan 1')
        ex('SW1', 'conf t', 'spanning-tree vlan 1')
        ex('SW3', 'conf t', 'spanning-tree vlan 1')
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))

    def test_bpdus_cross_a_switch_with_spanning_tree_off(self):
        ex('SW2', 'conf t', 'int range fa0/23 - 24', 'shutdown')
        ex('SW2', 'conf t', 'no spanning-tree vlan 1')
        ex('SW3', 'conf t', 'no spanning-tree vlan 1')
        # SW1 hears its own BPDUs come back through them: one of its ports is a backup
        self.assertEqual(ports('SW1')['Gi0/2'], ('Back', 'BLK'))
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))
        ex('SW1', 'conf t', 'no spanning-tree vlan 1')
        self.assertNotIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))

    def test_storm_control_shutdown(self):
        for sw in ('SW1', 'SW2', 'SW3'):
            ex(sw, 'conf t', 'no spanning-tree vlan 1')
        ex('SW1', 'conf t', 'int g0/2', 'storm-control broadcast level 1.00', 'storm-control action shutdown')
        self.assertIn(' storm-control broadcast level 1.00\n storm-control action shutdown\n',
                      ex('SW1', 'show running-config interface g0/2'))
        # only one link left in the triangle (the Fa pair is a second SW2-SW3 loop)
        ex('SW2', 'conf t', 'int range fa0/23 - 24', 'shutdown')
        out = logs('SW1')
        self.assertIn('%STORM_CONTROL-3-SHUTDOWN: A packet storm was detected on GigabitEthernet0/2. '
                      'The interface has been disabled.', out)
        self.assertIn('%PM-4-ERR_DISABLE: storm-control error detected on Gi0/2', out)
        self.assertRegex(ex('SW1', 'show storm-control'), r'Gi0/2 +Error Disabled +1\.00% +1\.00% +0\.00%')
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))

    def test_storm_control_filter(self):
        ex('SW2', 'conf t', 'int g0/2', 'spanning-tree bpdufilter enable')   # a loop: SW1-SW2-SW3
        ex('SW3', 'conf t', 'int g0/2', 'storm-control action trap', 'storm-control broadcast level 5')
        self.assertIn('%STORM_CONTROL-3-FILTERED: A packet storm was detected on Gi0/2.', logs('SW3'))
        self.assertRegex(ex('SW3', 'show storm-control g0/2'), r'Gi0/2 +Blocking +5\.00% +5\.00% +100\.00%')
        self.assertIn('bytes=32 time', ex('PC1', 'ping 10.0.0.3'))
        ex('SW2', 'conf t', 'int g0/2', 'no spanning-tree bpdufilter enable')
        self.assertRegex(ex('SW3', 'show storm-control'), r'Gi0/2 +Forwarding +5\.00% ')


class EtherChannel(unittest.TestCase):

    def setUp(self):
        lab(STP_LAB)

    def bundle(self, a, b):
        ex('SW2', 'conf t', 'int range fa0/23 - 24', 'channel-group 1 mode ' + a)
        ex('SW3', 'conf t', 'int range fa0/23 - 24', 'channel-group 1 mode ' + b)
        return ex('SW2', 'show etherchannel summary')

    def test_lacp(self):
        out = ex('SW2', 'conf t', 'int range fa0/23 - 24', 'channel-group 1 mode active')
        self.assertIn('Creating a port-channel interface Port-channel 1', out)
        out = self.bundle('active', 'passive')
        self.assertRegex(out, r'1 +Po1\(SU\) +LACP +Fa0/23\(P\) +Fa0/24\(P\)')
        self.assertIn('Po1', ports('SW3'))
        self.assertNotIn('Fa0/23', ports('SW3'))

    def test_modes(self):
        self.assertIn('Fa0/23(P)', self.bundle('desirable', 'auto'))
        lab(STP_LAB)
        self.assertNotIn('Fa0/23(P)', self.bundle('passive', 'passive'))
        lab(STP_LAB)
        self.assertNotIn('Fa0/23(P)', self.bundle('on', 'active'))

    def test_mismatch_suspends(self):
        ex('SW2', 'conf t', 'int fa0/24', 'switchport access vlan 10')
        self.assertNotIn('Fa0/24(P)', self.bundle('active', 'active'))

    def test_trunk_shows_the_bundle(self):
        self.bundle('active', 'active')
        ex('SW2', 'conf t', 'int po1', 'switchport mode trunk')
        out = ex('SW2', 'show interfaces trunk')
        self.assertIn('Po1         on               802.1q         trunking      1\n', out)
        self.assertNotIn('Fa0/23', out)

    def test_po_config(self):
        self.bundle('active', 'active')
        ex('SW2', 'conf t', 'int po1', 'switchport mode trunk')
        run = ex('SW2', 'show running-config')
        self.assertIn('interface Port-channel1\n switchport mode trunk\n', run)
        self.assertIn('interface FastEthernet0/23\n switchport mode trunk\n channel-group 1 mode active\n', run)


PSEC_LAB = """lab psec
device SW1 switch at 10 0
device PC1 pc at 0 8 ip 10.0.0.1/24
device PC2 pc at 20 8 ip 10.0.0.2/24
device PC9 pc at 30 8 ip 10.0.0.9/24
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
config SW1
hostname SW1
interface FastEthernet0/1
 switchport mode access
 switchport port-security
 switchport port-security mac-address sticky
end
"""


class PortSecurity(unittest.TestCase):

    def setUp(self):
        lab(PSEC_LAB)

    def test_dynamic_port_refused(self):
        out = ex('SW1', 'conf t', 'int fa0/2', 'switchport port-security')
        self.assertIn('Command rejected: FastEthernet0/2 is a dynamic port.', out)

    def test_sticky_then_violation(self):
        self.assertIn('Received = 4', ex('PC1', 'ping 10.0.0.2'))
        run = ex('SW1', 'show running-config')
        self.assertRegex(run, r' switchport port-security mac-address sticky [0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\n')
        self.assertIn('OK', ns('unplug', 'PC1', 'eth0'))
        self.assertIn('OK', ns('plug', 'SW1', 'Fa0/1', 'PC9', 'eth0'))
        self.assertNotIn('bytes=32', ex('PC9', 'ping 10.0.0.2'))
        out = ex('SW1', 'show port-security interface fa0/1')
        self.assertIn('Port Status                : Secure-shutdown', out)
        self.assertIn('Security Violation Count   : 1', out)
        self.assertIn('err-disabled', ex('SW1', 'show interfaces status'))

    def test_restrict(self):
        ex('SW1', 'conf t', 'int fa0/1', 'switchport port-security violation restrict')
        ex('PC1', 'ping 10.0.0.2')
        ns('unplug', 'PC1', 'eth0')
        ns('plug', 'SW1', 'Fa0/1', 'PC9', 'eth0')
        self.assertNotIn('bytes=32', ex('PC9', 'ping 10.0.0.2'))
        self.assertNotIn('err-disabled', ex('SW1', 'show interfaces status'))
        self.assertRegex(ex('SW1', 'show port-security'), r'Fa0/1 +1 +1 +\d+ +Restrict')


SSH_LAB = """lab ssh
device R1 router at 0 0
device R2 router at 20 0
device PC1 pc at 0 8 ip 192.168.1.10/24 gw 192.168.1.1
link R1 Gi0/0 R2 Gi0/0
link R1 Gi0/1 PC1 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.1 255.255.255.0
 no shutdown
end
config R2
hostname R2
ip route 0.0.0.0 0.0.0.0 10.0.0.1
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.252
 no shutdown
end
"""

SSH_SETUP = ('conf t', 'ip domain name lab.local', 'crypto key generate rsa general-keys modulus 1024',
             'username admin secret Cisco123', 'ip ssh version 2', 'line vty 0 4', 'login local',
             'transport input ssh', 'end')


class Remote(unittest.TestCase):

    def setUp(self):
        lab(SSH_LAB)

    def test_telnet_needs_a_password(self):
        out = ex('R1', 'telnet 10.0.0.2')
        self.assertIn('Trying 10.0.0.2 ... Open', out)
        self.assertIn('Password required, but none set', out)
        self.assertIn('[Connection to 10.0.0.2 closed by foreign host]', out)

    def test_telnet_password_and_back(self):
        ex('R2', 'conf t', 'line vty 0 4', 'password cisco')
        out = ex('R1', 'telnet 10.0.0.2', 'cisco', 'show users', 'enable', 'exit', 'show users')
        self.assertIn('*  2 vty 0                idle                 00:00:00 10.0.0.1', out)
        self.assertIn('% No password set', out)
        self.assertIn('[Connection to 10.0.0.2 closed by foreign host]', out)
        self.assertTrue(out.rstrip().split('\n')[-3].startswith('*  0 con 0'))

    def test_bad_passwords(self):
        ex('R2', 'conf t', 'line vty 0 4', 'password cisco')
        out = ex('R1', 'telnet 10.0.0.2', 'a', 'b', 'c', 'show users')
        self.assertIn('% Bad passwords', out)
        self.assertIn('*  0 con 0', out)

    def test_crypto_needs_hostname_and_domain(self):
        self.assertIn('% Please define a hostname other than Router.',
                      ex('R2', 'conf t', 'hostname Router', 'crypto key generate rsa'))
        self.assertIn('% Please define a domain-name first.',
                      ex('R2', 'conf t', 'hostname R2', 'crypto key generate rsa'))
        out = ex('R2', 'conf t', 'ip domain name lab.local', 'crypto key generate rsa', '1024')
        self.assertIn('The name for the keys will be: R2.lab.local', out)
        self.assertIn('% Generating 1024 bit RSA keys, keys will be non-exportable...', out)
        self.assertIn('SSH Enabled - version 1.99', ex('R2', 'show ip ssh'))

    def test_ssh_version_2_needs_keys(self):
        out = ex('R2', 'conf t', 'ip ssh version 2')
        self.assertIn('Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).', out)

    def test_ssh_from_router_and_pc(self):
        ex('R2', *SSH_SETUP)
        self.assertIn('% Connection refused by remote host', ex('R1', 'telnet 10.0.0.2'))
        out = ex('R1', 'ssh -l admin 10.0.0.2', 'Cisco123', 'show users', 'exit')
        self.assertIn('admin      idle', out)
        self.assertIn('[Connection to 10.0.0.2 closed by foreign host]', out)
        out = ex('PC1', 'ssh admin@10.0.0.2', 'nope', 'Cisco123', 'show users', 'exit')
        self.assertIn('Permission denied, please try again.', out)
        self.assertIn('192.168.1.10', out)
        self.assertIn('Connection to 10.0.0.2 closed.', out)
        self.assertIn('% Authentication failed.', ex('R1', 'ssh -l admin 10.0.0.2', 'x', 'y', 'z'))
        run = ex('R2', 'show running-config')
        self.assertRegex(run, r'username admin secret 5 \$1\$\S+\n')
        self.assertIn('ip ssh version 2\n', run)
        self.assertIn('line vty 0 4\n login local\n transport input ssh\n', run)

    def test_keys_survive_reload(self):
        ex('R2', *SSH_SETUP)
        ex('R2', 'write memory')
        ex('R2', 'reload', '')
        self.assertIn('SSH Enabled', ex('R2', 'show ip ssh'))

    def test_access_class(self):
        ex('R2', *SSH_SETUP)
        ex('R2', 'conf t', 'access-list 10 permit host 10.0.0.1', 'line vty 0 4', 'access-class 10 in')
        self.assertIn('admin', ex('R1', 'ssh -l admin 10.0.0.2', 'Cisco123', 'show users'))
        out = ex('PC1', 'ssh admin@10.0.0.2')
        self.assertIn('ssh: connect to host 10.0.0.2 port 22: Connection refused', out)

    def test_privilege_15(self):
        ex('R2', *SSH_SETUP)
        ex('R2', 'conf t', 'username boss privilege 15 secret Boss1')
        out = ex('R1', 'ssh -l boss 10.0.0.2', 'Boss1', 'show privilege')
        self.assertIn('Current privilege level is 15', out)


OSPF_TRIANGLE = """# The triangle with OSPF running on every interface, all costs at their defaults.
lab ospf-running
device R1 router at 12 0
device R2 router at 30 7
device R3 router at 50 0
device PC1 pc at 0 0 ip 10.1.1.10/24 gw 10.1.1.1
device PC3 pc at 64 0 ip 10.3.3.10/24 gw 10.3.3.1
link R1 Gi0/1 R3 Gi0/1
link R1 Gi0/0 R2 Gi0/0
link R2 Gi0/1 R3 Gi0/0
link R1 Gi0/2 PC1 eth0
link R3 Gi0/2 PC3 eth0
config R1
hostname R1
interface Loopback0
 ip address 1.1.1.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.13.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.1.1.1 255.255.255.0
 no shutdown
router ospf 1
 network 10.0.0.0 0.255.255.255 area 0
 passive-interface GigabitEthernet0/2
end
config R2
hostname R2
interface Loopback0
 ip address 2.2.2.2 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
 no shutdown
router ospf 1
 network 10.0.0.0 0.255.255.255 area 0
end
config R3
hostname R3
interface Loopback0
 ip address 3.3.3.3 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.13.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.3.3.1 255.255.255.0
 no shutdown
router ospf 1
 network 10.0.0.0 0.255.255.255 area 0
 passive-interface GigabitEthernet0/2
end
"""


class OspfTriangle(unittest.TestCase):

    def test_equal_paths_through_two_segments(self):
        lab(OSPF_TRIANGLE)
        ex('R1', 'conf t', 'int g0/1', 'ip ospf cost 2')
        out = ex('R1', 'show ip route ospf')
        self.assertRegex(out, r'O        10\.3\.3\.0/24 \[110/3\] via 10\.0\.12\.2, [0-9:]+, GigabitEthernet0/0\n'
                              r' +\[110/3\] via 10\.0\.13\.2, [0-9:]+, GigabitEthernet0/1\n')

    def test_dhcp_pool_by_name(self):
        lab(OSPF_TRIANGLE)
        ex('R1', 'conf t', 'ip dhcp pool A', 'network 10.9.9.0 255.255.255.0', 'ip dhcp pool B', 'network 10.8.8.0 255.255.255.0')
        out = ex('R1', 'show ip dhcp pool B')
        self.assertIn('Pool B :', out)
        self.assertNotIn('Pool A :', out)


V6_LAB = """lab v6
device R1 router at 2 0
device R2 router at 22 0
device SW1 switch at 1 7
device PC1 pc at 0 14
device PC2 pc at 12 14 ip6 2001:db8:1::20/64 gw6 2001:db8:1::1
device PC3 pc at 22 8 ip 10.3.3.10/24 gw 10.3.3.1
link R1 Gi0/0 R2 Gi0/0
link R1 Gi0/1 SW1 Gi0/1
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
link R2 Gi0/1 PC3 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 no shutdown
interface GigabitEthernet0/1
 no shutdown
end
config R2
hostname R2
interface GigabitEthernet0/0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.3.3.1 255.255.255.0
 no shutdown
end
"""
V6_R1 = ('conf t', 'ipv6 unicast-routing', 'int g0/1', 'ipv6 address 2001:db8:1::1/64', 'int g0/0',
         'ipv6 address 2001:db8:12::1/64', 'exit', 'ipv6 route ::/0 g0/0 fe80::2', 'end')
V6_R2 = ('conf t', 'ipv6 unicast-routing', 'int g0/1', 'ipv6 address 2001:db8:3::1/64', 'int g0/0',
         'ipv6 address 2001:db8:12::2/64', 'ipv6 address fe80::2 link-local', 'exit',
         'ipv6 route 2001:db8:1::/64 2001:db8:12::1', 'end')
PC3_6 = '2001:db8:3:0:250:79ff:fe65:1'


class Ipv6(unittest.TestCase):

    def setUp(self):
        lab(V6_LAB)

    def test_parse_and_show_compressed(self):
        ex('R1', 'conf t', 'int g0/1', 'ipv6 address 2001:0DB8:0000:0001:0000:0000:0000:0001/64')
        out = ex('R1', 'show ipv6 interface brief')
        self.assertIn('GigabitEthernet0/1     [up/up]\n    FE80::21E:13FF:FE60:2\n    2001:DB8:0:1::1\n', out)
        self.assertIn('GigabitEthernet0/2     [administratively down/down]\n    unassigned\n', out)
        self.assertIn(' ipv6 address 2001:DB8:0:1::1/64\n', ex('R1', 'show running-config'))

    def test_eui64_and_link_local(self):
        ex('R2', 'conf t', 'int g0/0', 'ipv6 address 2001:db8:12::/64 eui-64', 'ipv6 address fe80::2 link-local')
        out = ex('R2', 'show ipv6 interface g0/0')
        self.assertIn('link-local address is FE80::2 ', out)
        self.assertIn('2001:DB8:12:0:21E:13FF:FE61:1, subnet is 2001:DB8:12::/64 [EUI]', out)
        self.assertIn('% Invalid link-local address', ex('R2', 'conf t', 'int g0/0', 'ipv6 address 2001:db8::5 link-local'))

    def test_overlap(self):
        ex('R1', 'conf t', 'int g0/1', 'ipv6 address 2001:db8:1::1/64')
        out = ex('R1', 'conf t', 'int g0/0', 'ipv6 address 2001:db8:1::2/64')
        self.assertIn('% 2001:DB8:1::/64 is overlapping with 2001:DB8:1::/64 on GigabitEthernet0/1', out)

    def test_slaac_needs_unicast_routing(self):
        ex('R1', 'conf t', 'int g0/1', 'ipv6 address 2001:db8:1::1/64')
        self.assertNotIn('IPv6 Address. .', ex('PC1', 'ipconfig'))
        ex('R1', 'conf t', 'ipv6 unicast-routing')
        out = ex('PC1', 'ipconfig')
        self.assertIn('   IPv6 Address. . . . . . . . . . . : 2001:db8:1:0:250:79ff:fe63:1\n', out)
        self.assertIn('   Default Gateway . . . . . . . . . : fe80::21e:13ff:fe60:2%12\n', out)
        self.assertIn('Reply from 2001:db8:1::20: time<1ms', ex('PC1', 'ping 2001:db8:1::20'))

    def test_static_routes_end_to_end(self):
        ex('R1', *V6_R1)
        self.assertIn('Destination host unreachable', ex('PC2', 'ping ' + PC3_6))
        ex('R2', *V6_R2)
        self.assertIn('Reply from %s: time<1ms' % PC3_6, ex('PC2', 'ping ' + PC3_6))
        out = ex('R1', 'show ipv6 route')
        self.assertIn('S   ::/0 [1/0]\n     via FE80::2, GigabitEthernet0/0\n', out)
        self.assertIn('L   FF00::/8 [0/0]\n     via Null0, receive\n', out)
        self.assertIn('S   2001:DB8:1::/64 [1/0]\n     via 2001:DB8:12::1\n', ex('R2', 'show ipv6 route static'))
        self.assertIn('!!!!!', ex('R1', 'ping ' + PC3_6))
        out = ex('PC1', 'tracert ' + PC3_6)
        self.assertIn('  2    <1 ms    <1 ms    <1 ms  2001:db8:12::2 ', out)

    def test_link_local_next_hop_needs_interface(self):
        out = ex('R1', 'conf t', 'ipv6 route ::/0 fe80::2')
        self.assertIn('% Interface has to be specified for a link-local nexthop', out)

    def test_no_route(self):
        ex('R1', 'conf t', 'int g0/1', 'ipv6 address 2001:db8:1::1/64')
        self.assertIn('% No valid route for destination', ex('R1', 'ping 2001:db8:99::1'))

    def test_pc_netsh(self):
        out = ex('PC1', 'netsh interface ipv6 add address "Ethernet0" 2001:db8:1::10')
        self.assertIn('Ok.', out)
        ex('R1', 'conf t', 'int g0/1', 'ipv6 address 2001:db8:1::1/64')
        self.assertIn('Reply from 2001:db8:1::1', ex('PC1', 'ping 2001:db8:1::1'))
        self.assertIn('2001:db8:1::10', ex('PC1', 'ipconfig'))


SVC_LAB = """lab services
device R1 router at 4 0
device R2 router at 28 0
device R3 router at 16 -8
device SW1 switch at 16 8
device PC1 pc at 8 16 ip 192.168.1.10/24 gw 192.168.1.1 dns 10.3.3.100
device SRV1 pc at 36 -8 ip 10.3.3.100/24 gw 10.3.3.1 serve syslog,ntp,dns,http
link R1 Gi0/0 R3 Gi0/0
link R2 Gi0/0 R3 Gi0/1
link R3 Gi0/2 SRV1 eth0
link R1 Gi0/1 SW1 Gi0/1
link R2 Gi0/1 SW1 Gi0/2
link SW1 Fa0/1 PC1 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.13.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.2 255.255.255.0
 no shutdown
ip route 0.0.0.0 0.0.0.0 10.0.13.2
end
config R2
hostname R2
interface GigabitEthernet0/0
 ip address 10.0.23.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.3 255.255.255.0
 no shutdown
ip route 0.0.0.0 0.0.0.0 10.0.23.2
end
config R3
hostname R3
interface GigabitEthernet0/0
 ip address 10.0.13.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.23.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.3.3.1 255.255.255.0
 no shutdown
ip route 192.168.1.0 255.255.255.0 10.0.13.1
ip route 192.168.1.0 255.255.255.0 10.0.23.1 5
end
config SW1
hostname SW1
end
"""
SNOOP_LAB = """lab snooping
device R1 router at 4 0
device ROGUE router at 30 0
device SW1 switch at 16 8
device PC1 pc at 4 16 dhcp
device PC2 pc at 28 16 dhcp
link R1 Gi0/1 SW1 Gi0/1
link ROGUE Gi0/1 SW1 Fa0/5
link SW1 Fa0/1 PC1 eth0
link SW1 Fa0/2 PC2 eth0
config R1
hostname R1
ip dhcp excluded-address 192.168.1.1 192.168.1.10
ip dhcp pool LAN
 network 192.168.1.0 255.255.255.0
 default-router 192.168.1.1
interface GigabitEthernet0/1
 ip address 192.168.1.1 255.255.255.0
 no shutdown
end
config ROGUE
hostname ROGUE
ip dhcp pool EVIL
 network 172.16.66.0 255.255.255.0
 default-router 172.16.66.1
interface GigabitEthernet0/1
 ip address 172.16.66.1 255.255.255.0
 no shutdown
end
config SW1
hostname SW1
interface range FastEthernet0/1 - 2
 switchport mode access
end
"""
HSRP = ('conf t', 'int g0/1', 'standby 1 ip 192.168.1.1')


class Hsrp(unittest.TestCase):

    def setUp(self):
        lab(SVC_LAB)
        ex('R1', *HSRP, 'standby 1 priority 110', 'standby 1 preempt')
        ex('R2', *HSRP)

    def test_active_standby(self):
        out = ex('R1', 'show standby brief')
        self.assertIn('Interface   Grp  Pri P State   Active          Standby         Virtual IP\n', out)
        self.assertIn('Gi0/1       1    110 P Active  local           192.168.1.3     192.168.1.1\n', out)
        self.assertIn('Gi0/1       1    100   Standby 192.168.1.2     local           192.168.1.1\n', ex('R2', 'show standby brief'))
        self.assertIn('Active virtual MAC address is 0000.0c07.ac01 (MAC In Use)', ex('R1', 'show standby'))
        self.assertIn('bytes=32', ex('PC1', 'ping 10.3.3.100'))
        self.assertIn(' standby 1 ip 192.168.1.1\n standby 1 priority 110\n standby 1 preempt\n',
                      ex('R1', 'show running-config'))

    def test_failover_and_preempt(self):
        ex('R1', 'conf t', 'int g0/1', 'shutdown')
        self.assertIn('Active  local', ex('R2', 'show standby brief'))
        self.assertIn('  1    <1 ms    <1 ms    <1 ms   192.168.1.3 ', ex('PC1', 'tracert 10.3.3.100'))
        ex('R1', 'conf t', 'int g0/1', 'no shutdown')
        self.assertIn('Active  local', ex('R1', 'show standby brief'))

    def test_no_preempt_keeps_the_active(self):
        ex('R1', 'conf t', 'int g0/1', 'no standby 1 preempt', 'shutdown')
        ex('R1', 'conf t', 'int g0/1', 'no shutdown')
        self.assertIn('Active  local', ex('R2', 'show standby brief'))
        self.assertIn('110   Standby', ex('R1', 'show standby brief'))

    def test_vip_on_the_subnet(self):
        out = ex('R1', 'conf t', 'int g0/1', 'standby 2 ip 10.9.9.9')
        self.assertIn('% Address 10.9.9.9 in group 2 is not on the subnet of GigabitEthernet0/1', out)


class HsrpTrack(unittest.TestCase):
    """standby N track IF: the priority drops while the interface is down."""

    def setUp(self):
        lab(SVC_LAB)
        ex('R1', *HSRP, 'standby 1 priority 110', 'standby 1 preempt', 'standby 1 track g0/0 20')
        ex('R2', *HSRP, 'standby 1 preempt')

    def test_track_moves_the_active(self):
        self.assertIn(' standby 1 track GigabitEthernet0/0 20\n', ex('R1', 'show running-config'))
        self.assertIn('110 P Active', ex('R1', 'show standby brief'))
        ex('R1', 'conf t', 'int g0/0', 'shutdown')
        out = ex('R1', 'show standby')
        self.assertIn('  Priority 90 (configured 110)\n    Track interface GigabitEthernet0/0 state Down decrement 20\n', out)
        self.assertIn('State is Standby', out)
        self.assertIn('Active  local', ex('R2', 'show standby brief'))
        ex('R1', 'conf t', 'int g0/0', 'no shutdown')
        self.assertIn('110 P Active', ex('R1', 'show standby brief'))

    def test_default_decrement_and_removal(self):
        ex('R1', 'conf t', 'int g0/1', 'no standby 1 track g0/0', 'standby 1 track g0/0')
        self.assertIn(' standby 1 track GigabitEthernet0/0 10\n', ex('R1', 'show running-config'))
        ex('R1', 'conf t', 'int g0/1', 'no standby 1 track g0/0')
        self.assertNotIn('track', ex('R1', 'show running-config'))


VRRP = ('conf t', 'int g0/1', 'vrrp 1 ip 192.168.1.1')


class Vrrp(unittest.TestCase):

    def setUp(self):
        lab(SVC_LAB)
        ex('R1', *VRRP, 'vrrp 1 priority 110')
        ex('R2', *VRRP)

    def test_master_and_backup(self):
        out = ex('R1', 'show vrrp brief')
        self.assertIn('Interface          Grp Pri Time  Own Pre State   Master addr     Group addr\n', out)
        self.assertIn('Gi0/1              1   110 3570      Y   Master  192.168.1.2     192.168.1.1\n', out)
        self.assertIn('Gi0/1              1   100 3609      Y   Backup  192.168.1.2     192.168.1.1\n',
                      ex('R2', 'show vrrp brief'))
        out = ex('R1', 'show vrrp')
        self.assertIn('  Virtual MAC address is 0000.5e00.0101\n', out)
        self.assertIn('  Master Router is 192.168.1.2 (local), priority is 110\n', out)
        self.assertIn('bytes=32', ex('PC1', 'ping 10.3.3.100'))
        self.assertIn('00-00-5e-00-01-01', ex('PC1', 'arp -a'))
        self.assertIn(' vrrp 1 ip 192.168.1.1\n vrrp 1 priority 110\n', ex('R1', 'show running-config'))

    def test_preempt_is_on_by_default(self):
        ex('R1', 'conf t', 'int g0/1', 'shutdown')
        self.assertIn('Master  192.168.1.3', ex('R2', 'show vrrp brief'))
        self.assertIn('bytes=32', ex('PC1', 'ping 192.168.1.1'))
        self.assertIn('  1    <1 ms    <1 ms    <1 ms   192.168.1.3 ', ex('PC1', 'tracert 10.3.3.100'))
        ex('R1', 'conf t', 'int g0/1', 'no shutdown')
        self.assertIn('Master  192.168.1.2', ex('R1', 'show vrrp brief'))

    def test_no_preempt(self):
        ex('R1', 'conf t', 'int g0/1', 'no vrrp 1 preempt', 'shutdown')
        ex('R1', 'conf t', 'int g0/1', 'no shutdown')
        self.assertIn('Backup  192.168.1.3', ex('R1', 'show vrrp brief'))
        self.assertIn(' no vrrp 1 preempt\n', ex('R1', 'show running-config'))

    def test_the_owner(self):
        ex('R2', 'conf t', 'int g0/1', 'vrrp 1 ip 192.168.1.3')
        ex('R1', 'conf t', 'int g0/1', 'no vrrp 1 ip', 'vrrp 1 ip 192.168.1.3', 'vrrp 1 priority 200')
        out = ex('R2', 'show vrrp')
        self.assertIn('  Priority is 255 (owner)\n', out)
        self.assertIn('State is Master', out)


class RouteLookup(unittest.TestCase):
    """show ip route A.B.C.D: the longest prefix that holds the address."""

    def setUp(self):
        lab(OSPF_TRIANGLE)

    def test_longest_match(self):
        ex('R1', 'conf t', 'ip route 10.3.3.128 255.255.255.128 10.0.12.2', 'ip route 0.0.0.0 0.0.0.0 10.0.12.2')
        out = ex('R1', 'show ip route 10.3.3.200')
        self.assertIn('Routing entry for 10.3.3.128/25\n  Known via "static", distance 1, metric 0\n', out)
        self.assertIn('  * 10.0.12.2\n', out)
        out = ex('R1', 'show ip route 10.3.3.10')
        self.assertIn('Routing entry for 10.3.3.0/24\n  Known via "ospf 1", distance 110, metric 2, type intra area\n', out)
        self.assertIn('  * 10.0.13.2, ', out)
        out = ex('R1', 'show ip route 8.8.8.8')
        self.assertIn('Routing entry for 0.0.0.0/0, supernet\n', out)
        self.assertIn('candidate default path', out)
        self.assertIn('  * directly connected, via GigabitEthernet0/2\n', ex('R1', 'show ip route 10.1.1.10'))

    def test_not_in_table(self):
        self.assertIn('% Network not in table\n', ex('R1', 'show ip route 172.16.0.1'))


class Filters(unittest.TestCase):
    """show ... | include, exclude, begin, section."""

    def setUp(self):
        lab(OSPF_TRIANGLE)

    def test_filters(self):
        out = ex('R1', 'show running-config | include ^interface')
        self.assertEqual(out.count('interface '), out.count('\n'), out)
        self.assertIn('interface Loopback0\n', out)
        out = ex('R1', 'show running-config | section router ospf')
        self.assertTrue(out.startswith('router ospf 1\n passive-interface GigabitEthernet0/2\n'
                                       ' network 10.0.0.0 0.255.255.255 area 0\n'), out)
        self.assertNotIn('hostname', out)
        out = ex('R1', 'show ip interface brief | exclude unassigned')
        self.assertNotIn('unassigned', out)
        self.assertIn('10.0.12.1', out)
        self.assertTrue(ex('R1', 'show running-config | begin ^line').startswith('line con 0'))
        self.assertIn('% Invalid regular expression', ex('R1', 'show running-config | include ('))
        self.assertIn('hostname R1', ex('R1', 'show run | i host'))


OSPF6 = ('conf t', 'ipv6 unicast-routing', 'ipv6 router ospf 1', 'router-id {0}.{0}.{0}.{0}', 'exit')


class Ospfv3(unittest.TestCase):

    def setUp(self):
        lab(V6_LAB)
        ex('R1', *V6_R1)
        ex('R2', *V6_R2)
        ex('R1', 'conf t', 'no ipv6 route ::/0 g0/0 fe80::2')
        ex('R2', 'conf t', 'no ipv6 route 2001:db8:1::/64 2001:db8:12::1')

    def both(self):
        ex('R1', *[c.format(1) for c in OSPF6], 'int g0/0', 'ipv6 ospf 1 area 0', 'int g0/1', 'ipv6 ospf 1 area 0')
        ex('R2', *[c.format(2) for c in OSPF6[:-1]], 'passive-interface g0/1', 'exit', 'int range g0/0 - 1',
           'ipv6 ospf 1 area 0')

    def test_neighbors_and_routes(self):
        self.both()
        out = ex('R1', 'show ipv6 ospf neighbor')
        self.assertIn('OSPFv3 Router with ID (1.1.1.1) (Process ID 1)', out)
        # R2 has an IPv4 address: its ID was 10.3.3.1 before router-id, as on IOS, until a clear
        self.assertRegex(out, r'10\.3\.3\.1 +1   FULL/(DR|BDR) ')
        ex('R2', 'clear ipv6 ospf process', 'yes')
        self.assertRegex(ex('R1', 'show ipv6 ospf neighbor'), r'2\.2\.2\.2 +1   FULL/(DR|BDR) ')
        out = ex('R1', 'show ipv6 route ospf')
        self.assertIn('O   2001:DB8:3::/64 [110/2]\n     via FE80::2, GigabitEthernet0/0\n', out)
        self.assertIn('Received = 4', ex('PC2', 'ping ' + PC3_6))
        out = ex('R2', 'show running-config')
        self.assertIn('ipv6 router ospf 1\n router-id 2.2.2.2\n passive-interface GigabitEthernet0/1\n', out)
        self.assertIn(' ipv6 ospf 1 area 0\n', out)

    def test_needs_routing_and_a_router_id(self):
        out = ex('PC3', 'ipconfig')
        r = ex('R2', 'conf t', 'no ipv6 unicast-routing', 'ipv6 router ospf 1')
        self.assertIn('% IPv6 routing not enabled', r)
        ex('R1', 'conf t', 'int g0/0', 'ipv6 ospf 1 area 0')
        time.sleep(0.5)
        self.assertIn('%OSPFv3-4-NORTRID', ex('R1', 'show logging'))
        self.assertNotIn('Neighbor ID', ex('R1', 'show ipv6 ospf neighbor'))

    def test_area_mismatch_and_cost(self):
        self.both()
        ex('R2', 'conf t', 'int g0/0', 'ipv6 ospf 1 area 1')
        self.assertNotIn('2.2.2.2', ex('R1', 'show ipv6 ospf neighbor'))
        ex('R2', 'conf t', 'int g0/0', 'ipv6 ospf 1 area 0')
        ex('R1', 'conf t', 'int g0/0', 'ipv6 ospf cost 10')
        self.assertIn('[110/11]', ex('R1', 'show ipv6 route ospf'))
        self.assertIn('Gi0/0        1     0               3          10', ex('R1', 'show ipv6 ospf interface brief'))

    def test_dr_is_not_preempted(self):
        self.both()
        before = ex('R1', 'show ipv6 ospf interface g0/0')
        dr = 'Designated Router (ID) 2.2.2.2' if 'Designated Router (ID) 2.2.2.2' in before else 'Designated Router (ID) 1.1.1.1'
        loser = '1' if dr.endswith('2.2.2.2') else '2'
        ex('R' + loser, 'conf t', 'int g0/0', 'ipv6 ospf priority 200')
        self.assertIn(dr, ex('R1', 'show ipv6 ospf interface g0/0'))


RA_LAB = """lab ra
device R1 router at 2 0
device ROGUE router at 30 0
device SW1 switch at 14 7
device PC1 pc at 14 14
link R1 Gi0/0 SW1 Gi0/1
link ROGUE Gi0/0 SW1 Fa0/3
link SW1 Fa0/1 PC1 eth0
config R1
hostname R1
ipv6 unicast-routing
interface GigabitEthernet0/0
 ipv6 address 2001:db8:1::1/64
 no shutdown
end
config ROGUE
hostname ROGUE
ipv6 unicast-routing
interface GigabitEthernet0/0
 ipv6 address 2001:db8:bad::1/64
 no shutdown
end
"""


class RaGuard(unittest.TestCase):

    def setUp(self):
        lab(RA_LAB)

    def test_rogue_router_then_ra_guard(self):
        ex('ROGUE', 'conf t', 'int g0/0', 'ipv6 nd router-preference High')
        self.assertIn(' ipv6 nd router-preference High\n', ex('ROGUE', 'show running-config interface g0/0'))
        self.assertIn('2001:db8:bad:0:', ex('PC1', 'ipconfig'))
        ex('SW1', 'conf t', 'ipv6 nd raguard policy HOSTS', 'device-role host', 'exit',
           'int fa0/3', 'ipv6 nd raguard attach-policy HOSTS')
        run = ex('SW1', 'show running-config')
        self.assertIn('ipv6 nd raguard policy HOSTS\n', run)
        self.assertIn(' ipv6 nd raguard attach-policy HOSTS\n', run)
        out = ex('PC1', 'ipconfig')
        self.assertIn('2001:db8:1:0:', out)
        self.assertNotIn('2001:db8:bad', out)
        out = ex('SW1', 'show ipv6 nd raguard policy HOSTS')
        self.assertIn('  device-role host\n', out)
        self.assertRegex(out, r'Fa0/3 +PORT +HOSTS +RA guard +vlan all')

    def test_router_role_lets_ras_through(self):
        ex('SW1', 'conf t', 'ipv6 nd raguard policy UPLINK', 'device-role router', 'exit',
           'int g0/1', 'ipv6 nd raguard attach-policy UPLINK', 'int fa0/3', 'ipv6 nd raguard attach-policy')
        self.assertIn(' ipv6 nd raguard attach-policy\n', ex('SW1', 'show running-config interface fa0/3'))
        ex('ROGUE', 'conf t', 'int g0/0', 'ipv6 nd router-preference High')
        self.assertIn('2001:db8:1:0:', ex('PC1', 'ipconfig'))


AAA_LAB = """lab aaa
device R1 router at 10 0
device SRV1 pc at 0 8 ip 10.0.0.100/24 gw 10.0.0.1 serve tacacs,radius,scp
device PC1 pc at 20 8 ip 10.0.1.10/24 gw 10.0.1.1
link R1 Gi0/0 SRV1 eth0
link R1 Gi0/1 PC1 eth0
aaa SRV1 key S3cret
aaa SRV1 user netadmin Adm1nPass 15
aaa SRV1 user helpdesk Help1234
account SRV1 backup Backup123
config R1
hostname R1
ip domain name lab.local
username local1 privilege 15 secret LocalPass1
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.1.1 255.255.255.0
 no shutdown
end
"""
AAA_TAC = ('conf t', 'aaa new-model', 'tacacs server TAC1', 'address ipv4 10.0.0.100', 'key S3cret', 'exit',
           'aaa authentication login default group tacacs+ local', 'aaa authorization exec default group tacacs+ local',
           'end')


class Aaa(unittest.TestCase):

    def setUp(self):
        lab(AAA_LAB)
        ex('R1', 'conf t', 'crypto key generate rsa general-keys modulus 2048', 'end')

    def test_needs_new_model(self):
        self.assertIn("% AAA must be enabled first: configure 'aaa new-model'",
                      ex('R1', 'conf t', 'aaa authentication login default local'))
        self.assertIn('no aaa new-model\n', ex('R1', 'show running-config'))

    def test_tacacs_login_and_level(self):
        ex('R1', *AAA_TAC)
        run = ex('R1', 'show running-config')
        self.assertIn('aaa new-model\n', run)
        self.assertIn('aaa authentication login default group tacacs+ local\n', run)
        self.assertIn('aaa authorization exec default group tacacs+ local\n', run)
        self.assertIn('tacacs server TAC1\n address ipv4 10.0.0.100\n key S3cret\n', run)
        out = ex('R1', 'test aaa group tacacs+ netadmin Adm1nPass legacy')
        self.assertIn('Attempting authentication test to server-group tacacs+ using tacacs+', out)
        self.assertIn('User was successfully authenticated.', out)
        self.assertIn('User authentication request was rejected by server.',
                      ex('R1', 'test aaa group tacacs+ netadmin wrong legacy'))
        out = ex('PC1', 'ssh netadmin@10.0.1.1', 'Adm1nPass', 'show privilege', 'exit')
        self.assertIn('Current privilege level is 15', out)
        out = ex('PC1', 'ssh helpdesk@10.0.1.1', 'Help1234', 'show privilege', 'exit')
        self.assertIn('Current privilege level is 1', out)
        # the server answered: a reject is final, the local user is not tried
        self.assertIn('Permission denied', ex('PC1', 'ssh local1@10.0.1.1', 'LocalPass1', 'x', 'y'))
        self.assertRegex(ex('R1', 'show aaa servers'), r'TACACS\+: id 1, .*host 10\.0\.0\.100.*hostname TAC1')

    def test_fallback_to_local_when_server_is_down(self):
        ex('R1', *AAA_TAC)
        ex('R1', 'conf t', 'int g0/0', 'shutdown')
        self.assertIn('No authoritative response from any server.',
                      ex('R1', 'test aaa group tacacs+ netadmin Adm1nPass legacy'))
        out = ex('PC1', 'ssh local1@10.0.1.1', 'LocalPass1', 'show privilege', 'exit')
        self.assertIn('Current privilege level is 15', out)

    def test_wrong_key_is_no_answer(self):
        ex('R1', *AAA_TAC)
        ex('R1', 'conf t', 'tacacs server TAC1', 'key Wrong')
        self.assertIn('No authoritative response from any server.',
                      ex('R1', 'test aaa group tacacs+ netadmin Adm1nPass'))

    def test_no_exec_authorization_starts_at_level_1(self):
        ex('R1', *AAA_TAC)
        ex('R1', 'conf t', 'no aaa authorization exec default')
        out = ex('PC1', 'ssh netadmin@10.0.1.1', 'Adm1nPass', 'show privilege', 'exit')
        self.assertIn('Current privilege level is 1', out)

    def test_radius_and_named_list(self):
        out = ex('R1', 'conf t', 'aaa new-model', 'radius server RAD1',
                 'address ipv4 10.0.0.100 auth-port 1812 acct-port 1813', 'key S3cret', 'exit',
                 'aaa authentication login VTY group radius local', 'line vty 0 4', 'login authentication VTY', 'end')
        run = ex('R1', 'show running-config')
        self.assertIn('radius server RAD1\n address ipv4 10.0.0.100 auth-port 1812 acct-port 1813\n key S3cret\n', run)
        self.assertIn(' login authentication VTY\n', run)
        self.assertIn('User was successfully authenticated.', ex('R1', 'test aaa group radius helpdesk Help1234 new-code'))
        out = ex('PC1', 'ssh helpdesk@10.0.1.1', 'Help1234', 'show privilege', 'exit')
        self.assertIn('Current privilege level is 1', out)

    def test_legacy_servers(self):
        ex('R1', 'conf t', 'aaa new-model', 'tacacs-server host 10.0.0.100 key S3cret',
           'radius-server host 10.0.0.100 key S3cret', 'end')
        run = ex('R1', 'show running-config')
        self.assertIn('tacacs-server host 10.0.0.100 key S3cret\n', run)
        self.assertIn('radius-server host 10.0.0.100 key S3cret\n', run)
        self.assertIn('successfully', ex('R1', 'test aaa group tacacs+ netadmin Adm1nPass'))


class Scp(unittest.TestCase):

    def setUp(self):
        lab(AAA_LAB)

    def test_backup_and_restore_with_scp(self):
        out = ex('R1', 'copy running-config scp:', '10.0.0.100', 'backup', '', 'Backup123')
        self.assertIn('Writing r1-confg', out)
        self.assertRegex(out, r'!\n\d+ bytes copied in')
        out = ex('SRV1', 'dir')
        self.assertIn('r1-confg', out)
        self.assertIn('hostname R1', ex('SRV1', 'type r1-confg'))
        out = ex('R1', 'copy running-config scp:', '10.0.0.100', 'backup', '', 'nope')
        self.assertIn('%Error opening scp://backup@10.0.0.100/r1-confg (Permission denied)', out)
        ex('R1', 'conf t', 'hostname CHANGED', 'end')
        out = ex('R1', 'copy scp: running-config', '10.0.0.100', 'backup', 'r1-confg', '', 'Backup123')
        self.assertIn('hostname R1\n', ex('R1', 'show running-config'))

    def test_sftp_and_flash(self):
        out = ex('R1', 'copy running-config sftp:', '10.0.0.100', 'backup', 'r1-sftp.cfg', 'Backup123')
        self.assertNotIn('Sink', out)
        self.assertIn('r1-sftp.cfg', ex('SRV1', 'dir'))
        out = ex('R1', 'copy sftp: flash:', '10.0.0.100', 'backup', 'r1-sftp.cfg', '', 'Backup123')
        self.assertIn('r1-sftp.cfg', ex('R1', 'show flash:'))
        ex('R1', 'conf t', 'hostname OTHER', 'end')
        self.assertIn('bytes copied', ex('R1', 'copy flash: running-config', 'r1-sftp.cfg', ''))
        self.assertIn('hostname R1\n', ex('R1', 'show running-config'))
        self.assertIn('No such file or directory',
                      ex('R1', 'copy scp: flash:', '10.0.0.100', 'backup', 'missing.cfg', '', 'Backup123'))
        self.assertIn('Timed out', ex('R1', 'copy running-config scp:', '10.0.0.99', 'backup', '', 'x'))

    def test_router_as_scp_server(self):
        ex('PC1', 'scp backup@10.0.0.100:x x')   # nothing to fetch
        out = ex('PC1', 'scp local1@10.0.1.1:running-config r1.cfg', 'LocalPass1')
        self.assertIn('Connection refused', out)
        ex('R1', 'conf t', 'crypto key generate rsa general-keys modulus 2048', 'aaa new-model',
           'aaa authentication login default local', 'ip scp server enable', 'end')
        self.assertIn('lost connection', ex('PC1', 'scp local1@10.0.1.1:running-config r1.cfg', 'LocalPass1'))
        ex('R1', 'conf t', 'aaa authorization exec default local', 'end')
        self.assertIn('ip scp server enable\n', ex('R1', 'show running-config'))
        out = ex('PC1', 'scp local1@10.0.1.1:running-config r1.cfg', 'LocalPass1')
        self.assertIn('r1.cfg', out)
        self.assertIn('100%', out)
        self.assertIn('hostname R1', ex('PC1', 'type r1.cfg'))
        out = ex('PC1', 'scp r1.cfg local1@10.0.1.1:flash:/r1.cfg', 'LocalPass1')
        self.assertIn('100%', out)
        self.assertIn('r1.cfg', ex('R1', 'dir flash:'))


class Services(unittest.TestCase):

    def setUp(self):
        lab(SVC_LAB)

    def test_ntp(self):
        self.assertTrue(ex('R3', 'show clock').startswith('*'))
        ex('R3', 'conf t', 'ntp server 10.3.3.100', 'clock timezone EST -5')
        self.assertIn('Clock is synchronized, stratum 2, reference is 10.3.3.100', ex('R3', 'show ntp status'))
        self.assertRegex(ex('R3', 'show clock'), r'^\d\d:\d\d:\d\d\.\d{3} EST ')
        ex('R1', 'conf t', 'ntp server 10.0.13.2')
        self.assertRegex(ex('R1', 'show ntp associations'), r'\*~10\.0\.13\.2 +10\.3\.3\.100 +2 ')
        self.assertIn('Clock is unsynchronized, stratum 16', ex('R2', 'show ntp status'))
        ex('R2', 'conf t', 'ntp master 4')
        self.assertIn('stratum 4, reference is 127.127.1.1', ex('R2', 'show ntp status'))
        self.assertIn('ntp master 4\n', ex('R2', 'show running-config'))

    def test_syslog(self):
        ex('R1', 'conf t', 'logging host 10.3.3.100', 'logging trap warnings', 'int g0/2', 'no shutdown', 'shutdown')
        time.sleep(2.5)
        out = ex('SRV1', 'type syslog.txt')
        self.assertIn('10.0.13.1', out)
        self.assertIn('%LINK-3-UPDOWN', out)
        self.assertNotIn('%LINK-5-CHANGED', out)     # notifications: above warnings
        out = ex('R1', 'show logging')
        self.assertIn('Trap logging: level warnings', out)
        self.assertIn('Logging to 10.3.3.100  (udp port 514', out)
        self.assertIn('%LINK-5-CHANGED', out)        # the buffer keeps debugging and up

    def test_snmp(self):
        ex('R3', 'conf t', 'snmp-server community NetRO RO', 'snmp-server community NetRW RW',
           'snmp-server location Server room', 'snmp-server contact Rick')
        self.assertIn('SNMPv2-MIB::sysLocation.0 = STRING: Server room', ex('SRV1', 'snmpwalk -v2c -c NetRO 10.3.3.1'))
        self.assertIn('Timeout: No Response from 10.3.3.1.', ex('SRV1', 'snmpget -v2c -c public 10.3.3.1 sysName.0'))
        self.assertIn('Timeout', ex('SRV1', 'snmpset -v2c -c NetRO 10.3.3.1 sysContact.0 s Bob'))
        ex('SRV1', 'snmpset -v2c -c NetRW 10.3.3.1 sysContact.0 s Bob')
        self.assertIn('snmp-server contact Bob\n', ex('R3', 'show running-config'))
        self.assertIn('Community name: NetRO', ex('R3', 'show snmp community'))

    def test_dns(self):
        self.assertIn('Translating "SRV1"...domain server (255.255.255.255)', ex('R3', 'ping SRV1'))
        ex('R3', 'conf t', 'ip name-server 10.3.3.100', 'ip host FILES 10.3.3.100')
        out = ex('R3', 'ping SRV1')
        self.assertIn('Translating "SRV1"...domain server (10.3.3.100) [OK]', out)
        self.assertIn('!!!!!', out)
        self.assertNotIn('Translating', ex('R3', 'ping FILES'))
        self.assertIn('Name servers are 10.3.3.100', ex('R3', 'show hosts'))
        self.assertIn('Address:  10.0.13.1', ex('SRV1', 'netsh interface ipv4 set dnsservers "Ethernet0" static 10.3.3.100',
                                                  'nslookup R1'))
        self.assertIn("can't find nobody: Non-existent domain", ex('SRV1', 'nslookup nobody'))
        self.assertIn('Pinging r3 [10.0.13.2] with 32 bytes of data:', ex('SRV1', 'ping r3'))

    def test_dns_records(self):
        lab(SVC_LAB + """record www.example.com CNAME web.example.com
record web.example.com A 10.3.3.100
record web.example.com AAAA 2001:db8:3::100
record example.com MX 10 mail.example.com
record example.com MX 20 mail2.example.com
record mail.example.com A 10.3.3.25
record example.com NS SRV1
""")
        ex('SRV1', 'netsh interface ipv4 set dnsservers "Ethernet0" static 10.3.3.100')
        out = ex('SRV1', 'nslookup www.example.com')
        self.assertIn('Server:  SRV1\nAddress:  10.3.3.100\n', out)
        self.assertIn('Name:    web.example.com\nAddresses:  2001:db8:3::100\n          10.3.3.100\n'
                      'Aliases:  www.example.com\n', out)
        self.assertIn('Address:  10.3.3.100\n', ex('SRV1', 'nslookup -type=A web.example.com').split('\n\n', 1)[1])
        self.assertIn('Address:  2001:db8:3::100', ex('SRV1', 'nslookup -type=AAAA web.example.com'))
        self.assertIn('www.example.com\tcanonical name = web.example.com', ex('SRV1', 'nslookup -type=CNAME www.example.com'))
        out = ex('SRV1', 'nslookup -type=MX example.com')
        self.assertIn('example.com\tMX preference = 10, mail exchanger = mail.example.com\n', out)
        self.assertIn('MX preference = 20, mail exchanger = mail2.example.com', out)
        self.assertIn('example.com\tnameserver = SRV1', ex('SRV1', 'nslookup -type=NS example.com'))
        self.assertIn('Name:    mail.example.com\nAddress:  10.3.3.25', ex('SRV1', 'nslookup 10.3.3.25'))
        self.assertIn('Name:    SRV1\nAddress:  10.3.3.100', ex('SRV1', 'nslookup 10.3.3.100'))
        self.assertIn('25.3.3.10.in-addr.arpa\tname = mail.example.com',
                      ex('SRV1', 'nslookup -type=PTR 25.3.3.10.in-addr.arpa'))
        self.assertIn('unknown query type: SRV', ex('SRV1', 'nslookup -type=SRV example.com'))
        self.assertIn('!!!!!', ex('R3', 'conf t', 'ip name-server 10.3.3.100', 'ip domain lookup', 'end', 'ping www.example.com'))

    def test_lldp_and_cdp(self):
        self.assertIn('% LLDP is not enabled', ex('R1', 'show lldp neighbors'))
        ex('R1', 'conf t', 'lldp run')
        ex('SW1', 'conf t', 'lldp run')
        self.assertRegex(ex('R1', 'show lldp neighbors'), r'SW1 +Gi0/1 +120 +B +Gi0/1')
        ex('SW1', 'conf t', 'int g0/1', 'no cdp enable')
        self.assertNotIn('SW1', ex('R1', 'show cdp neighbors'))
        self.assertIn(' no cdp enable\n', ex('SW1', 'show running-config'))

    def test_duplex_mismatch(self):
        ex('SW1', 'conf t', 'int g0/1', 'duplex full', 'speed 1000')
        self.assertIn('Half-duplex', ex('R1', 'show interfaces g0/1'))
        self.assertRegex(ex('SW1', 'show interfaces g0/1'), r' [1-9]\d* CRC')
        self.assertRegex(ex('R1', 'show interfaces g0/1'), r' [1-9]\d* late collision')
        time.sleep(3.5)
        self.assertIn('%CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on GigabitEthernet0/1 (not full duplex), with SW1',
                      ex('R1', 'show logging'))
        ex('R1', 'conf t', 'int g0/1', 'duplex full')
        self.assertIn(' 0 late collision', ex('R1', 'show interfaces g0/1'))

    def test_speed_mismatch_downs_the_link(self):
        ex('SW1', 'conf t', 'int fa0/1', 'speed 10')
        ex('PC1', 'ipconfig')
        ex('R1', 'conf t', 'int g0/1', 'speed 100')
        ex('SW1', 'conf t', 'int g0/1', 'speed 1000')
        self.assertIn('Gi0/1                        notconnect', ex('SW1', 'show interfaces status'))

    def test_password_rules(self):
        out = ex('R1', 'conf t', 'security passwords min-length 8', 'enable secret abc')
        self.assertIn('% Password too short - must be at least 8 characters. Password configuration failed', out)
        self.assertNotIn('enable secret', ex('R1', 'show running-config'))

    def test_login_block(self):
        ex('R3', 'conf t', 'username admin secret Cisco123', 'login block-for 120 attempts 2 within 60',
           'line vty 0 4', 'login local')
        ex('R1', 'telnet 10.0.13.2', 'admin', 'x', 'admin', 'y')
        time.sleep(0.5)
        self.assertIn('Router presently in Quiet-Mode.', ex('R3', 'show login'))
        self.assertIn('% Connection refused by remote host', ex('R1', 'telnet 10.0.13.2'))
        self.assertIn('%SEC_LOGIN-1-QUIET_MODE_ON', ex('R3', 'show logging'))


class Snooping(unittest.TestCase):

    def setUp(self):
        lab(SNOOP_LAB)

    def test_rogue_then_snooping(self):
        self.assertIn('172.16.66.', ex('PC1', 'ipconfig'))
        ex('SW1', 'conf t', 'ip dhcp snooping', 'ip dhcp snooping vlan 1')
        self.assertIn('unable to contact your DHCP server', ex('PC1', 'ipconfig /renew'))
        ex('SW1', 'conf t', 'no ip dhcp snooping information option')
        self.assertIn('unable to contact your DHCP server', ex('PC1', 'ipconfig /renew'))
        ex('SW1', 'conf t', 'int g0/1', 'ip dhcp snooping trust')
        self.assertIn('IPv4 Address. . . . . . . . . . . : 192.168.1.', ex('PC1', 'ipconfig /renew'))
        self.assertRegex(ex('SW1', 'show ip dhcp snooping binding'),
                         r'00:50:79:\S+ +192\.168\.1\.\d+ +\d+ +dhcp-snooping +1 +FastEthernet0/1')
        time.sleep(0.5)
        self.assertIn('DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER', ex('SW1', 'show logging'))

    def test_dai(self):
        ex('SW1', 'conf t', 'ip dhcp snooping', 'ip dhcp snooping vlan 1', 'no ip dhcp snooping information option',
           'int g0/1', 'ip dhcp snooping trust')
        ex('PC1', 'ipconfig /renew')
        ex('SW1', 'conf t', 'ip arp inspection vlan 1')
        self.assertNotIn('bytes=32', ex('PC1', 'ping 192.168.1.1'))
        ex('SW1', 'conf t', 'int g0/1', 'ip arp inspection trust')
        self.assertIn('bytes=32', ex('PC1', 'ping 192.168.1.1'))
        ex('PC2', 'netsh interface ipv4 set address "Ethernet0" static 192.168.1.66 255.255.255.0 192.168.1.1')
        self.assertNotIn('bytes=32', ex('PC2', 'ping 192.168.1.1'))
        time.sleep(0.5)
        self.assertIn('Invalid ARPs (Req) on Fa0/2, vlan 1.([0050.7964.0001/192.168.1.66/', ex('SW1', 'show logging'))


OS_LAB = """lab os
device R1 router at 14 0
device R2 router at 38 0
device SW1 switch at 13 8
device WIN1 pc at 2 16 ip 192.168.1.10/24 gw 192.168.1.1 dns 10.2.2.100
device LIN1 pc at 14 16 os linux dhcp
device MAC1 pc at 26 16 os mac ip 192.168.1.30/24 gw 192.168.1.1 dns 10.2.2.100
device SRV1 pc at 52 8 os linux ip 10.2.2.100/24 gw 10.2.2.1 serve dns,http
link R1 Gi0/0 R2 Gi0/0
link R1 Gi0/1 SW1 Gi0/1
link SW1 Fa0/1 WIN1 eth0
link SW1 Fa0/2 LIN1 eth0
link SW1 Fa0/3 MAC1 eth0
link R2 Gi0/1 SRV1 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.1 255.255.255.0
 no shutdown
ip dhcp excluded-address 192.168.1.1 192.168.1.99
ip dhcp pool LAN
 network 192.168.1.0 255.255.255.0
 default-router 192.168.1.1
 dns-server 10.2.2.100
ip route 0.0.0.0 0.0.0.0 10.0.12.2
end
config R2
hostname R2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.2.1 255.255.255.0
 no shutdown
ip route 192.168.1.0 255.255.255.0 10.0.12.1
end
record www.example.com CNAME web.example.com
record web.example.com A 10.2.2.100
record example.com MX 10 mail.example.com
record mail.example.com A 10.2.2.25
"""


class Clients(unittest.TestCase):
    """A PC that runs Linux or macOS: its commands, as each prints them."""

    def setUp(self):
        lab(OS_LAB)

    def test_linux_shows(self):
        out = ex('LIN1', 'ip -br addr')
        self.assertRegex(out, r'eth0 +UP +192\.168\.1\.100/24 fe80::')
        out = ex('LIN1', 'ip addr')
        self.assertIn('inet 192.168.1.100/24 brd 192.168.1.255 scope global dynamic eth0', out)
        self.assertIn('link/ether 00:50:79:', out)
        out = ex('LIN1', 'ip route')
        self.assertIn('default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.100 metric 100', out)
        self.assertIn('192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.100', out)
        self.assertEqual(ex('LIN1', 'hostname -I'), '192.168.1.100 \n')
        self.assertIn('nameserver 127.0.0.53', ex('LIN1', 'cat /etc/resolv.conf'))
        self.assertIn('Current DNS Server: 10.2.2.100', ex('LIN1', 'resolvectl status'))
        self.assertIn('inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255', ex('LIN1', 'ifconfig'))
        self.assertEqual(ex('LIN1', 'ipconfig'), 'ipconfig: command not found\n')

    def test_linux_ping_trace(self):
        ex('LIN1', 'ping -c 3 10.2.2.100')        # routers drop while they ARP
        out = ex('LIN1', 'ping 10.2.2.100')
        self.assertIn('64 bytes from 10.2.2.100: icmp_seq=1 ttl=62 time=', out)    # 64, less 2 routers
        self.assertIn('4 packets transmitted, 4 received, 0% packet loss', out)
        self.assertIn('192.168.1.1 dev eth0 lladdr 00:1e:13:', ex('LIN1', 'ip neigh'))
        out = ex('LIN1', 'traceroute 10.2.2.100')
        self.assertIn('traceroute to 10.2.2.100 (10.2.2.100), 30 hops max, 60 byte packets', out)
        self.assertRegex(out, r' 2  10\.0\.12\.2 \(10\.0\.12\.2\)  0\.\d+ ms')
        self.assertIn('From 10.0.12.2 icmp_seq=1 Destination Host Unreachable', ex('LIN1', 'ping -c 1 10.9.9.9'))
        self.assertIn('ping: nope.example.com: Name or service not known', ex('LIN1', 'ping nope.example.com'))
        self.assertIn('Reply from 192.168.1.100: bytes=32 time<1ms TTL=64', ex('WIN1', 'ping 192.168.1.100'))

    def test_linux_dns(self):
        out = ex('LIN1', 'dig www.example.com')
        self.assertIn('status: NOERROR', out)
        self.assertIn('www.example.com.\t\t3600\tIN\tCNAME\tweb.example.com.', out)
        self.assertIn('web.example.com.\t\t3600\tIN\tA\t10.2.2.100', out)
        self.assertIn(';; SERVER: 10.2.2.100#53(10.2.2.100) (UDP)', out)
        self.assertEqual(ex('LIN1', 'dig +short www.example.com'), 'web.example.com.\n10.2.2.100\n')
        self.assertEqual(ex('LIN1', 'dig example.com MX +short'), '10 mail.example.com.\n')
        self.assertIn('status: NXDOMAIN', ex('LIN1', 'dig nope.example.com'))
        out = ex('LIN1', 'nslookup www.example.com')
        self.assertIn('Address:\t10.2.2.100#53', out)
        self.assertIn('www.example.com\tcanonical name = web.example.com.', out)
        self.assertIn('** server can\'t find nope.example.com: NXDOMAIN', ex('LIN1', 'nslookup nope.example.com'))
        self.assertIn('no servers could be reached', ex('LIN1', 'dig @10.9.9.9 web.example.com'))

    def test_linux_changes(self):
        self.assertIn('Operation not permitted', ex('LIN1', 'ip addr flush dev eth0'))
        ex('LIN1', 'sudo ip addr flush dev eth0')
        self.assertNotIn('inet ', ex('LIN1', 'ip addr').replace('inet 127.', ''))
        self.assertIn('Network is unreachable', ex('LIN1', 'ping -c 1 192.168.1.1'))
        ex('LIN1', 'sudo ip addr add 192.168.1.50/24 dev eth0')
        self.assertIn('Error: Nexthop has invalid gateway.', ex('LIN1', 'sudo ip route add default via 10.0.0.1'))
        ex('LIN1', 'sudo ip route add default via 192.168.1.1')
        out = ex('LIN1', 'ip route')
        self.assertIn('default via 192.168.1.1 dev eth0 proto static metric 100', out)
        self.assertIn('File exists', ex('LIN1', 'sudo ip route add default via 192.168.1.1'))
        ex('LIN1', 'sudo resolvectl dns eth0 10.2.2.100')
        self.assertIn('10.2.2.100', ex('LIN1', 'dig +short web.example.com'))
        out = ex('LIN1', 'sudo dhclient -v eth0')
        self.assertIn('DHCPACK of 192.168.1.', out)
        self.assertIn('bound to 192.168.1.', out)
        ex('LIN1', 'sudo dhclient -r eth0')
        self.assertEqual(ex('LIN1', 'hostname -I'), '\n')

    def test_mac(self):
        out = ex('MAC1', 'ifconfig en0')
        self.assertIn('\tinet 192.168.1.30 netmask 0xffffff00 broadcast 192.168.1.255', out)
        self.assertIn('\tstatus: active', out)
        self.assertEqual(ex('MAC1', 'ipconfig getifaddr en0'), '192.168.1.30\n')
        out = ex('MAC1', 'networksetup -getinfo Ethernet')
        self.assertIn('Manual Configuration\nIP address: 192.168.1.30\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1', out)
        self.assertRegex(ex('MAC1', 'netstat -rn'), r'default +192\.168\.1\.1 +UGScg +en0')
        self.assertIn('192.168.1/24', ex('MAC1', 'netstat -rn'))
        self.assertIn('nameserver[0] : 10.2.2.100', ex('MAC1', 'scutil --dns'))
        ex('MAC1', 'ping -c 3 10.2.2.100')
        out = ex('MAC1', 'ping -c 2 10.2.2.100')
        self.assertIn('64 bytes from 10.2.2.100: icmp_seq=0 ttl=62', out)
        self.assertIn('2 packets transmitted, 2 packets received, 0.0% packet loss', out)
        self.assertRegex(ex('MAC1', 'arp -a'), r'\? \(192\.168\.1\.1\) at 0:1e:13:[0-9a-f:]+ on en0 ifscope \[ethernet\]')
        self.assertIn('64 hops max, 40 byte packets', ex('MAC1', 'traceroute 10.2.2.100'))
        self.assertEqual(ex('MAC1', 'ip addr'), 'zsh: command not found: ip\n')
        self.assertIn('as root, or with sudo', ex('MAC1', 'networksetup -setdhcp Ethernet'))
        ex('MAC1', 'sudo networksetup -setdhcp Ethernet')
        self.assertIn('DHCP Configuration', ex('MAC1', 'networksetup -getinfo Ethernet'))
        self.assertIn('dhcp_message_type (uint8): ACK 0x5', ex('MAC1', 'ipconfig getpacket en0'))
        ex('MAC1', 'sudo networksetup -setmanual Ethernet 192.168.1.31 255.255.255.0 192.168.1.1')
        self.assertEqual(ex('MAC1', 'ipconfig getifaddr en0'), '192.168.1.31\n')
        ex('MAC1', 'sudo networksetup -setdnsservers Ethernet 10.2.2.100')
        self.assertEqual(ex('MAC1', 'networksetup -getdnsservers Ethernet'), '10.2.2.100\n')

    def test_os_word(self):
        path = os.path.join(TMP, 'bados.lab')
        with open(path, 'w') as f:
            f.write('lab bad\ndevice PC1 pc at 0 0 os amiga\n')
        self.assertIn('os is windows, linux or mac', ns('load', path))



ROGUE_LAB = """lab rogue
device R1 router at 4 0
device ROGUE router at 30 0
device SW1 switch at 16 8
device PC1 pc at 4 16 dhcp
link R1 Gi0/1 SW1 Gi0/1
link ROGUE Gi0/1 SW1 Fa0/5
link SW1 Fa0/1 PC1 eth0
config R1
hostname R1
ip dhcp pool LAN
 network 192.168.1.0 255.255.255.0
 default-router 192.168.1.1
interface GigabitEthernet0/1
 ip address 192.168.1.1 255.255.255.0
 no shutdown
end
config ROGUE
hostname ROGUE
ip dhcp pool EVIL
 network 172.16.66.0 255.255.255.0
 default-router 172.16.66.1
interface GigabitEthernet0/1
 ip address 172.16.66.1 255.255.255.0
 no shutdown
end
"""

LOOP_LAB = """lab loop
device R1 router at 14 0
device R2 router at 40 0
device ISP router at 66 0
device SW1 switch at 13 8
device WIN1 pc at 2 16 ip 192.168.1.10/24 gw 192.168.1.1
device LIN1 pc at 24 16 os linux ip 192.168.1.20/24 gw 192.168.1.1
link R1 Gi0/0 R2 Gi0/0
link R2 Gi0/2 ISP Gi0/0
link R1 Gi0/1 SW1 Gi0/1
link SW1 Fa0/1 WIN1 eth0
link SW1 Fa0/2 LIN1 eth0
config R1
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.1 255.255.255.0
 no shutdown
ip route 0.0.0.0 0.0.0.0 10.0.12.2
end
config R2
hostname R2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 203.0.113.2 255.255.255.252
 no shutdown
ip route 192.168.1.0 255.255.255.0 10.0.12.1
ip route 0.0.0.0 0.0.0.0 10.0.12.1
end
config ISP
hostname ISP
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.252
 no shutdown
interface Loopback0
 ip address 8.8.8.8 255.255.255.255
ip route 192.168.1.0 255.255.255.0 203.0.113.2
end
"""


class PcCaptures(unittest.TestCase):
    """tcpdump and tshark on the PCs, as a sysadmin runs them on a server"""
    def setUp(self):
        lab(OS_LAB)
        ex('LIN1', 'sudo dhclient eth0', 'ping -c 2 10.2.2.100')     # an address, and ARP warm on the way

    def test_needs_root(self):
        self.assertIn("You don't have permission to perform this capture", ex('LIN1', 'tcpdump -i eth0'))
        self.assertIn('/dev/bpf0: Permission denied', ex('MAC1', 'tcpdump -i en0'))
        self.assertIn('wireshark group', ex('LIN1', 'tshark -i eth0'))
        self.assertIn('1.eth0 [Up, Running, Connected]', ex('LIN1', 'sudo tcpdump -D'))
        self.assertIn('No such device exists', ex('LIN1', 'sudo tcpdump -i eth7'))
        self.assertIn("can't parse filter expression", ex('LIN1', 'sudo tcpdump -nn port 53 and'))

    def test_write_kill_read(self):
        out = ex('LIN1', 'sudo tcpdump -i eth0 -nn -w dns.pcap port 53 &', 'jobs', 'dig www.example.com', 'ls',
                 'kill %1', 'jobs')
        self.assertRegex(out, r'\[1\] \d+\nlistening on eth0, link-type EN10MB')
        self.assertIn('[1]+  Running                 sudo tcpdump -i eth0 -nn -w dns.pcap port 53 &', out)
        self.assertIn('dns.pcap', out)
        self.assertIn('2 packets captured', out)
        self.assertIn('[1]+  Done                    sudo tcpdump -i eth0 -nn -w dns.pcap port 53', out)
        self.assertNotIn('IP ', out)                             # -w: lines go to the file, not the screen
        out = ex('LIN1', 'tcpdump -nn -r dns.pcap')               # reading needs no root
        self.assertIn('reading from file dns.pcap, link-type EN10MB (Ethernet)', out)
        self.assertRegex(out, r'\d\d:\d\d:\d\d\.\d{6} IP 192\.168\.1\.\d+\.\d+ > 10\.2\.2\.100\.53: \d+\+ A\? '
                              r'www\.example\.com\. \(\d+\)')
        self.assertRegex(out, r'IP 10\.2\.2\.100\.53 > .*: \d+\* 2/0/0 CNAME web\.example\.com\., A 10\.2\.2\.100')
        self.assertIn('10.2.2.100.domain >', ex('LIN1', 'tcpdump -r dns.pcap'))     # -n alone: ports by name
        out = ex('LIN1', 'tshark -r dns.pcap -Y "dns.flags.response == 1"')
        self.assertIn('Standard query response', out)
        out = ex('LIN1', 'tshark -r dns.pcap')
        self.assertIn('Standard query 0x', out)
        self.assertIn('Domain Name System (query)', ex('LIN1', 'tshark -r dns.pcap -V -c 1'))
        self.assertIn('No such file or directory', ex('LIN1', 'tcpdump -r nope.pcap'))
        # dig's ID is the one on the wire
        dig = ex('LIN1', 'sudo tcpdump -nn -w d.pcap port 53 &', 'dig www.example.com', 'kill %1')
        wire = ex('LIN1', 'tcpdump -nn -r d.pcap')
        import re
        self.assertIn(re.search(r'id: (\d+)', dig).group(1) + '+ A?', wire)
        # out to the host, as scp would fetch it
        dest = os.path.join(TMP, 'from-lin1.pcap')
        self.assertIn('copied', ns('capture', 'save', dest, 'LIN1:dns.pcap'))
        with open(dest, 'rb') as f:
            self.assertEqual(f.read(4), bytes([0xd4, 0xc3, 0xb2, 0xa1]))
        self.assertIn('has no file', ns('capture', 'save', dest, 'LIN1:nope.pcap'))
        # -r with -w: what the filter keeps, into a file of its own
        out = ex('LIN1', "tcpdump -nn -r dns.pcap -w answers.pcap 'udp src port 53'", 'tcpdump -nn -r answers.pcap')
        self.assertIn('2/0/0', out)
        self.assertNotIn('A? www', out)
        ex('LIN1', 'rm dns.pcap d.pcap')
        self.assertNotIn('dns.pcap', ex('LIN1', 'ls'))

    def test_live_lines_and_count(self):
        out = ex('LIN1', 'sudo tcpdump -nn icmp &', 'ping -c 2 10.2.2.100', 'sudo pkill tcpdump')
        self.assertIn('verbose output suppressed', out)
        self.assertRegex(out, r'IP 192\.168\.1\.\d+ > 10\.2\.2\.100: ICMP echo request, id \d+, seq 1, length 64')
        self.assertIn('ICMP echo reply, id', out)
        self.assertLess(out.index('ping statistics'), out.index('ICMP echo request'))   # after the command's output
        self.assertIn('4 packets captured', out)
        out = ex('LIN1', 'sudo tcpdump -nn -c 3 tcp &', 'curl http://10.2.2.100/', 'jobs')
        self.assertIn('Flags [S], seq', out)
        self.assertIn('Flags [S.], seq', out)
        self.assertRegex(out, r'Flags \[\.\], ack 1, win \d+, length 0')
        self.assertIn('3 packets captured', out)
        self.assertIn('[1]+  Done', out)
        self.assertNotIn('Running', out)                         # -c 3: it ended by itself
        out = ex('LIN1', 'sudo tcpdump -nn -v -e icmp &', 'ping -c 1 10.2.2.100', 'kill %1')
        self.assertIn('ethertype IPv4 (0x0800)', out)
        self.assertRegex(out, r'\(tos 0x0, ttl 64, id \d+, offset 0, flags \[\w+\], proto ICMP \(1\), length 84\)')

    def test_jobs_and_foreground(self):
        out = ex('LIN1', 'sudo tcpdump -nn &', 'fg')
        self.assertIn('sudo tcpdump -nn\n', out)
        self.assertIn('STP 802.1d', out)                         # ten seconds of the switch's own frames
        self.assertIn('^C', out)
        self.assertIn('packets captured', out)
        out = ex('LIN1', 'sudo tcpdump -nn -w x.pcap &', 'sudo kill %1', 'pkill tcpdump', 'kill %1')
        self.assertIn('kill: cannot find process "%1"', out)    # sudo's kill doesn't know the shell's jobs
        self.assertIn('Operation not permitted', out)            # root's tcpdump: not yours to end
        self.assertIn('[1]+  Done', out)
        self.assertIn('bash: kill: %1: no such job', ex('LIN1', 'kill %1'))
        out = ex('LIN1', 'sudo tcpdump -nn -c 1 stp')
        self.assertIn('1 packet captured', out)
        self.assertNotIn('^C', out)

    def test_dhcp_verbose(self):
        out = ex('LIN1', 'sudo tcpdump -nn -v -w d.pcap port 67 or port 68 &', 'sudo dhclient eth0', 'kill %1',
                 'tcpdump -nn -v -r d.pcap')
        self.assertIn('BOOTP/DHCP, Request from', out)
        self.assertIn('DHCP-Message (53), length 1: Offer', out)
        self.assertIn('Server-ID (54), length 4: 192.168.1.1', out)
        self.assertNotIn('Gateway-IP', out)                      # R1 is the server: no relay, giaddr 0

    def test_mac(self):
        out = ex('MAC1', 'sudo tcpdump -i en0 -nn -w m.pcap icmp &', 'ping -c 1 10.2.2.100', 'kill %1',
                 'tcpdump -nn -r m.pcap')
        self.assertIn('listening on en0', out)
        self.assertIn('ICMP echo request', out)
        self.assertIn('command not found: tshark', ex('MAC1', 'tshark -r m.pcap'))

    def test_not_the_hosts(self):
        """a PC's tcpdump is the PC's: netsim capture list names it, stop and clear leave it alone"""
        out = ns('exec', 'LIN1', input='sudo tcpdump -nn &\n')
        self.assertIn('listening on eth0', out)
        self.assertIn('no captures', ns('capture', 'list'))     # its shell is gone: so is it


class Captures(unittest.TestCase):
    """Packet captures: what crosses a port, as Wireshark shows it."""

    def setUp(self):
        lab(OS_LAB)
        ns('capture', 'clear')

    def test_ping_arp_ttl(self):
        self.assertIn('capturing on LIN1 eth0', ns('capture', 'start', 'LIN1', 'eth0'))
        ex('LIN1', 'ping -c 1 192.168.1.1')
        out = ns('capture', 'show')
        self.assertRegex(out, r'1 +[\d.]+ 00:50:79:64:00:01 → Broadcast +ARP +60 Who has 192\.168\.1\.1\? Tell 192\.168\.1\.100')
        self.assertIn('ARP       60 192.168.1.1 is at 00:1e:13:60:00:02', out)
        self.assertIn('Echo (ping) request  id=0x2f41, seq=1/256, ttl=64', out)
        self.assertIn('Echo (ping) reply    id=0x2f41, seq=1/256, ttl=255 (request in 3)', out)
        out = ns('capture', 'show', '-V', '-c', '1', '-Y', 'icmp')
        self.assertIn('Time to Live: 64', out)
        self.assertIn('Protocol: ICMP (1)', out)
        self.assertIn('Type: 8 (Echo (ping) request)', out)
        self.assertNotIn('→', out)                 # -V: the fields, not the summary line
        self.assertIn('0000  00 1e 13 60 00 02 00 50  79 64 00 01 08 00 45 00   ...`...Pyd....E.', ns('capture', 'show', '-x', '-Y', 'icmp'))

    def test_capture_filter(self):
        """-f: tcpdump's capture filter decides what is kept (pcap-filter's syntax)"""
        self.assertIn('keeping only: icmp or arp', ns('capture', 'start', 'LIN1', 'eth0', '-f', 'icmp or arp'))
        ex('LIN1', 'ping -c 1 192.168.1.1', 'dig www.example.com')
        out = ns('capture', 'show')
        self.assertIn('Echo (ping) request', out)
        self.assertIn('ARP', out)
        self.assertNotIn('DNS', out)
        self.assertNotIn('STP', out)                 # the timers' frames are filtered too
        self.assertIn('filter: icmp or arp', ns('capture', 'list'))
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'udp port 53 and host 10.2.2.100')
        ex('LIN1', 'ping -c 1 192.168.1.1', 'dig www.example.com')
        out = ns('capture', 'show')
        self.assertIn('Standard query', out)
        self.assertNotIn('ICMP', out)
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'host 10.9.9.9 or 192.168.1.1')     # "or B": host again
        ex('LIN1', 'ping -c 1 192.168.1.1', 'dig www.example.com')
        out = ns('capture', 'show')
        self.assertIn('Echo (ping) reply', out)
        self.assertNotIn('DNS', out)
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn')
        ex('LIN1', 'curl http://web.example.com/')
        out = ns('capture', 'show')
        self.assertIn('[SYN]', out)
        self.assertNotIn('SYN, ACK', out)
        self.assertNotIn('HTTP', out)
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'not port 53 and not arp and not stp and not ether multicast')
        ex('LIN1', 'dig www.example.com', 'ping -c 1 192.168.1.1')
        out = ns('capture', 'show')
        self.assertNotIn('DNS', out)
        self.assertIn('ICMP', out)
        for bad, why in (('hst 10.0.0.1', 'would not take "hst"'), ('port', 'need a value'),
                         ('(udp', 'a ( with no )'), ('host web01', 'does not look names up'),
                         ('tcp[tcpflags] & tcp-syn', 'a comparison'), ('port 53 53', 'follows the end')):
            self.assertIn(why, ns('capture', 'start', 'LIN1', 'eth0', '-f', bad), bad)

    def test_no_ip_unreachables(self):
        """an ACL's deny: ICMP code 13 back, or with no ip unreachables, silence and TCP's retries"""
        ex('R2', 'conf t', 'ip access-list extended NO443', 'deny tcp any host 10.2.2.100 eq 443',
           'permit ip any any', 'int g0/0', 'ip access-group NO443 in', 'end')
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'tcp port 443 or icmp')
        ex('LIN1', 'curl https://10.2.2.100/')
        out = ns('capture', 'show')
        self.assertIn('Destination unreachable (Communication administratively filtered)', out)
        self.assertLessEqual(out.count('[SYN]'), 3)             # (a first one lost while R1 ARPs)
        ex('R2', 'conf t', 'int g0/0', 'no ip unreachables', 'end')
        self.assertIn(' no ip unreachables', ex('R2', 'show running-config interface g0/0'))
        self.assertIn('ICMP unreachables are never sent', ex('R2', 'show ip interface g0/0'))
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'tcp port 443 or icmp')
        self.assertIn('Timed out', ex('LIN1', 'curl https://10.2.2.100/'))
        out = ns('capture', 'show')
        self.assertNotIn('ICMP', out)
        self.assertGreaterEqual(out.count('[SYN]'), 5)
        ex('R2', 'conf t', 'int g0/0', 'ip unreachables', 'end')
        self.assertNotIn('unreachables', ex('R2', 'show running-config interface g0/0'))

    def test_two_dhcp_servers_both_offer(self):
        """a rogue server on the segment: two Offers for one Discover; the client takes the first"""
        lab(ROGUE_LAB)
        ns('capture', 'start', 'PC1', 'eth0', '-f', 'port 67 or port 68')
        self.assertIn('172.16.66.', ex('PC1', 'ipconfig /renew'))
        out = ns('capture', 'show')
        self.assertEqual(out.count('DHCP Offer'), 2)
        self.assertIn('172.16.66.1 → 172.16.66.', out)
        self.assertIn('192.168.1.1 → 192.168.1.', out)
        ex('SW1', 'conf t', 'ip dhcp snooping', 'ip dhcp snooping vlan 1', 'no ip dhcp snooping information option',
           'int g0/1', 'ip dhcp snooping trust', 'end')
        ns('capture', 'start', 'PC1', 'eth0', '-f', 'port 67 or port 68')
        self.assertIn('192.168.1.', ex('PC1', 'ipconfig /renew'))
        out = ns('capture', 'show')
        self.assertEqual(out.count('DHCP Offer'), 1)
        self.assertNotIn('172.16.66.', out)

    def test_routing_loop_ttl(self):
        """two routers pointing at each other: the TTL runs out, time exceeded comes back"""
        lab(LOOP_LAB)
        out = ex('LIN1', 'ping -c 3 8.8.8.8')
        self.assertRegex(out, r'From 10\.0\.12\.[12] icmp_seq=\d Time to live exceeded')
        self.assertIn('TTL expired in transit.', ex('WIN1', 'ping 8.8.8.8'))
        self.assertIn('&&&&&', ex('R1', 'ping 8.8.8.8'))
        ns('capture', 'start', 'R1', 'Gi0/0', '-f', 'icmp')
        ex('LIN1', 'ping -c 2 8.8.8.8')
        out = ns('capture', 'show')
        self.assertIn('ttl=63', out)
        self.assertIn('ttl=2', out)
        self.assertIn('Time-to-live exceeded', out)
        ex('R2', 'conf t', 'no ip route 0.0.0.0 0.0.0.0 10.0.12.1', 'ip route 0.0.0.0 0.0.0.0 203.0.113.1', 'end')
        self.assertIn('bytes from 8.8.8.8', ex('LIN1', 'ping -c 2 8.8.8.8'))

    def test_syn_retries_wait(self):
        """a connection whose first SYNs die while routers ARP: retried after 1 s, then 2"""
        ns('capture', 'start', 'LIN1', 'eth0', '-f', 'tcp')
        ex('LIN1', 'curl http://10.2.2.100/')
        syns = [l for l in ns('capture', 'show').splitlines() if '[SYN]' in l]
        times = [float(l.split()[1]) for l in syns]
        self.assertGreaterEqual(len(times), 2)
        self.assertAlmostEqual(times[1] - times[0], 1.0, places=2)

    def test_router_drops_while_it_arps(self):
        ns('capture', 'start', 'R2', 'Gi0/0')
        ns('capture', 'start', 'R2', 'Gi0/1')
        ex('WIN1', 'ping -n 2 10.2.2.100')
        out = ns('capture', 'show', 'R2', 'Gi0/0')
        self.assertIn('Who has 10.0.12.2? Tell 10.0.12.1', out)    # R1 asks; the echo waiting is lost
        self.assertIn('ttl=127', out)                               # 128, less R1
        self.assertIn('Who has 10.2.2.100? Tell 10.2.2.1', ns('capture', 'show', 'R2', 'Gi0/1', '-Y', 'arp'))

    def test_dhcp_dns_http(self):
        ns('capture', 'start', 'LIN1', 'eth0')
        ex('LIN1', 'sudo dhclient eth0', 'dig www.example.com', 'nslookup nope.example.com', 'curl http://web.example.com/')
        out = ns('capture', 'show')
        for t in ('Discover', 'Offer', 'Request', 'ACK'):
            self.assertRegex(out, r'DHCP +342 DHCP %s - Transaction ID 0x[0-9a-f]{8}' % t)
        self.assertIn('0.0.0.0 → 255.255.255.255', out)
        self.assertIn('Standard query response', out)
        self.assertIn('A www.example.com CNAME web.example.com A 10.2.2.100', out)
        self.assertIn('No such name A nope.example.com', out)
        self.assertIn('[SYN] Seq=0 Win=64240 Len=0 MSS=1460', out)
        self.assertIn('[SYN, ACK] Seq=0 Ack=1', out)
        self.assertIn('GET / HTTP/1.1', out)
        self.assertIn('HTTP/1.1 200 OK', out)
        out = ns('capture', 'show', '-V', '-Y', 'dhcp')
        self.assertIn('Option: (53) DHCP Message Type (Offer)', out)
        self.assertIn('Option: (3) Router\n        Router: 192.168.1.1', out)
        self.assertIn('Option: (6) Domain Name Server\n        Domain Name Server: 10.2.2.100', out)
        self.assertNotIn('Ack=', ns('capture', 'show', '-Y', 'dns'))

    def test_refused_and_unreachable(self):
        ns('capture', 'start', 'MAC1', 'eth0')
        ex('MAC1', 'curl https://10.2.2.100/', 'ping -c 1 10.9.9.9', 'traceroute 10.2.2.100')
        out = ns('capture', 'show')
        self.assertIn('[RST, ACK]', out)
        self.assertIn('Destination unreachable (Host unreachable)', out)
        self.assertIn('Time-to-live exceeded (Time to live exceeded in transit)', out)
        self.assertIn('Destination unreachable (Port unreachable)', out)

    def test_telnet_shows_the_password_ssh_does_not(self):
        ex('R2', 'conf t', 'username admin privilege 15 secret Cisco123', 'ip domain-name example.com',
           'crypto key generate rsa modulus 2048', 'line vty 0 4', 'login local', 'transport input telnet ssh', 'end')
        ns('capture', 'start', 'LIN1', 'eth0')
        ex('LIN1', 'telnet 10.0.12.2', 'admin', 'Cisco123', 'exit')
        ex('LIN1', 'ssh -l admin 10.0.12.2', 'Cisco123', 'exit')
        out = ns('capture', 'show', '-V', '-Y', 'telnet')
        self.assertIn('User Access Verification', out)
        self.assertIn('Cisco123\\r\\n', out)
        out = ns('capture', 'show', '-Y', 'ssh')
        self.assertIn('Server: Protocol (SSH-2.0-Cisco-1.25)', out)
        self.assertIn('Client: Key Exchange Init', out)
        self.assertIn('Client: Encrypted packet (len=84)', out)
        self.assertNotIn('Cisco123', ns('capture', 'show', '-x', '-Y', 'ssh'))

    def test_save_pcap(self):
        ns('capture', 'start', 'WIN1', 'eth0')
        ex('WIN1', 'ping -n 2 192.168.1.1')
        path = os.path.join(TMP, 'w.pcap')
        shown = len(ns('capture', 'show').splitlines())
        self.assertIn('%d frames from WIN1 eth0 in' % shown, ns('capture', 'save', path))
        with open(path, 'rb') as f:
            b = f.read()
        self.assertEqual(b[:4], bytes([0xd4, 0xc3, 0xb2, 0xa1]))
        self.assertEqual(b[20], 1)                  # Ethernet
        n, at = 0, 24
        while at < len(b):
            at += 16 + int.from_bytes(b[at + 8:at + 12], 'little')
            n += 1
        self.assertEqual((n, at), (shown, len(b)))

    def test_filters(self):
        ns('capture', 'start', 'LIN1', 'eth0')
        ex('LIN1', 'ping -c 1 10.2.2.100', 'dig web.example.com')
        self.assertNotIn('DNS', ns('capture', 'show', '-Y', 'icmp'))
        self.assertNotIn('ICMP', ns('capture', 'show', '-Y', 'udp.port==53'))
        self.assertNotIn('ARP', ns('capture', 'show', '-Y', '!arp'))
        self.assertIn('ARP', ns('capture', 'show', '-Y', 'arp || dns'))
        self.assertIn('no frames match', ns('capture', 'show', '-Y', 'ip.addr==1.2.3.4 && icmp'))
        self.assertIn('is not a filter netsim knows', ns('capture', 'show', '-Y', 'bogus'))
        self.assertIn('has no port', ns('capture', 'start', 'LIN1', 'Gi0/9'))

    def test_ios_monitor_capture(self):
        out = ex('R1', 'monitor capture CAP interface g0/1 both', 'monitor capture CAP start')
        self.assertIn('has no filter', out)
        out = ex('R1', 'monitor capture CAP match any', 'monitor capture CAP start')
        self.assertIn('Started capture point : CAP', out)
        ex('WIN1', 'ping -n 1 192.168.1.1')
        out = ex('R1', 'monitor capture CAP stop', 'show monitor capture CAP buffer brief')
        self.assertIn('Stopped capture point : CAP', out)
        self.assertRegex(out, r'192\.168\.1\.10 +-> +192\.168\.1\.1 +0  BE   ICMP')
        self.assertIn('Status : Inactive', ex('R1', 'show monitor capture CAP'))
        self.assertIn('Time to Live: 255', ex('R1', 'show monitor capture CAP buffer detailed'))
        out = ex('R1', 'show monitor capture CAP buffer brief display-filter "icmp"')
        self.assertIn('ICMP', out)
        self.assertNotIn('ARP', out)
        self.assertIn('Invalid display filter', ex('R1', 'show monitor capture CAP buffer display-filter "nope"'))
        self.assertIn('Exported Successfully', ex('R1', 'monitor capture CAP export flash:cap.pcap'))
        self.assertIn('cap.pcap', ex('R1', 'dir flash:'))
        ex('R1', 'no monitor capture CAP')
        self.assertIn('does not exist', ex('R1', 'show monitor capture CAP'))

    def test_quiet_checks(self):
        ex('R1', 'conf t', 'ntp server 10.2.2.100', 'end')
        ns('capture', 'start', 'R1', 'Gi0/0')
        ex('R1', 'show ntp associations', 'show ntp status')
        self.assertIn('no frames match', ns('capture', 'show', '-Y', 'udp.port==123'))


class CaptureTrunk(unittest.TestCase):

    def test_router_on_a_stick(self):
        lab(ROAS)
        ex('R1', 'conf t', 'int g0/0', 'no shut', 'int g0/0.10', 'encapsulation dot1q 10',
           'ip address 192.168.10.1 255.255.255.0', 'int g0/0.20', 'encapsulation dot1q 20',
           'ip address 192.168.20.1 255.255.255.0', 'end')
        ex('SW1', 'conf t', 'int g0/1', 'switchport mode trunk', 'end')
        ns('capture', 'start', 'SW1', 'Gi0/1')
        ex('PC1', 'ping -n 2 192.168.20.10')
        self.assertIn('ttl=127', ns('capture', 'show', '-Y', 'vlan.id==20 && icmp'))
        self.assertIn('ttl=128', ns('capture', 'show', '-Y', 'vlan.id==10 && icmp'))
        self.assertIn('802.1Q Virtual LAN, PRI: 0, DEI: 0, ID: 20', ns('capture', 'show', '-V', '-Y', 'vlan.id==20'))
        ns('capture', 'start', 'PC1', 'eth0')
        self.assertNotIn('802.1Q', ns('capture', 'show', '-V') or '')
        ns('capture', 'clear')


TIMERS_LAB = """lab per
device R1 router at 0 0
device R2 router at 30 0
device SW1 switch at 0 8
device SW2 switch at 30 8
device PC1 pc at 0 16 os linux ip 192.168.1.10/24 gw 192.168.1.254 ip6 2001:db8:1::10/64 gw6 2001:db8:1::1
link R1 Gi0/0 R2 Gi0/0
link R1 Gi0/1 SW1 Gi0/1
link R2 Gi0/1 SW2 Gi0/1
link SW1 Gi0/2 SW2 Gi0/2
link SW1 Fa0/1 PC1 eth0
config R1
hostname R1
ipv6 unicast-routing
lldp run
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.248
 ipv6 address 2001:db8:12::1/64
 ipv6 ospf 1 area 0
 vrrp 5 ip 10.0.12.5
 vrrp 5 priority 120
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ipv6 ospf 1 area 0
 standby 1 ip 192.168.1.254
 standby 1 priority 110
 standby 1 preempt
 no shutdown
router ospf 1
 router-id 1.1.1.1
 network 10.0.12.0 0.0.0.7 area 0
 network 192.168.1.0 0.0.0.255 area 0
ipv6 router ospf 1
 router-id 1.1.1.1
end
config R2
hostname R2
ipv6 unicast-routing
lldp run
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.248
 ipv6 address 2001:db8:12::2/64
 ipv6 ospf 1 area 0
 vrrp 5 ip 10.0.12.5
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.1.2 255.255.255.0
 ipv6 address 2001:db8:1::2/64
 ipv6 ospf 1 area 0
 standby 1 ip 192.168.1.254
 no shutdown
router ospf 1
 router-id 2.2.2.2
 network 10.0.12.0 0.0.0.7 area 0
 network 192.168.1.0 0.0.0.255 area 0
ipv6 router ospf 1
 router-id 2.2.2.2
end
config SW1
hostname SW1
vlan 10
interface GigabitEthernet0/2
 switchport mode trunk
end
config SW2
hostname SW2
vlan 10
interface GigabitEthernet0/2
 switchport mode trunk
end
"""


class CaptureTimers(unittest.TestCase):
    """What the protocols' timers send: BPDUs, CDP, LLDP, OSPF, HSRP, VRRP, RAs; and IPv6."""

    def setUp(self):
        lab(TIMERS_LAB)
        ns('capture', 'clear')

    def count(self, out, text):
        return sum(text in l for l in out.splitlines())

    def test_access_port(self):
        ns('capture', 'start', 'PC1', 'eth0')
        ns('capture', 'wait', '20')
        out = ns('capture', 'show')
        self.assertGreaterEqual(self.count(out, 'STP       60 Conf. Root = 32768/1/00:1b:54:62:40:00  Cost = 0  Port = 0x8001'), 10)
        self.assertIn('CDP', out)
        self.assertIn('Device ID: SW1  Port ID: FastEthernet0/1', out)
        self.assertIn('192.168.1.1 → 224.0.0.2       HSRP      62 Hello (state Active)', out)
        self.assertIn('192.168.1.2 → 224.0.0.2       HSRP      62 Hello (state Standby)', out)
        self.assertEqual(self.count(out, '192.168.1.1 → 224.0.0.5       OSPF      82 Hello Packet'), 2)
        self.assertIn('ff02::5', out)
        out = ns('capture', 'show', '-V', '-c', '1', '-Y', 'hsrp')
        self.assertIn('Source: 00:00:0c:07:ac:01', out)     # the active router: the virtual MAC
        self.assertIn('Virtual IP Address: 192.168.1.254', out)
        out = ns('capture', 'show', '-V', '-c', '1', '-Y', 'ospf && ip')
        self.assertIn('Active Neighbor: 2.2.2.2', out)
        self.assertIn('Time to Live: 1', out)

    def test_trunk_pvst(self):
        ns('capture', 'start', 'SW1', 'Gi0/2')
        ns('capture', 'wait', '4')
        out = ns('capture', 'show', '-V', '-Y', 'vlan.id==10 && stp')
        self.assertIn('PID: PVSTP+ (0x010b)', out)
        self.assertIn('Originating VLAN (PVID): 10', out)
        out = ns('capture', 'show', '-Y', 'stp')
        self.assertNotIn('00:1b:54:63', out)       # SW2's end is its root port: it sends none
        self.assertNotIn('/1002/', out)
        ex('SW1', 'conf t', 'spanning-tree mode rapid-pvst', 'end')
        ns('capture', 'wait', '2')
        self.assertIn('RST. Root', ns('capture', 'show', '-Y', 'stp'))
        ex('SW1', 'conf t', 'int g0/2', 'spanning-tree bpdufilter enable', 'end')
        ns('capture', 'clear')
        ns('capture', 'start', 'SW1', 'Gi0/2')
        ns('capture', 'wait', '6')
        out = ns('capture', 'show', '-Y', 'stp')
        self.assertNotIn('00:1b:54:62', out)        # the filter: SW1 sends none ...
        self.assertIn('Root = 32768/1/00:1b:54:63:40:00', out)     # ... so SW2 hears none, and calls itself root

    def test_router_link(self):
        ns('capture', 'start', 'R1', 'Gi0/0')
        ns('capture', 'wait', '61')
        out = ns('capture', 'show')
        self.assertGreaterEqual(self.count(out, '10.0.12.1 → 224.0.0.18      VRRP      60 Announcement (v2)'), 60)
        self.assertNotIn('10.0.12.2 → 224.0.0.18', out)    # the backup is quiet
        self.assertEqual(self.count(out, 'LLDP'), 6)
        self.assertIn('MA/00:1e:13:60:00:01 IN/Gi0/0 120 SysN=R1', out)
        self.assertEqual(self.count(out, 'Device ID: R2  Port ID: GigabitEthernet0/0'), 2)
        self.assertIn('fe80::21e:13ff:fe61:1 → ff02::5', out)
        ex('R1', 'conf t', 'no cdp run', 'router ospf 1', 'passive-interface g0/0', 'end')
        ns('capture', 'wait', '61')
        out = ns('capture', 'show')
        self.assertEqual(self.count(out, 'Device ID: R1'), 2)    # none after no cdp run
        late = [l for l in out.splitlines() if float(l.split()[1]) > 62]
        self.assertFalse([l for l in late if '10.0.12.1 → 224.0.0.5' in l])
        self.assertTrue([l for l in late if '10.0.12.2 → 224.0.0.5' in l])

    def test_ipv6(self):
        ns('capture', 'start', 'PC1', 'eth0')
        out = ex('PC1', 'ping -c 2 2001:db8:12::2', 'traceroute 2001:db8:12::2', 'ping -c 1 2001:db8:99::1')
        self.assertIn('64 bytes from 2001:db8:12::2: icmp_seq=1', out)
        out = ns('capture', 'show', '-Y', 'icmpv6')
        self.assertIn('Neighbor Solicitation for 2001:db8:1::1 from 00:50:79:64:00:01', out)
        self.assertIn('Neighbor Advertisement 2001:db8:1::1 (rtr, sol, ovr) is at 00:1e:13:60:00:02', out)
        self.assertIn('Echo (ping) request id=0x2f41, seq=1, hop limit=64', out)
        self.assertIn('Time Exceeded (hop limit exceeded in transit)', out)
        self.assertIn('Destination Unreachable (Port unreachable)', out)
        self.assertIn('Destination Unreachable (no route to destination)', out)
        self.assertIn('Router Advertisement from 00:1e:13:60:00:02', out)
        out = ns('capture', 'show', '-V', '-c', '1', '-Y', 'icmpv6 && !ospf')
        self.assertIn('Next Header: ICMPv6 (58)', out)
        ns('capture', 'wait', '200')
        self.assertEqual(self.count(ns('capture', 'show', '-Y', 'icmpv6'), 'Router Advertisement from 00:1e:13:60:00:02'), 2)
        out = ns('capture', 'show', '-V', '-c', '1', '-Y', 'icmpv6')
        self.assertIn('ICMPv6 Option (Prefix information : 2001:db8:1::/64)', ns('capture', 'show', '-V', '-Y', 'icmpv6'))

    def test_wait(self):
        self.assertIn('no capture is running', ns('capture', 'wait', '5'))
        ns('capture', 'start', 'PC1', 'eth0')
        self.assertIn('seconds on', ns('capture', 'wait', '5'))
        self.assertIn('capture wait SECONDS', ns('capture', 'wait', '0'))

    @unittest.skipUnless(shutil.which('tshark'), 'tshark is not installed')
    def test_wireshark_reads_it(self):
        for dev, port in (('SW1', 'Gi0/2'), ('R1', 'Gi0/0'), ('PC1', 'eth0')):
            ns('capture', 'start', dev, port)
        ns('capture', 'wait', '61')
        ex('PC1', 'ping -c 1 2001:db8:12::2')
        for dev, port in (('SW1', 'Gi0/2'), ('R1', 'Gi0/0'), ('PC1', 'eth0')):
            path = os.path.join(TMP, '%s.pcap' % dev)
            ns('capture', 'save', path, dev, port)
            out = subprocess.run(['tshark', '-r', path, '-q', '-z', 'expert,warn'], capture_output=True,
                                 text=True).stdout
            self.assertNotIn('Malformed', out, dev)
            self.assertNotIn('Bad checksum', out, dev)


class Diagram(unittest.TestCase):

    def test_draws(self):
        lab(ROAS)
        out = ns('diagram', '--no-color')
        self.assertIn('| SW1 |', out)
        self.assertIn('Gi0/0', out)
        self.assertIn('R1    Gi0/0.10 192.168.10.1/24', out)


if __name__ == '__main__':
    unittest.main(verbosity=1)
