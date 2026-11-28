import io, json, unittest, tempfile
from pathlib import Path
from unittest.mock import Mock
from geoip import convert, GeoSets
from server_rules import compile_rules, bindings
U='12345678-1234-1234-1234-123456789abc'
IP='203.0.113.1'; CONTAINER='172.18.0.5'; PORT=28960
class ServerRulesTests(unittest.TestCase):
    def make(self):
        return [{'server_uuid':U,'allocations':[{'allocation_id':1,'ip':IP,'port':PORT,'default_tcp':'allow','default_udp':'deny','rules':[{'priority':100,'source':'geo','action':'deny','protocol':'udp','values':['IT'],'enabled':True},{'priority':10,'source':'ip','action':'allow','protocol':'udp','values':['192.0.2.5'],'enabled':True}]}]}]
    def test_scope_and_order(self):
        geo=Mock(); geo.ensure.return_value='pfwgeo_test'
        rules,inactive,problems=compile_rules(self.make(),{U:[(IP,PORT,'udp',CONTAINER,PORT)]},['eth0'],geo,'PTEROHUB-FIREWALL')
        self.assertEqual(len(rules),3); self.assertEqual(inactive,0); self.assertFalse(problems)
        self.assertTrue(all(f'--ctorigdst {IP}/32 --ctorigdstport {PORT}' in r and f'-d {CONTAINER}/32' in r and '--ctdir ORIGINAL' in r for r in rules))
        self.assertTrue('-s 192.0.2.5/32 ' in rules[0] and rules[0].endswith('allow -j RETURN')); self.assertTrue('--match-set pfwgeo_test src ' in rules[1] and rules[1].endswith('deny -j DROP')); self.assertTrue(rules[2].endswith('-j DROP'));self.assertFalse(any('-j ACCEPT' in r for r in rules))
    def test_unrelated_binding(self):
        rules,inactive,_=compile_rules(self.make(),{U:[('203.0.113.2',PORT,'udp',CONTAINER,PORT)]},['eth0'],Mock(),'PFW');self.assertEqual(rules,[]);self.assertEqual(inactive,1)
    def test_missing_geo_fails_closed_only_for_allocation(self):
        geo=Mock();geo.ensure.side_effect=RuntimeError('missing dataset')
        rules,inactive,problems=compile_rules(self.make(),{U:[(IP,PORT,'udp',CONTAINER,PORT)]},['eth0'],geo,'PFW'); self.assertEqual(len(rules),1);self.assertTrue(rules[0].endswith('-j DROP'));self.assertTrue(problems)
    def test_injection_and_duplicates(self):
        for k,v in [('ip','203.0.113.1 -j ACCEPT'),('port','28960;id')]:
            p=self.make();p[0]['allocations'][0][k]=v
            with self.assertRaises((ValueError,TypeError)):compile_rules(p,{},['eth0'],Mock(),'PFW')
        p=self.make();p[0]['allocations'][0]['rules'][1]['priority']=100
        with self.assertRaises(ValueError):compile_rules(p,{},['eth0'],Mock(),'PFW')
    def test_docker_bindings(self):
        info={'Networks':{'pterodactyl_nw':{'IPAddress':CONTAINER}},'Ports':{'28960/udp':[{'HostIp':IP,'HostPort':str(PORT)}]}}
        run=Mock(side_effect=[U+'\n',json.dumps(info)])
        self.assertEqual(bindings(run,self.make()),{U:[(IP,PORT,'udp',CONTAINER,PORT)]})
    def test_geo_conversion(self):
        self.assertEqual(convert(io.StringIO('192.0.2.0,192.0.2.255,IT\n2001:db8::,2001:db8::ff,IT\n'),strict=False),{'IT':['192.0.2.0/24']})
        with self.assertRaises(ValueError):convert(io.StringIO('192.0.2.0,192.0.2.255,IT\n'))
    def test_geo_sets_versioned(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,'geoip.json').write_text(json.dumps({'countries':{'IT':['192.0.2.0/24']}}));run=Mock(return_value='');g=GeoSets(d,run)
            n=g.ensure(['IT']);self.assertRegex(n,r'^pfwgeo_[0-9a-f]{22}$');self.assertEqual(n,g.ensure(['IT']));self.assertTrue(any(c.args[0]==['/usr/sbin/ipset','restore'] for c in run.call_args_list))
if __name__=='__main__':unittest.main()
