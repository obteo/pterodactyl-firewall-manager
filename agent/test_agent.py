import json,unittest
from pathlib import Path
from unittest.mock import patch
import firewall_agent as a
class RulesTest(unittest.TestCase):
    def setUp(self):
        self.p={'profiles':[dict(name='DB',interface='eth0',destination='172.18.0.0/16',protocol='tcp',port='3306',mode='allowlist',sources=['192.0.2.1'],enabled=True,established=True)]}
    def test_whitelist(self):
        r=a.rules(self.p);self.assertEqual(len(r),4);self.assertTrue(r[0].endswith('RELATED,ESTABLISHED -j ACCEPT'));self.assertTrue(r[1].endswith('-s 192.0.2.1/32 -j ACCEPT'));self.assertTrue(r[2].endswith('-j DROP'));self.assertEqual(r[-1],'-A PTEROHUB-FIREWALL -j RETURN')
    def test_blocklist(self):
        self.p['profiles'][0]['mode']='blocklist';r=a.rules(self.p);self.assertEqual(len(r),2);self.assertTrue(r[0].endswith('-j DROP'))
    def test_invalid(self):
        for key,value in [('port','3306;id'),('interface','eth0 -j ACCEPT'),('destination','0/0'),('sources',[]),('enabled',False)]:
            with self.subTest(key=key):
                original=self.p['profiles'][0][key];self.p['profiles'][0][key]=value
                with self.assertRaises((ValueError,TypeError)):a.rules(self.p)
                self.p['profiles'][0][key]=original
    def test_transaction(self):
        commands=[]
        def fake(args,data=None):
            commands.append((args,data))
            if args[-2:]==['-S','DOCKER-USER']:return '-N DOCKER-USER\n-A DOCKER-USER -j OTHER\n'
            if args[-1]=='-S':return '-N DOCKER-USER\n-N OTHER\n'
            if args[-2:]==['-S',a.CHAIN]:return '-N PTEROHUB-FIREWALL\n'
            return ''
        with patch.object(a,'run',side_effect=fake):a.apply(self.p)
        t=[x for x in commands if x[0][0]==a.RESTORE];self.assertEqual(len(t),2);self.assertEqual(t[0][1],t[1][1]);self.assertIn('--test',t[0][0]);self.assertNotIn('-F DOCKER-USER',t[1][1]);self.assertIn('-I DOCKER-USER 1 -j PTEROHUB-FIREWALL',t[1][1])
    def test_server_counters(self):
        u='12345678-1234-1234-1234-123456789abc'
        lines=f'[8:160] -A PTEROHUB-FIREWALL -m comment --comment "pfw:{u}:1:udp:deny" -j DROP\n[3:60] -A PTEROHUB-FIREWALL -m comment --comment pfw:{u}:1:udp:allow -j RETURN\n[5:100] -A PTEROHUB-FIREWALL -m comment --comment pfw:{u}:2:tcp:deny -j DROP\n'
        with patch.object(a,'run',return_value=lines): self.assertEqual(json.loads(a.server_counts()),{u:{'allow':3,'deny':13,'monitor':0}})
    def test_detailed_counters(self):
        u='12345678-1234-1234-1234-123456789abc'
        lines=f'[8:160] -A PTEROHUB-FIREWALL --comment "pfw:{u}:1:udp:deny:source_rate" -j DROP\n[3:60] -A PTEROHUB-FIREWALL --comment pfw:{u}:1:udp:monitor:ttl\n[5:100] -A PTEROHUB-FIREWALL --comment pfw:{u}:2:tcp:deny -j DROP\n'
        # Real iptables output includes match modules before --comment.
        lines=lines.replace(' --comment',' -m comment --comment')
        with patch.object(a,'run',return_value=lines):
            self.assertEqual(json.loads(a.server_counts()),{u:{'allow':0,'deny':13,'monitor':3,'protections':{'1:udp:source_rate:deny':8,'1:udp:ttl:monitor':3}}})
if __name__=='__main__':unittest.main()
