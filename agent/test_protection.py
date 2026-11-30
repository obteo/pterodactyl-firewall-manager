import unittest
from unittest.mock import Mock
from server_rules import compile_rules,checked_protections
U='12345678-1234-1234-1234-123456789abc'
class ProtectionTests(unittest.TestCase):
 def rule(self,**kw): return dict(type='source_rate',protocol='udp',mode='monitor',rate=1000,burst=2000,**{})|kw
 def compile(self,rule,bound=True):
  p=[dict(server_uuid=U,allocations=[dict(allocation_id=1,ip='203.0.113.1',port=28960,default_tcp='allow',default_udp='allow',rules=[],protections=[rule])])]
  return compile_rules(p,{U:[('203.0.113.1',28960,'udp','172.18.0.3',28960)]} if bound else {},['eth0'],Mock(),'PFW')[0]
 def test_monitor(self):
  r=self.compile(self.rule());self.assertEqual(len(r),2);self.assertNotIn(' -j ',r[0]);self.assertIn('--hashlimit-mode srcip',r[0]);self.assertIn('--ctorigdst 203.0.113.1/32',r[0]);self.assertTrue(r[1].endswith('RETURN'))
 def test_enforce(self): self.assertTrue(self.compile(self.rule(mode='enforce'))[0].endswith('DROP'))
 def test_global(self): self.assertIn('--hashlimit-mode dstip',self.compile(self.rule(type='global_rate'))[0])
 def test_inactive(self): self.assertEqual(self.compile(self.rule(),False),[])
 def test_invalid(self):
  for r in [self.rule(rate='1 -j ACCEPT'),self.rule(type='syn_rate'),self.rule(burst=0),self.rule(mode='accept')]:
   with self.assertRaises(ValueError): checked_protections([r])
 def test_duplicate(self):
  with self.assertRaises(ValueError): checked_protections([self.rule(),self.rule()])
 def test_disabled(self): self.assertEqual(len(self.compile(self.rule(enabled=False))),1)
 def test_ttl(self): self.assertIn('--ttl-lt 4',self.compile(self.rule(type='ttl',rate=4))[0])
 def test_size(self): self.assertIn('! --length 20:1500',self.compile(self.rule(type='size',rate=20,burst=1500))[0])
 def test_connlimit(self):
  from server_rules import protection_rules
  r=protection_rules(checked_protections([self.rule(type='connection_limit',protocol='tcp',rate=20)]),'tcp','BASE',' TAG ',('scope',));self.assertIn('--connlimit-above 20',r[0]);self.assertNotIn(' -j ',r[0])
 def test_invalid_new(self):
  for r in [self.rule(type='ttl',rate=256),self.rule(type='size',rate=100,burst=50),self.rule(enabled='false'),self.rule(type='connection_limit')]:
   with self.assertRaises(ValueError): checked_protections([r])

 def test_paused_allocation(self):
  alloc=dict(allocation_id=1,ip='203.0.113.1',port=28960,default_tcp='deny',default_udp='deny',rules=[],protections=[self.rule(mode='enforce')],enabled=False)
  servers=[dict(server_uuid=U,allocations=[alloc])]
  bound={U:[('203.0.113.1',28960,'udp','172.18.0.3',28960)]}
  for emergency in (False,True): self.assertEqual(compile_rules(servers,bound,['eth0'],Mock(),'PFW',emergency)[0],[])
  alloc['enabled']=True; self.assertTrue(compile_rules(servers,bound,['eth0'],Mock(),'PFW')[0][0].endswith('DROP'))
  alloc['enabled']='false'
  with self.assertRaises(ValueError): compile_rules(servers,bound,['eth0'],Mock(),'PFW')
 def test_protection_counter_tag(self):
  self.assertIn(':udp:monitor:source_rate',self.compile(self.rule())[0])
  self.assertIn(':udp:deny:source_rate',self.compile(self.rule(mode='enforce'))[0])
