import json
import unittest
from network_inventory import discover, header

class InventoryTest(unittest.TestCase):
    def fake(self, nat):
        def run(args):
            if args[1:3] == ['network','ls']:
                return 'aaaaaaaaaaaa\nbbbbbbbbbbbb\n'
            if args[1:3] == ['network','inspect']:
                return json.dumps([{'Name':'pterodactyl_nw','Driver':'bridge','IPAM':{'Config':[{'Subnet':'172.18.0.0/16'},{'Subnet':'fdba::/64'}]}},{'Name':'custom','Driver':'bridge','IPAM':{'Config':[{'Subnet':'172.20.0.0/16'}]}}])
            return nat
        return run
    def test_real_dnat_not_unused_subnet(self):
        data=discover(self.fake('-A DOCKER -p udp --dport 28960 -j DNAT --to-destination 172.18.0.3:28960\n-A DOCKER -p tcp --dport 13306 -j DNAT --to-destination 172.18.0.2:3306\n'))
        net={n['name']:n for n in data['networks']}
        self.assertEqual(net['custom']['ports'],[])
        self.assertEqual(net['pterodactyl_nw']['ports'],[['tcp',3306,'172.18.0.2',13306],['udp',28960,'172.18.0.3',28960]])
    def test_unknown_destination_does_not_guess(self):
        data=json.loads(header(self.fake('-A DOCKER -p udp --dport 28960 -j DNAT --to-destination 172.19.0.3:28960')))
        self.assertFalse(data['available'])
    def test_unavailable_is_nonfatal(self):
        def fail(_): raise RuntimeError('Docker not reachable')
        self.assertFalse(json.loads(header(fail))['available'])
    def test_duplicate_dnat_is_deduplicated(self):
        line='-A DOCKER -p udp --dport 28960 -j DNAT --to-destination 172.18.0.3:28960\n'
        self.assertEqual(sum(len(n['ports']) for n in discover(self.fake(line*2))['networks']),1)
