"""Read-only inventory of IPv4 Docker bridge destinations and actual DNAT ports.

Discovery is advisory: never alters a firewall rule or broadens a policy.
"""
import ipaddress
import json
import re
import shlex

DOCKER = '/usr/bin/docker'
IPT = '/usr/sbin/iptables'
MAX_HEADER = 4096
MAX_NETWORKS = 64
MAX_BINDINGS = 512


def discover(run):
    ids = run([DOCKER, 'network', 'ls', '--filter', 'driver=bridge', '-q']).splitlines()
    if len(ids) > MAX_NETWORKS or any(not re.fullmatch(r'[0-9a-f]{12,64}', i) for i in ids):
        raise ValueError('Unsupported Docker network inventory')
    if not ids:
        return {'available': True, 'networks': []}
    inspected = json.loads(run([DOCKER, 'network', 'inspect', *ids]))
    if not isinstance(inspected, list) or len(inspected) != len(ids):
        raise ValueError('Incomplete Docker network inventory')
    networks = []
    for entry in inspected:
        name = entry['Name']
        if entry['Driver'] != 'bridge' or not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name):
            raise ValueError('Unsupported Docker network')
        for config in (entry.get('IPAM') or {}).get('Config') or []:
            if not config.get('Subnet'):
                continue
            subnet = ipaddress.ip_network(config['Subnet'], strict=False)
            if subnet.version == 4:
                networks.append({'name': name, 'cidr': str(subnet), 'ports': []})
    if len(networks) > MAX_NETWORKS:
        raise ValueError('Too many IPv4 networks')
    # Docker's IPv4 DNAT table is authoritative for the translated destination
    # (a container can be attached to more than one network).
    nat = run([IPT, '-w', '5', '-t', 'nat', '-S', 'DOCKER'])
    subnets = [ipaddress.IPv4Network(n['cidr']) for n in networks]
    seen = set()
    for line in nat.splitlines():
        fields = shlex.split(line)
        if '-j' not in fields or fields[fields.index('-j') + 1] != 'DNAT':
            continue
        def arg(key):
            return fields[fields.index(key) + 1]
        protocol = arg('-p')
        if protocol not in ('tcp', 'udp'):
            # Ignore other protocols; global profiles support only TCP/UDP.
            continue
        public_port = int(arg('--dport'))
        dest_ip, sep, dest_port = arg('--to-destination').partition(':')
        ip = ipaddress.IPv4Address(dest_ip)
        internal_port = int(dest_port) if sep else public_port
        if not (1 <= public_port <= 65535 and 1 <= internal_port <= 65535):
            raise ValueError('Unsupported Docker port mapping')
        matches = [i for i, subnet in enumerate(subnets) if ip in subnet]
        if len(matches) != 1:
            # Do not recommend a subnet from incomplete or ambiguous evidence.
            raise ValueError('Docker DNAT destination has no unique bridge network')
        index = matches[0]
        binding = (protocol, internal_port, str(ip), public_port)
        key = (index, binding)
        if key not in seen:
            seen.add(key)
            networks[index]['ports'].append(list(binding))
        if len(seen) > MAX_BINDINGS:
            raise ValueError('Too many Docker port mappings')
    for network in networks:
        network['ports'].sort()
    networks.sort(key=lambda n: (n['name'], n['cidr']))
    return {'available': True, 'networks': networks}


def header(run):
    try:
        value = json.dumps(discover(run), separators=(',', ':'), ensure_ascii=True)
        if len(value) <= MAX_HEADER:
            return value
    except Exception:
        # Inventory failure must not stop policy fetch/apply or report partial data.
        pass
    return '{"available":false,"networks":[]}'
