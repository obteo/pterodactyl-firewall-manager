"""Compile delegated rules only for Docker-confirmed, published allocations."""
import ipaddress,json,re,hashlib
DOCKER='/usr/bin/docker'
UUID=re.compile(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}')

def ipv4(value):
    if not isinstance(value,str): raise ValueError('Invalid IPv4 address')
    return str(ipaddress.IPv4Address(value))

def network(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9.]+(?:/[0-9]{1,2})?',value): raise ValueError('Invalid source network')
    return str(ipaddress.IPv4Network(value,strict=False))

def valid_port(p):
    if type(p) is not int or not 1<=p<=65535: raise ValueError('Invalid allocation port')
    return p

def bindings(run,servers):
    # Only inspect exact validated Wings container UUID names. No shell, no arbitrary container selection.
    running=set(run([DOCKER,'ps','--format','{{.Names}}']).splitlines()) if servers else set(); result={}
    for s in servers:
        u=s['server_uuid']
        if not isinstance(u,str) or not UUID.fullmatch(u): raise ValueError('Invalid server UUID')
        if u not in running: continue
        raw=run([DOCKER,'inspect','--type','container','--format','{{json .NetworkSettings}}',u]); info=json.loads(raw)
        ips=[]
        for n in (info.get('Networks') or {}).values():
            if n.get('IPAddress'): ips.append(ipv4(n['IPAddress']))
        ports=[]
        for key,entries in (info.get('Ports') or {}).items():
            m=re.fullmatch(r'([0-9]{1,5})/(tcp|udp)',key)
            if not m: continue
            cport=valid_port(int(m[1]))
            for e in entries or []:
                try: host=ipv4(e['HostIp'])
                except ValueError: continue # IPv6 bindings are deliberately unsupported.
                hport=valid_port(int(e['HostPort']))
                ports.extend((host,hport,m[2],ip,cport) for ip in sorted(set(ips)))
        result[u]=sorted(set(ports))
    return result

def checked_protections(items):
    if not isinstance(items,list) or len(items)>6: raise ValueError('Invalid protection count')
    seen=set(); out=[]
    for r in items:
        t,p,m,rate,burst=(r[k] for k in ('type','protocol','mode','rate','burst'))
        if t not in ('source_rate','global_rate','syn_rate','new_rate','connection_limit','ttl','size') or p not in ('tcp','udp') or m not in ('monitor','enforce') or type(rate) is not int or type(burst) is not int or not 1<=rate<=100000 or not 1<=burst<=100000 or (t in ('syn_rate','new_rate','connection_limit') and p!='tcp') or (t=='ttl' and rate>255) or (t=='size' and not 20<=rate<=burst<=65535) or type(r.get('enabled',True)) is not bool or (t,p) in seen: raise ValueError('Invalid protection')
        seen.add((t,p)); out.append((t,p,m,rate,burst)) if r.get("enabled",True) else None
    return out

def protection_rules(items,proto,base,tag,scope):
    out=[]
    for t,p,m,rate,burst in items:
        if p!=proto: continue
        name='pfw'+hashlib.sha256(repr((scope,t,p,rate,burst)).encode()).hexdigest()[:12]
        extra=' --syn' if t=='syn_rate' else ' -m conntrack --ctstate NEW' if t=='new_rate' else ''
        match=f' -m hashlimit --hashlimit-above {rate}/second --hashlimit-burst {burst} --hashlimit-name {name} --hashlimit-htable-size 1024 --hashlimit-htable-max 4096 --hashlimit-htable-expire 10000'
        match+=' --hashlimit-mode '+('dstip' if t=='global_rate' else 'srcip')
        if t=='connection_limit': match=f' -m connlimit --connlimit-above {rate} --connlimit-mask 32 --connlimit-saddr'; extra=' --syn'
        if t=='ttl': match=f' -m ttl --ttl-lt {rate}'; extra=''
        if t=='size': match=f' -m length ! --length {rate}:{burst}'; extra=''
        # No target means count and continue, not accept or return.
        out.append(base+extra+match+tag+('deny' if m=='enforce' else 'monitor')+':'+t+(' -j DROP' if m=='enforce' else ''))
    return out

def compile_rules(servers,bound,interfaces,geo,chain,emergency=False):
    if not isinstance(servers,list) or len(servers)>16: raise ValueError('Invalid server policy count')
    if not isinstance(interfaces,list) or not 1<=len(interfaces)<=4 or any(not isinstance(i,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',i) for i in interfaces): raise ValueError('Invalid server firewall interfaces')
    out=[]; seen_servers=set(); scopes=set(); inactive=0; problems=[]
    for s in servers:
        u=s['server_uuid']; allocs=s['allocations']
        if not isinstance(u,str) or not UUID.fullmatch(u) or u in seen_servers: raise ValueError('Invalid or duplicate server UUID')
        seen_servers.add(u)
        if not isinstance(allocs,list) or len(allocs)>16: raise ValueError('Invalid allocation count')
        ids=set()
        for a in allocs:
            aid=a['allocation_id']; ip=ipv4(a['ip']); port=valid_port(a['port']); rules=a['rules']
            if type(aid) is not int or aid<1 or aid in ids or ip=='0.0.0.0': raise ValueError('Invalid or duplicate allocation')
            ids.add(aid)
            if type(a.get('enabled',True)) is not bool: raise ValueError('Invalid allocation enabled flag')
            if not a.get('enabled',True): continue
            protections=checked_protections(a.get('protections',[]))
            for protocol in ('tcp','udp'):
                if a['default_'+protocol] not in ('allow','deny'): raise ValueError('Invalid default policy')
            if not isinstance(rules,list) or len(rules)>32: raise ValueError('Invalid rule count')
            checked=[]; priorities=set()
            for r in rules:
                priority=r['priority']; source=r['source']; action=r['action']; protocol=r['protocol']; values=r['values']
                if type(priority) is not int or not 1<=priority<=65535 or priority in priorities: raise ValueError('Invalid or duplicate priority')
                priorities.add(priority)
                if source not in ('any','ip','geo') or action not in ('allow','deny') or protocol not in ('tcp','udp','both') or type(r['enabled']) is not bool or not isinstance(values,list): raise ValueError('Invalid delegated rule')
                if source=='any' and values: raise ValueError('Unexpected any-source values')
                if source=='ip':
                    if not 1<=len(values)<=128: raise ValueError('Invalid IP list')
                    values=sorted(set(network(v) for v in values))
                if source=='geo':
                    if not 1<=len(values)<=249 or any(not isinstance(v,str) or not re.fullmatch('[A-Z]{2}',v) for v in values): raise ValueError('Invalid country list')
                    values=sorted(set(values))
                if r['enabled']: checked.append((priority,action,protocol,source,values))
            checked.sort(key=lambda r:r[0]); matched=False
            for proto in ('tcp','udp'):
                matches=[b for b in bound.get(u,[]) if b[0] in ('0.0.0.0',ip) and b[1]==port and b[2]==proto]
                if not matches: continue
                matched=True
                key=(ip,port,proto)
                if key in scopes: raise ValueError('Overlapping published allocations')
                scopes.add(key)
                rr=[r for r in checked if r[2] in (proto,'both')]
                geo_names={}; geo_failed=False
                if not emergency:
                    try:
                        for _,_,_,source,values in rr:
                            if source=='geo': geo_names[tuple(values)]=geo.ensure(values)
                    except Exception as e:
                        geo_failed=True; problems.append(f'{u[:8]} allocation {aid} {proto}: GeoIP unavailable')
                for _,_,_,cip,cport in matches:
                    for iface in sorted(set(interfaces)):
                        # Require original public endpoint AND Docker-confirmed translated endpoint.
                        # A server allow returns to DOCKER-USER, never directly accepts packets.
                        b=f'-A {chain} -i {iface} -d {ipv4(cip)}/32 -p {proto} -m {proto} --dport {valid_port(cport)} -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdst {ip}/32 --ctorigdstport {port}'
                        tag=f' -m comment --comment pfw:{u}:{aid}:{proto}:'
                        if emergency or geo_failed:
                            out.append(b+tag+'deny -j DROP'); continue
                        out.extend(protection_rules(protections,proto,b,tag,(u,aid,iface,cip,cport)))
                        for _,action,_,source,values in rr:
                            verdict=tag+action+' -j '+('RETURN' if action=='allow' else 'DROP')
                            if source=='any': out.append(b+verdict)
                            elif source=='ip': out.extend(b+' -s '+n+verdict for n in values)
                            else: out.append(b+' -m set --match-set '+geo_names[tuple(values)]+' src'+verdict)
                        default=a['default_'+proto]; out.append(b+tag+default+' -j '+('DROP' if default=='deny' else 'RETURN'))
                        if len(out)>4096: raise ValueError('Delegated rule limit exceeded')
            if not matched: inactive+=1
    return out,inactive,problems
