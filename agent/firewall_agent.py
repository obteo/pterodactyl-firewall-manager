#!/usr/bin/env python3
"""Pull-only IPv4 Docker firewall agent. No shell execution."""
import argparse, fcntl, ipaddress, json, os, re, subprocess, sys, tempfile
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.parse import urlsplit
from geoip import GeoSets
from server_rules import bindings, compile_rules
from network_inventory import header as inventory_header

ROOT=Path('/etc/pterohub-firewall'); CONFIG=ROOT/'config.json'; CACHE=ROOT/'last-good.json'; STATE=ROOT/'status.json'; CHAIN='PTEROHUB-FIREWALL'; LEGACY=ROOT/'legacy-takeover.json'
IPT='/usr/sbin/iptables'; RESTORE='/usr/sbin/iptables-restore'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise RuntimeError('HTTP redirects are not accepted')
def run(args, data=None, timeout=90):
    p=subprocess.run(args,input=data,text=True,capture_output=True,timeout=timeout,check=False)
    if p.returncode: raise RuntimeError(f'{Path(args[0]).name}: {p.stderr.strip()[:350]}')
    return p.stdout

def atomic(path,obj):
    fd,tmp=tempfile.mkstemp(dir=ROOT,prefix='.tmp-')
    try:
        with os.fdopen(fd,'w') as f: json.dump(obj,f,indent=2); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def read(path,default=None):
    if not path.exists(): return default
    return json.loads(path.read_text())
def net(v):
    if not isinstance(v,str) or not re.fullmatch(r'[0-9.]+(?:/[0-9]{1,2})?',v): raise ValueError('invalid IPv4/CIDR')
    return str(ipaddress.IPv4Network(v,strict=False))
def rules(policy):
    if not isinstance(policy,dict) or not isinstance(policy.get('profiles'),list) or not 1<=len(policy['profiles'])<=64: raise ValueError('invalid profile count')
    out=[]; names=set(); enabled=0
    for p in policy['profiles']:
        name=p['name']; iface=p['interface']; mode=p['mode']; proto=p['protocol']; port=p['port']; ips=p['sources']
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}',name) or name in names: raise ValueError('invalid profile name')
        names.add(name)
        if not isinstance(iface,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',iface): raise ValueError('invalid interface')
        if mode not in ('allowlist','blocklist','drop') or proto not in ('tcp','udp','both'): raise ValueError('invalid mode/protocol')
        if not isinstance(port,str) or not re.fullmatch(r'[0-9]{1,5}(?::[0-9]{1,5})?',port): raise ValueError('invalid port')
        ports=list(map(int,port.split(':')))
        if not 1<=ports[0]<=ports[-1]<=65535: raise ValueError('invalid port range')
        if not isinstance(ips,list) or len(ips)>512: raise ValueError('invalid sources')
        ips=list(dict.fromkeys(net(x) for x in ips)); dst=net(p['destination'])
        if mode=='allowlist' and not ips or mode=='drop' and ips: raise ValueError('invalid sources for mode')
        if type(p['enabled']) is not bool or type(p['established']) is not bool: raise ValueError('invalid flags')
        if not p['enabled']: continue
        enabled+=1
        for pr in ('tcp','udp') if proto=='both' else (proto,):
            b=f'-A {CHAIN} -i {iface} -d {dst} -p {pr} -m {pr} --dport {port}'
            if mode=='allowlist' and p['established']: out.append(b+' -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT')
            for ip in ips: out.append(b+f' -s {ip} -j '+('ACCEPT' if mode=='allowlist' else 'DROP'))
            if mode in ('allowlist','drop'): out.append(b+' -j DROP')
    if not enabled or len(out)>4096: raise ValueError('invalid enabled rule count')
    out.append(f'-A {CHAIN} -j RETURN')
    return out

def chain_lines(name):
    return run([IPT,'-w','10','-S',name]).splitlines()
def snapshot():
    return {'chain':chain_lines(CHAIN),'hook':chain_lines('DOCKER-USER')}
def matches_legacy(line,legacy):
    # Only exact known legacy rules; no unrelated Docker/Fail2Ban rules.
    return line in legacy['jumps']
def apply(policy,legacy=None,desired=None):
    desired=rules(policy) if desired is None else desired; hooks=chain_lines('DOCKER-USER'); allrules=run([IPT,'-w','10','-S']).splitlines()
    commands=['*filter']; exists=f'-N {CHAIN}' in allrules
    commands.append(f'-F {CHAIN}' if exists else f'-N {CHAIN}')
    for line in hooks:
        if line==f'-A DOCKER-USER -j {CHAIN}' or (legacy and matches_legacy(line,legacy)):
            commands.append(line.replace('-A ','-D ',1))
    commands.extend(desired); commands.append(f'-I DOCKER-USER 1 -j {CHAIN}');commands.append('COMMIT')
    script='\n'.join(commands)+'\n'
    run([RESTORE,'--wait','10','--noflush','--test'],script)
    run([RESTORE,'--wait','10','--noflush'],script)
    snap=snapshot(); return snap['chain']
def healthy(expected,legacy):
    try:
        s=snapshot(); jumps=[x for x in s['hook'] if x.startswith('-A DOCKER-USER ')]
        return s['chain']==expected and bool(jumps) and jumps[0]==f'-A DOCKER-USER -j {CHAIN}' and jumps.count(f'-A DOCKER-USER -j {CHAIN}')==1 and not (legacy and any(matches_legacy(x,legacy) for x in jumps))
    except RuntimeError: return False

def counts():
    try:
        text=run([IPT,'-w','10','-L',CHAIN,'-n','-v','-x'])
        totals={'ACCEPT':0,'DROP':0}
        for line in text.splitlines():
            parts=line.split()
            if len(parts)>2 and parts[0].isdigit() and parts[2] in totals: totals[parts[2]]+=int(parts[0])
        return f" | packets accepted={totals['ACCEPT']} dropped={totals['DROP']}"
    except Exception: return ''

def server_counts():
    try:
        text=run(['/usr/sbin/iptables-save','-c','-t','filter']); stats={}
        for line in text.splitlines():
            m=re.match(r'^\[(\d+):(\d+)\] -A '+CHAIN+r' .*--comment "?pfw:([a-fA-F0-9-]{36}):([0-9]+):(tcp|udp):(allow|deny|monitor)(?::([a-z_]+))?"?(?: |$)',line)
            if not m: continue
            n,_,u,aid,proto,action,kind=m.groups(); row=stats.setdefault(u,{'allow':0,'deny':0,'monitor':0}); row[action]=min(9223372036854775807,row[action]+int(n))
            if kind:
                key=f'{aid}:{proto}:{kind}:{action}'; details=row.setdefault('protections',{}); details[key]=min(9223372036854775807,details.get(key,0)+int(n))
        if len(stats)>16: return '{}'
        raw=json.dumps(stats,separators=(',',':'))
        if len(raw)>4096:
            for row in stats.values(): row.pop('protections',None)
            raw=json.dumps(stats,separators=(',',':'))
        return raw
    except Exception: return '{}'

def fetch(cfg,state):
    url=cfg['panel_url'].rstrip('/'); parts=urlsplit(url)
    if parts.scheme!='https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment or parts.path not in ('','/'): raise ValueError('panel_url must be a plain HTTPS origin')
    uuid=cfg['node_uuid']; token=cfg['token']
    if not re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',uuid) or not re.fullmatch(r'[a-f0-9]{64}',token): raise ValueError('invalid node credentials')
    headers={'Authorization':'Bearer '+token,'Accept':'application/json','User-Agent':'Pterodactyl-Firewall/1.2.2','X-Firewall-Version':'1.2.2','X-Firewall-Applied':str(state.get('revision','')),'X-Firewall-Status':(str(state.get('message',''))+counts())[:500].encode('ascii','replace').decode().replace('\n',' ').replace('\r',' ')}
    headers['X-Firewall-Server-Stats']=server_counts()
    headers['X-Firewall-Docker-Inventory']=inventory_header(lambda args: run(args,timeout=5))
    req=Request(f'{url}/extensions/firewall-manager/agent/{uuid}',headers=headers)
    with build_opener(NoRedirect()).open(req,timeout=12) as res:
        raw=res.read(1024*1024+1)
    if len(raw)>1024*1024: raise ValueError('response too large')
    return json.loads(raw)

def compile_policy(policy,cfg,emergency=False):
    base=rules(policy); servers=policy.get('servers',[])
    if not isinstance(servers,list) or len(servers)>16: raise ValueError('Invalid server list')
    if not servers: return base,None,0,[]
    for server in servers:
        if not isinstance(server,dict) or not isinstance(server.get('server_uuid'),str): raise ValueError('Invalid server policy')
    geo=GeoSets(ROOT,run)
    extra,inactive,problems=compile_rules(servers,bindings(run,servers),cfg.get('server_interfaces',['eth0']),geo,CHAIN,emergency)
    return base[:-1]+extra+base[-1:],geo,inactive,problems

def reconcile(cached,policy,revision,cfg,legacy,force=False):
    desired,geo,inactive,problems=compile_policy(policy,cfg)
    if force or not cached or desired!=cached.get('compiled') or not healthy(cached.get('expected'),legacy):
        expected=apply(policy,legacy,desired)
    else: expected=cached['expected']
    obj={'revision':revision,'policy':policy,'expected':expected,'compiled':desired,'degraded':bool(problems)}
    if obj!=cached: atomic(CACHE,obj)
    try:
        if geo is None: geo=GeoSets(ROOT,run)
        geo.cleanup()
    except (RuntimeError,FileNotFoundError): pass
    return obj,inactive,problems

def verify_legacy(spec,policy):
    allowed=spec['jumps']
    if not isinstance(allowed,list) or len(allowed)!=3 or any(not isinstance(x,str) or '\n' in x or not x.startswith('-A DOCKER-USER ') or not re.search(r' -j (?:MARIADB-FILTER|COD4-FILTER|DROP)$',x) for x in allowed): raise ValueError('invalid legacy descriptor')
    if rules(policy)!=rules(spec['policy']): raise ValueError('current policy differs from migration seed')
    hooks=chain_lines('DOCKER-USER')
    if not all(x in hooks for x in allowed): raise ValueError('legacy rules not found exactly; inspect iptables -S DOCKER-USER')
    if set(spec.get('chains',{}))!={'MARIADB-FILTER','COD4-FILTER'}: raise ValueError('legacy descriptor must include both chains')
    for name,expected_rules in spec['chains'].items():
        if [x.replace('ESTABLISHED,RELATED','RELATED,ESTABLISHED') for x in chain_lines(name)]!=expected_rules: raise ValueError(f'Legacy chain {name} differs from supplied rules')

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('action',choices=['poll','restore','status','takeover','detach','check']); parser.add_argument('--legacy-file',type=Path); args=parser.parse_args()
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with open(ROOT/'lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        cached=read(CACHE); state=read(STATE,{}) ; legacy=read(LEGACY); cfg=read(CONFIG,{})
        if args.action=='status':
            print(json.dumps(state,indent=2)); print(run([IPT,'-w','10','-L',CHAIN,'-n','-v','-x','--line-numbers'])); return
        if args.action=='detach':
            hooks=chain_lines('DOCKER-USER'); lines=['*filter']+[x.replace('-A ','-D ',1) for x in hooks if x==f'-A DOCKER-USER -j {CHAIN}']+['COMMIT']; run([RESTORE,'--wait','10','--noflush'],'\n'.join(lines)+'\n');return
        if args.action=='takeover':
            if not cached or not args.legacy_file: raise ValueError('apply a policy and supply the legacy migration file first')
            if cached['policy'].get('servers'): raise ValueError('Disable and clear delegated server policies before legacy takeover')
            spec=read(args.legacy_file); verify_legacy(spec,cached['policy'])
            expected=apply(cached['policy'],spec);atomic(LEGACY,spec);cached['expected']=expected;cached['compiled']=rules(cached['policy']);atomic(CACHE,cached); print('Legacy jumps removed; managed policy active.');return
        if args.action=='check':
            desired=fetch(cfg,state)
            if desired.get('policy') is None: raise ValueError('No published policy')
            # Dry validation of global configuration, no changes to kernel. Delegated policies must remain disabled before installation.
            if desired['policy'].get('servers'): raise ValueError('Initial check requires no delegated server rules')
            if args.legacy_file: verify_legacy(read(args.legacy_file),desired['policy'])
            elif any(re.search(r' -j (?:MARIADB-FILTER|COD4-FILTER)$',x) for x in chain_lines('DOCKER-USER')): raise ValueError('Legacy firewall detected: supply --legacy-file with the reviewed migration descriptor')
            print('\n'.join(rules(desired['policy']))); return
        if args.action=='restore':
            if not cached: raise RuntimeError('No cached policy; run poll first')
            try:
                cached,inactive,problems=reconcile(cached,cached['policy'],cached['revision'],cfg,legacy,force=True)
                atomic(STATE,{'revision':cached['revision'] if not problems else '', 'message':('Degraded: '+ '; '.join(problems))[:350] if problems else f'Restored cached policy; inactive allocations={inactive}'})
            except Exception as e:
                # Preserve the global firewall even if GeoIP or Docker inspection is unavailable at boot.
                try: fallback,_,_,_=compile_policy(cached['policy'],cfg,emergency=True)
                except Exception: fallback=rules(cached['policy'])
                apply(cached['policy'],legacy,fallback)
                atomic(STATE,{'revision':'','message':'Degraded restore: '+str(e)[:300]});raise
            return
        # Re-evaluate the cached policy against current Docker bindings even when the Panel is offline.
        try:
            if cached: cached,inactive,problems=reconcile(cached,cached['policy'],cached['revision'],cfg,legacy)
        except Exception as e:
            # Do not let a broken cached GeoIP dataset permanently prevent a corrected policy from being fetched.
            if not healthy(cached.get('expected'),legacy):
                try: fallback,_,_,_=compile_policy(cached['policy'],cfg,emergency=True)
                except Exception: fallback=rules(cached['policy'])
                apply(cached['policy'],legacy,fallback)
            atomic(STATE,{'revision':'','message':'Degraded cached policy: '+str(e)[:300]})
            state=read(STATE,{})
        try:
            desired=fetch(cfg,state)
            if desired.get('policy') is None: raise ValueError('No published policy on Panel; existing rules retained')
            rev=desired['revision']; policy=desired['policy']
            if type(rev) is not int or rev<1: raise ValueError('invalid revision')
            if not cached and policy.get('servers'): raise ValueError('Initial node setup requires global rules only; disable delegation first')
            if not legacy and any(re.search(r' -j (?:MARIADB-FILTER|COD4-FILTER)$',x) for x in chain_lines('DOCKER-USER')):
                if policy.get('servers'): raise ValueError('Complete legacy takeover before publishing server rules')
                if args.legacy_file: verify_legacy(read(args.legacy_file),policy)
                elif not cached: raise ValueError('Initial activation requires the reviewed legacy descriptor')
                elif rules(policy)!=rules(cached['policy']): raise ValueError('Complete legacy takeover before changing global rules')
            cached,inactive,problems=reconcile(cached,policy,rev,cfg,legacy)
            atomic(STATE,{'revision':rev if not problems else '', 'message':('Degraded (affected allocation/protocol blocked): '+ '; '.join(problems))[:350] if problems else f'Applied successfully; inactive allocations={inactive}'})
            print(f'Policy revision {rev} active; inactive allocations={inactive}; GeoIP errors={len(problems)}')
        except Exception as e:
            msg=str(e)[:350];atomic(STATE,{'revision':cached['revision'] if cached and not cached.get('degraded') and healthy(cached.get('expected'),legacy) else '', 'message':'Error: '+msg});raise
if __name__=='__main__':
    try: main()
    except Exception as exc: print(f'Firewall agent: {exc}',file=sys.stderr);sys.exit(1)
