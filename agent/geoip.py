"""DB-IP Lite IPv4 country data and immutable versioned ipsets."""
import argparse, csv, gzip, hashlib, io, ipaddress, json, os, re, tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, Request

ROOT=Path('/etc/pterohub-firewall')
IPSET='/usr/sbin/ipset'
PREFIX='pfwgeo_'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise RuntimeError('Unexpected GeoIP download redirect')

def convert(stream, strict=True):
    data=defaultdict(list); seen=0
    for row in csv.reader(stream):
        if len(row)!=3: raise ValueError('Malformed DB-IP row')
        a,b,code=row
        start,end=ipaddress.ip_address(a),ipaddress.ip_address(b)
        if start.version!=end.version or int(start)>int(end): raise ValueError('Invalid DB-IP range')
        if start.version!=4: continue
        if not re.fullmatch('[A-Z]{2}',code): raise ValueError('Invalid DB-IP country code')
        if code in ('ZZ','XX'): continue
        seen+=1
        if seen>2_000_000: raise ValueError('DB-IP file too large')
        data[code].extend(ipaddress.summarize_address_range(start,end))
    out={code:[str(n) for n in ipaddress.collapse_addresses(nets)] for code,nets in sorted(data.items())}
    # Detect a truncated or wrong dataset before replacing a usable local file.
    if strict and (len(out)<180 or seen<50_000 or not {'US','DE','IT','BR','CN'}.issubset(out)): raise ValueError('Incomplete DB-IP dataset')
    if sum(map(len,out.values()))>1_500_000: raise ValueError('Too many network ranges')
    return out

def atomic(path,data):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.geo-')
    try:
        with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def update(local=None,month=None):
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    month=month or datetime.now(timezone.utc).strftime('%Y-%m')
    if not re.fullmatch(r'20[0-9]{2}-(0[1-9]|1[0-2])',month): raise ValueError('Invalid month')
    if local:
        raw=Path(local).read_bytes()
    else:
        url=f'https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz'
        with build_opener(NoRedirect()).open(Request(url,headers={'User-Agent':'PteroHub-Firewall/1.1.0'}),timeout=45) as response:
            raw=response.read(40*1024*1024+1)
    if len(raw)>40*1024*1024: raise ValueError('DB-IP archive exceeds size limit')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        decoded=gz.read(180*1024*1024+1)
    if len(decoded)>180*1024*1024: raise ValueError('DB-IP CSV exceeds size limit')
    data=convert(io.StringIO(decoded.decode('utf-8'),newline=''))
    obj={'source':'DB-IP IP to Country Lite, CC BY 4.0, https://db-ip.com','month':month,'countries':data}
    atomic(ROOT/'geoip.json',json.dumps(obj,separators=(',',':'),sort_keys=True).encode())
    print(f'DB-IP {month}: {len(data)} country codes, {sum(map(len,data.values()))} IPv4 prefixes')

class GeoSets:
    def __init__(self,root,run): self.root=Path(root); self.run=run; self.data=None; self.names=None; self.used=set(); self.entries=0
    def _load(self):
        if self.data is not None: return
        raw=(self.root/'geoip.json').read_bytes()
        if len(raw)>70*1024*1024: raise ValueError('Local GeoIP dataset exceeds size limit')
        self.data=json.loads(raw)['countries']; self.digest=hashlib.sha256(raw).hexdigest()
        if not isinstance(self.data,dict): raise ValueError('Invalid local GeoIP dataset')
    def _names(self):
        if self.names is None: self.names=set(self.run([IPSET,'list','-name']).splitlines())
        return self.names
    def ensure(self,codes):
        self._load(); codes=sorted(set(codes))
        if not codes or any(not re.fullmatch('[A-Z]{2}',c) for c in codes): raise ValueError('Invalid country codes')
        name=PREFIX+hashlib.sha256((self.digest+','.join(codes)).encode()).hexdigest()[:22]
        if name in self.used: return name
        if len(self.used)>=32: raise ValueError('Too many unique GeoIP country combinations on this node')
        self.used.add(name)
        if name in self._names(): return name
        # All data is validated again before being interpolated into ipset restore input.
        nets=ipaddress.collapse_addresses(ipaddress.IPv4Network(n) for c in codes for n in self.data.get(c,[]))
        nets=list(nets)
        if not nets: raise ValueError('Selected countries have no IPv4 ranges in the installed dataset')
        if len(nets)>524288 or self.entries+len(nets)>1_000_000: raise ValueError('GeoIP network limit exceeded')
        self.entries+=len(nets)
        temp='pfwtmp_'+os.urandom(8).hex()
        # Never populate a set referenced by the live firewall. Rename only a completed set.
        script=f'create {temp} hash:net family inet hashsize 1024 maxelem {max(1024,len(nets)+16)}\n'+''.join(f'add {temp} {n}\n' for n in nets)
        try:
            self.run([IPSET,'restore'],script)
            self.run([IPSET,'rename',temp,name]); self.names.add(name)
        finally:
            try: self.run([IPSET,'destroy',temp])
            except RuntimeError: pass
        return name
    def cleanup(self):
        # Call only after a successful rule commit. Never delete non-agent sets.
        for name in self._names():
            if re.fullmatch(r'pfwgeo_[0-9a-f]{22}|pfwtmp_[0-9a-f]{16}',name) and name not in self.used:
                try: self.run([IPSET,'destroy',name])
                except RuntimeError: pass

if __name__=='__main__':
    p=argparse.ArgumentParser(description='Update DB-IP Lite GeoIP data (IPv4 only).'); p.add_argument('--file',help='Local official DB-IP country CSV.gz'); p.add_argument('--month'); p.add_argument('--if-needed',action='store_true'); args=p.parse_args();
    month=args.month or datetime.now(timezone.utc).strftime('%Y-%m');
    if args.if_needed and not args.file and (ROOT/'geoip.json').exists() and json.loads((ROOT/'geoip.json').read_text()).get('month')==month: print('GeoIP already current')
    else: update(args.file,month)
