<?php
namespace PteroHub\Firewall;
use Illuminate\Validation\ValidationException;
class Policy {
    private static function fail(string $m): never { throw ValidationException::withMessages(['policy'=>$m]); }
    private static function network(mixed $v): string {
        if (!is_string($v) || !preg_match('/^([0-9.]+)(?:\/([0-9]{1,2}))?$/D',$v,$m) || !filter_var($m[1],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) || (isset($m[2]) && (int)$m[2]>32)) self::fail('Invalid IPv4/CIDR.');
        return $m[1].(isset($m[2])?'/'.(int)$m[2]:'/32');
    }
    public static function clean(mixed $p): array {
        if (!is_array($p) || !isset($p['profiles']) || !is_array($p['profiles']) || !array_is_list($p['profiles']) || count($p['profiles'])<1 || count($p['profiles'])>64) self::fail('Provide 1–64 profiles.');
        $out=[]; $names=[]; $count=0;
        foreach ($p['profiles'] as $r) {
            if (!is_array($r)) self::fail('Invalid profile.');
            $name=$r['name']??null; $iface=$r['interface']??null; $protocol=$r['protocol']??null; $mode=$r['mode']??null;
            if (!is_string($name)|| !preg_match('/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/D',$name)||isset($names[$name])) self::fail('Invalid or duplicate profile name.');
            $names[$name]=true;
            if (!is_string($iface)||!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$iface)) self::fail('Invalid interface.');
            if (!in_array($protocol,['tcp','udp','both'],true)||!in_array($mode,['allowlist','blocklist','drop'],true)) self::fail('Invalid protocol or mode.');
            $port=$r['port']??null;
            if (!is_string($port)||!preg_match('/^([0-9]{1,5})(?::([0-9]{1,5}))?$/D',$port,$m)|| (int)$m[1]<1 || (int)$m[1]>65535 || (isset($m[2])&&((int)$m[2]<(int)$m[1]||(int)$m[2]>65535))) self::fail('Invalid port or range.');
            $ips=$r['sources']??[];
            if (!is_array($ips)||!array_is_list($ips)||count($ips)>512) self::fail('Invalid source list.');
            $ips=array_values(array_unique(array_map(self::network(...),$ips)));
            if ($mode==='allowlist' && !$ips) self::fail('An allowlist must not be empty. Use drop to block all traffic.');
            if ($mode==='drop' && $ips) self::fail('Drop profiles must have an empty source list.');
            $enabled=$r['enabled']??true; if (!is_bool($enabled)) self::fail('Invalid enabled flag.');
            $est=$r['established']??false; if (!is_bool($est)) self::fail('Invalid established flag.');
            if ($enabled) { $count+=(($protocol==='both')?2:1)*(count($ips)+($mode==='allowlist'&&$est?1:0)+($mode==='blocklist'?0:1)); if ($count>4096) self::fail('Too many firewall rules.'); }
            $out[]=['name'=>$name,'interface'=>$iface,'destination'=>self::network($r['destination']??null),'protocol'=>$protocol,'port'=>$port,'mode'=>$mode,'sources'=>$ips,'enabled'=>$enabled,'established'=>$est];
        }
        if (!array_filter($out,fn($r)=>$r['enabled'])) self::fail('At least one profile must be enabled.');
        return ['profiles'=>$out];
    }
}
