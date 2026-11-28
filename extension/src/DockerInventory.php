<?php
namespace PteroHub\Firewall;

/** Node-reported, admin-only inventory. Never modifies persisted firewall policy. */
final class DockerInventory {
    public static function contains(string $cidr, string $ip): bool {
        $parts=explode('/',$cidr);
        if(count($parts)!==2 || !ctype_digit($parts[1]) || (int)$parts[1]>32 || !filter_var($parts[0],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) || !filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)) return false;
        $a=inet_pton($parts[0]); $b=inet_pton($ip); $prefix=(int)$parts[1]; $full=intdiv($prefix,8); $rem=$prefix%8;
        if(substr($a,0,$full)!==substr($b,0,$full)) return false;
        return !$rem || ((ord($a[$full]) ^ ord($b[$full])) & (0xff << (8-$rem)))===0;
    }
    public static function parse(mixed $raw): ?array {
        if(!is_string($raw) || strlen($raw)>4096) return null;
        $data=json_decode($raw,true);
        if(!is_array($data)||($data['available']??null)!==true||!is_array($data['networks']??null)||!array_is_list($data['networks'])||count($data['networks'])>64) return null;
        $networks=[]; $count=0;
        foreach($data['networks'] as $network){
            if(!is_array($network)) return null;
            $name=$network['name']??null; $cidr=$network['cidr']??null; $ports=$network['ports']??null;
            if(!is_string($name)||!preg_match('/^[A-Za-z0-9_.-]{1,128}$/D',$name)||!is_string($cidr)||!str_contains($cidr,'/')||!self::contains($cidr,explode('/',$cidr)[0])||!is_array($ports)||!array_is_list($ports)) return null;
            $bindings=[];
            foreach($ports as $binding){
                if(!is_array($binding)||!array_is_list($binding)||count($binding)!==4||!in_array($binding[0],['tcp','udp'],true)||!is_int($binding[1])||$binding[1]<1||$binding[1]>65535||!is_string($binding[2])||!self::contains($cidr,$binding[2])||!is_int($binding[3])||$binding[3]<1||$binding[3]>65535||++$count>512) return null;
                $bindings[]=$binding;
            }
            $networks[]=['name'=>$name,'cidr'=>$cidr,'ports'=>$bindings];
        }
        return ['available'=>true,'networks'=>$networks];
    }
    public static function matchingCidrs(?array $inventory, array $profile): array {
        if(!$inventory) return [];
        $ports=explode(':',$profile['port']); $from=(int)$ports[0]; $to=(int)end($ports); $out=[];
        foreach($inventory['networks'] as $network) foreach($network['ports'] as $binding){
            if(($profile['protocol']==='both'||$binding[0]===$profile['protocol'])&&$binding[1]>=$from&&$binding[1]<=$to) { $out[]=$network['cidr']; break; }
        }
        return array_values(array_unique($out));
    }
}
