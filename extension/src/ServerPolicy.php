<?php
namespace PteroHub\Firewall;
use Illuminate\Validation\ValidationException;
use Pterodactyl\Models\Server;
class ServerPolicy {
    private static function fail(string $m): never { throw ValidationException::withMessages(['policy'=>$m]); }
    public static function allocations(Server $s): array {
        return $s->allocations()->where('node_id',$s->node_id)->orderBy('id')->get()->filter(fn($a)=>filter_var($a->ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) && $a->ip!=='0.0.0.0')->map(fn($a)=>['id'=>(int)$a->id,'ip'=>$a->ip,'port'=>(int)$a->port,'primary'=>(int)$a->id===(int)$s->allocation_id])->values()->all();
    }
    private static function ip(mixed $v): string {
        if (!is_string($v)||!preg_match('/^([0-9.]+)(?:\/([0-9]{1,2}))?$/D',$v,$m)||!filter_var($m[1],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||(isset($m[2])&&(int)$m[2]>32)) self::fail('Invalid IPv4/CIDR.');
        return $m[1].'/'.(isset($m[2])?(int)$m[2]:32);
    }
    public static function clean(mixed $input, array $allocations): array {
        if (!is_array($input)||!array_is_list($input)||count($input)>16) self::fail('Maximum 16 allocation policies.');
        $map=array_column($allocations,null,'id'); $out=[]; $seen=[]; $weight=0; $geoCount=0;
        $codes=array_column(json_decode(file_get_contents(dirname(__DIR__).'/countries.json'),true,512,JSON_THROW_ON_ERROR),0);
        foreach($input as $p) {
            if(!is_array($p)) self::fail('Invalid allocation policy.');
            $id=$p['allocation_id']??null;
            if(!is_int($id)||!isset($map[$id])||isset($seen[$id])) self::fail('Allocation does not belong to this server or is duplicated.');
            $seen[$id]=true; $a=$map[$id];
            $tcp=$p['default_tcp']??null; $udp=$p['default_udp']??null;
            if(!in_array($tcp,['allow','deny'],true)||!in_array($udp,['allow','deny'],true)) self::fail('Invalid default policy.');
            $rules=$p['rules']??null; if(!is_array($rules)||!array_is_list($rules)||count($rules)>32) self::fail('Maximum 32 rules per allocation.');
            $clean=[]; $priorities=[];
            foreach($rules as $r) {
                if(!is_array($r)) self::fail('Invalid rule.');
                $priority=$r['priority']??null; $action=$r['action']??null; $protocol=$r['protocol']??null; $source=$r['source']??null; $enabled=$r['enabled']??null; $desc=$r['description']??''; $values=$r['values']??[];
                if(!is_int($priority)||$priority<1||$priority>65535||isset($priorities[$priority])) self::fail('Priorities must be unique integers from 1 to 65535 within each allocation.');
                $priorities[$priority]=true;
                if(!in_array($action,['allow','deny'],true)||!in_array($protocol,['tcp','udp','both'],true)||!in_array($source,['any','ip','geo'],true)||!is_bool($enabled)||!is_string($desc)||!preg_match("/^.{0,120}$/usD",$desc)||!is_array($values)||!array_is_list($values)) self::fail('Invalid rule fields.');
                if($source==='any' && $values) self::fail('Any source must not contain addresses.');
                if($source==='ip') { if(!$values||count($values)>128) self::fail('Provide 1–128 IP addresses or CIDRs.'); $values=array_values(array_unique(array_map(self::ip(...),$values))); }
                if($source==='geo') { if(!$values||count($values)>249) self::fail('Select countries.'); foreach($values as $v) if(!is_string($v)||!in_array($v,$codes,true)) self::fail('Invalid country code.'); $values=array_values(array_unique($values)); sort($values); }
                if($enabled){ $weight+=($protocol==='both'?2:1)*($source==='ip'?count($values):1); if($source==='geo') $geoCount++; }
                if($weight>96||$geoCount>4) self::fail('Per server limit: 96 expanded source rules and 4 enabled GeoIP rules.');
                $clean[]=['priority'=>$priority,'action'=>$action,'protocol'=>$protocol,'source'=>$source,'values'=>$values,'enabled'=>$enabled,'description'=>$desc];
            }
            usort($clean,fn($a,$b)=>$a['priority']<=>$b['priority']);
            $out[]=['allocation_id'=>$id,'ip'=>$a['ip'],'port'=>$a['port'],'default_tcp'=>$tcp,'default_udp'=>$udp,'rules'=>$clean,'protections'=>self::protections($p['protections']??[]),'enabled'=>self::allocationEnabled($p)];
        }
        return $out;
    }
    private static function allocationEnabled(array $p): bool {
        $v=$p['enabled']??true; if(!is_bool($v)) self::fail('Invalid allocation enabled flag.'); return $v;
    }
    public static function protections(mixed $items): array {
        if(!is_array($items)||!array_is_list($items)||count($items)>6) self::fail('Maximum six protection rules per allocation.');
        $out=[]; $seen=[];
        foreach($items as $r) {
            if(!is_array($r)) self::fail('Invalid protection.');
            $type=$r['type']??null; $proto=$r['protocol']??null; $mode=$r['mode']??null; $rate=$r['rate']??null; $burst=$r['burst']??null;
            if(!in_array($type,['source_rate','global_rate','syn_rate','new_rate','connection_limit','ttl','size'],true)||!in_array($proto,['tcp','udp'],true)||!in_array($mode,['monitor','enforce'],true)||!is_int($rate)||$rate<1||$rate>100000||!is_int($burst)||$burst<1||$burst>100000||($type==='syn_rate'&&$proto!=='tcp')||(in_array($type,['new_rate','connection_limit'],true)&&$proto!=='tcp')||($type==='ttl'&&$rate>255)||($type==='size'&&($rate<20||$rate>$burst||$burst>65535))||!is_bool($r['enabled']??true)) self::fail('Invalid protection fields.');
            $key=$type.':'.$proto; if(isset($seen[$key])) self::fail('Duplicate protection type/protocol.'); $seen[$key]=true;
            $out[]=['type'=>$type,'protocol'=>$proto,'mode'=>$mode,'rate'=>$rate,'burst'=>$burst,'enabled'=>$r['enabled']??true];
        } return $out;
    }
    // Never reinterpret stored rules for an allocation reassigned or changed since publication.
    public static function current(array $policy,array $allocations): array {
        $map=array_column($allocations,null,'id');
        return array_values(array_filter($policy,fn($p)=>isset($map[$p['allocation_id']]) && $map[$p['allocation_id']]['ip']===$p['ip'] && $map[$p['allocation_id']]['port']===$p['port']));
    }
}
