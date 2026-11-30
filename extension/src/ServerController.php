<?php
namespace PteroHub\Firewall;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\Node;
class ServerController {
    private const TABLE='pterohub_firewall_servers';
    private static function nodeRow(string $uuid) { return DB::table('pterohub_firewall_nodes')->where('node_uuid',$uuid); }
    private static function row(string $uuid) { return DB::table(self::TABLE)->where('server_uuid',$uuid); }
    private static function audit(Request $r,string $uuid,string $action,int $revision): void { DB::table('pterohub_firewall_audit')->insert(['node_uuid'=>$uuid,'user_id'=>$r->user()->id,'action'=>$action,'revision'=>$revision,'created_at'=>now()]); }
    private static function authorized(Request $r,Server $s): bool { return (bool)$r->user()->root_admin || (int)$r->user()->id===(int)$s->owner_id; }
    private static function enabled($row,Server $s,string $node): bool { return $row && (bool)$row->enabled && $row->node_uuid===$node && (int)$row->owner_id===(int)$s->owner_id; }
    public function access(Request $r,Server $server) {
        $node=$server->node->uuid; $n=self::nodeRow($node)->first();
        return ['enabled'=>self::authorized($r,$server)&&self::enabled(self::row($server->uuid)->first(),$server,$node)&&$n && $n->policy && version_compare($n->agent_version??'0','1.1.0','>=')];
    }
    public function show(Request $r,Server $server) {
        abort_unless($this->access($r,$server)['enabled'],403,'Firewall access is not enabled for this server.');
        $node=$server->node->uuid; $n=self::nodeRow($node)->first(); $row=self::row($server->uuid)->first(); $allocations=ServerPolicy::allocations($server);
        // Expose only port/protocol/mode metadata; never expose global source lists or private networks.
        $global=[]; foreach((json_decode($n->policy??'{}',true)['profiles']??[]) as $p) { if(!$p['enabled']) continue; $ports=explode(':',$p['port']); if(!array_filter($allocations,fn($a)=>$a['port']>=(int)$ports[0]&&$a['port']<=(int)end($ports))) continue; $global[]=['name'=>$p['name'],'mode'=>$p['mode'],'protocol'=>$p['protocol'],'from'=>(int)$ports[0],'to'=>(int)end($ports)]; }
        return ['agent_version'=>$n->agent_version,'global_profiles'=>$global,'allocations'=>$allocations,'policy'=>ServerPolicy::current(json_decode($row->policy??'[]',true),$allocations),'revision'=>(int)$n->revision,'applied_revision'=>$n->applied_revision,'last_seen'=>$n->last_seen,'contact_age_seconds'=>$n->last_seen?max(0,now()->timestamp-\Illuminate\Support\Carbon::parse($n->last_seen)->timestamp):null,'activity'=>Server::query()->where('uuid','like',substr($server->uuid,0,8).'%')->count()===1?DB::table('pterohub_firewall_audit')->where('node_uuid',$node)->whereIn('action',['server-save:'.substr($server->uuid,0,8),'grant:'.substr($server->uuid,0,8),'revoke:'.substr($server->uuid,0,8)])->orderByDesc('id')->limit(10)->get(['action','revision','created_at']):[], 'counters'=>(json_decode($n->server_stats??'{}',true)[$server->uuid]??null)];
    }
    public function save(Request $r,Server $server) {
        abort_unless($this->access($r,$server)['enabled'],403,'Firewall access is not enabled.');
        $revision=(int)$r->validate(['revision'=>'required|integer|min:0'])['revision']; $node=$server->node->uuid;
        DB::transaction(function()use($r,$server,$node,$revision){
            $n=self::nodeRow($node)->lockForUpdate()->first(); abort_unless($n && (int)$n->revision===$revision,409,'Policy changed; reload first.');
            $s=Server::query()->where('uuid',$server->uuid)->lockForUpdate()->firstOrFail(); $row=self::row($s->uuid)->lockForUpdate()->first();
            abort_unless(self::authorized($r,$s)&&$s->node->uuid===$node&&self::enabled($row,$s,$node)&&version_compare($n->agent_version??'0','1.1.0','>='),403);
            $p=ServerPolicy::clean($r->input('policy'),ServerPolicy::allocations($s));
            foreach($p as $allocation) abort_if(!empty($allocation['protections'])&&version_compare($n->agent_version??'0','1.2.0','<'),422,'Upgrade agent to 1.2.0 before enabling protections.');
            foreach($p as $allocation) foreach($allocation['protections']??[] as $pr) abort_if((!in_array($pr['type'],['source_rate','global_rate','syn_rate','new_rate'],true)||!$pr['enabled'])&&version_compare($n->agent_version??'0','1.2.1','<'),422,'Upgrade agent to 1.2.1 for advanced protection options.');
            foreach($p as $allocation) abort_if(!$allocation['enabled']&&version_compare($n->agent_version??'0','1.2.2','<'),422,'Upgrade agent to 1.2.2 before pausing an allocation.');
            $other=DB::table(self::TABLE)->where('node_uuid',$node)->where('enabled',true)->where('server_uuid','!=',$s->uuid)->pluck('policy');
            $protectionCount=0; foreach([...$other->all(),json_encode($p,JSON_THROW_ON_ERROR)] as $json) foreach(json_decode($json??'[]',true) as $allocation) $protectionCount+=count($allocation['protections']??[]);
            abort_if($protectionCount>64,422,'Maximum 64 protection rules per node.');
            $geo=0; foreach([...$other->all(),json_encode($p,JSON_THROW_ON_ERROR)] as $json) foreach(json_decode($json??'[]',true) as $allocation) foreach($allocation['rules'] as $rule) if($rule['enabled']&&$rule['source']==='geo') $geo++;
            abort_if($geo>24,422,'Maximum 24 enabled GeoIP rules per node.');
            self::row($s->uuid)->update(['policy'=>json_encode($p,JSON_THROW_ON_ERROR),'updated_at'=>now()]);
            self::nodeRow($node)->update(['revision'=>$n->revision+1,'updated_at'=>now()]); self::audit($r,$node,'server-save:'.substr($s->uuid,0,8),$n->revision+1);
        }); return $this->show($r,$server);
    }
    public function adminServers(string $uuid) {
        $node=Node::query()->where('uuid',$uuid)->firstOrFail(); $rows=DB::table(self::TABLE)->where('node_uuid',$uuid)->get()->keyBy('server_uuid');
        return Server::query()->where('node_id',$node->id)->orderBy('name')->get()->map(fn($s)=>['uuid'=>$s->uuid,'name'=>$s->name,'enabled'=>self::enabled($rows->get($s->uuid),$s,$uuid),'allocations'=>ServerPolicy::allocations($s),'policy'=>self::enabled($rows->get($s->uuid),$s,$uuid)?ServerPolicy::current(json_decode($rows->get($s->uuid)->policy??'[]',true),ServerPolicy::allocations($s)):[]]);
    }
    public function delegate(Request $r,string $uuid,string $serverUuid) {
        $node=Node::query()->where('uuid',$uuid)->firstOrFail(); $enabled=$r->validate(['enabled'=>'required|boolean'])['enabled']; $enabled=(bool)$enabled;
        DB::transaction(function()use($r,$uuid,$node,$serverUuid,$enabled){
            $n=self::nodeRow($uuid)->lockForUpdate()->first(); abort_unless($n&&$n->policy,409,'Publish a global node policy first.');
            if($enabled) abort_unless(version_compare($n->agent_version??'0','1.1.0','>=') && $n->applied_revision!==null,409,'Upgrade the node agent to 1.1.0 and verify its first applied policy.');
            $s=Server::query()->where('uuid',$serverUuid)->where('node_id',$node->id)->lockForUpdate()->firstOrFail();
            $row=self::row($s->uuid)->lockForUpdate()->first();
            if($enabled && !self::enabled($row,$s,$uuid)) abort_if(DB::table(self::TABLE)->where('node_uuid',$uuid)->where('enabled',true)->count()>=16,422,'Maximum 16 delegated servers per node.');
            // Every new grant or revocation clears old policy to avoid accidentally restoring it after ownership changes.
            if(self::enabled($row,$s,$uuid)===$enabled) return;
            DB::table(self::TABLE)->updateOrInsert(['server_uuid'=>$s->uuid],['node_uuid'=>$uuid,'owner_id'=>$s->owner_id,'enabled'=>$enabled,'policy'=>null,'updated_at'=>now(),'created_at'=>now()]);
            self::nodeRow($uuid)->update(['revision'=>$n->revision+1,'updated_at'=>now()]); self::audit($r,$uuid,($enabled?'grant:':'revoke:').substr($s->uuid,0,8),$n->revision+1);
        }); return $this->adminServers($uuid);
    }
    public static function nodePolicies(Node $node): array {
        $rows=DB::table(self::TABLE)->where('node_uuid',$node->uuid)->where('enabled',true)->whereNotNull('policy')->get();
        if($rows->isEmpty()) return [];
        $servers=Server::query()->where('node_id',$node->id)->whereIn('uuid',$rows->pluck('server_uuid'))->get()->keyBy('uuid'); $out=[];
        foreach($rows as $row){ $s=$servers->get($row->server_uuid); if(!$s||!self::enabled($row,$s,$node->uuid)) continue;
            $policy=ServerPolicy::current(json_decode($row->policy,true,512,JSON_THROW_ON_ERROR),ServerPolicy::allocations($s));
            if($policy) $out[]=['server_uuid'=>$s->uuid,'allocations'=>$policy];
        }
        usort($out,fn($a,$b)=>strcmp($a['server_uuid'],$b['server_uuid'])); return $out;
    }
}
