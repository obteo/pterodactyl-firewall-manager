<?php
namespace PteroHub\Firewall;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Pterodactyl\Models\Node;
class Controller {
    private const TABLE='pterohub_firewall_nodes';
    private function node(string $uuid): Node { return Node::query()->where('uuid',$uuid)->firstOrFail(); }
    private function row(string $uuid) { return DB::table(self::TABLE)->where('node_uuid',$uuid); }
    private function ensure(string $uuid): void { DB::table(self::TABLE)->insertOrIgnore(['node_uuid'=>$uuid,'created_at'=>now(),'updated_at'=>now()]); }
    private function audit(Request $r,string $uuid,string $action,int $revision): void { DB::table('pterohub_firewall_audit')->insert(['node_uuid'=>$uuid,'user_id'=>$r->user()->id,'action'=>$action,'revision'=>$revision,'created_at'=>now()]); }
    public function nodes() { return Node::query()->orderBy('name')->get(['uuid','name','fqdn']); }
    public function show(string $uuid) {
        $this->node($uuid); $row=$this->row($uuid)->first();
        return ['policy'=>$row?->policy?json_decode($row->policy,true):null,'revision'=>(int)($row?->revision??0),'applied_revision'=>$row?->applied_revision,'last_seen'=>$row?->last_seen,'contact_age_seconds'=>$row?->last_seen?max(0,now()->timestamp-\Illuminate\Support\Carbon::parse($row->last_seen)->timestamp):null,'status'=>$row?->agent_status,'agent_version'=>$row?->agent_version,'enrolled'=>!empty($row?->token_hash),'can_rollback'=>!empty($row?->previous_policy),'docker_inventory'=>DockerInventory::parse($row?->docker_inventory), 'audit'=>DB::table('pterohub_firewall_audit')->where('node_uuid',$uuid)->orderByDesc('id')->limit(10)->get()];
    }
    public function save(Request $r,string $uuid) {
        $this->node($uuid); $input=$r->input('policy'); $p=Policy::clean($input); $rev=$r->validate(['revision'=>'required|integer|min:0'])['revision'];
        $this->ensure($uuid);
        DB::transaction(function()use($r,$uuid,$p,$rev,$input){$old=$this->row($uuid)->lockForUpdate()->first(); abort_if((int)$old->revision!==(int)$rev,409,'Policy changed; reload first.');
            foreach($p['profiles'] as $i=>$profile) if(($input['profiles'][$i]['auto_destination']??false)===true){
                $fresh=$old->last_seen && max(0,now()->timestamp-\Illuminate\Support\Carbon::parse($old->last_seen)->timestamp)<=120;
                $matches=$fresh?DockerInventory::matchingCidrs(DockerInventory::parse($old->docker_inventory),$profile):[];
                abort_unless(count($matches)===1 && $matches[0]===$profile['destination'],422,'Automatic network detection is unavailable, ambiguous or changed. Review the destination and try again.');
            }
             $this->row($uuid)->update(['policy'=>json_encode($p,JSON_THROW_ON_ERROR),'previous_policy'=>$old->policy,'revision'=>$old->revision+1,'updated_at'=>now()]);$this->audit($r,$uuid,'save',$old->revision+1);});
        return $this->show($uuid);
    }
    public function rollback(Request $r,string $uuid) {
        $this->node($uuid); DB::transaction(function()use($r,$uuid){$old=$this->row($uuid)->lockForUpdate()->first();abort_unless($old && $old->previous_policy,409,'No previous policy.');$this->row($uuid)->update(['policy'=>$old->previous_policy,'previous_policy'=>$old->policy,'revision'=>$old->revision+1,'updated_at'=>now()]);$this->audit($r,$uuid,'rollback',$old->revision+1);});return $this->show($uuid);
    }
    public function enroll(Request $r,string $uuid) {
        $this->node($uuid);$this->ensure($uuid);$token=bin2hex(random_bytes(32));
        DB::transaction(function()use($r,$uuid,$token){$old=$this->row($uuid)->lockForUpdate()->first();$this->row($uuid)->update(['token_hash'=>hash('sha256',$token),'last_seen'=>null,'agent_status'=>null,'applied_revision'=>null,'agent_version'=>null,'server_stats'=>null,'docker_inventory'=>null,'updated_at'=>now()]);$this->audit($r,$uuid,'rotate-token',$old->revision);});
        return response()->json(['token'=>$token])->header('Cache-Control','no-store');
    }
    public function poll(Request $r,string $uuid) {
        $node=$this->node($uuid);$token=$r->bearerToken();
        return DB::transaction(function()use($r,$uuid,$node,$token){
        $row=$this->row($uuid)->lockForUpdate()->first();
        abort_unless($row && $row->token_hash && is_string($token) && preg_match('/^[a-f0-9]{64}$/D',$token) && hash_equals($row->token_hash,hash('sha256',$token)),401);
        $version=$r->header('X-Firewall-Version','1.0.0'); if(!preg_match('/^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/D',$version)) $version='1.0.0';
        $servers=ServerController::nodePolicies($node);
        $advanced=false; foreach($servers as $s) foreach($s['allocations'] as $a) if(!empty($a['protections'])) $advanced=true;
        $modern=false; foreach($servers as $s) foreach($s['allocations'] as $a) foreach($a['protections']??[] as $p) if(!in_array($p['type'],['source_rate','global_rate','syn_rate','new_rate'],true)||($p['enabled']??true)===false) $modern=true;
        $paused=false; foreach($servers as $s) foreach($s['allocations'] as $a) if(($a['enabled']??true)===false) $paused=true;
        $minimum=$paused?'1.2.2':($modern?'1.2.1':($advanced?'1.2.0':'1.1.0')); $compatible=version_compare($version,$minimum,'>=');
        $stats=[]; $rawStats=$r->header('X-Firewall-Server-Stats','{}');
        if(is_string($rawStats)&&strlen($rawStats)<=4096){$parsed=json_decode($rawStats,true); if(is_array($parsed)&&count($parsed)<=16) foreach($parsed as $id=>$rowStats) if(is_string($id)&&preg_match('/^[a-fA-F0-9-]{36}$/D',$id)&&is_array($rowStats)&&is_int($rowStats['allow']??null)&&is_int($rowStats['deny']??null)&&$rowStats['allow']>=0&&$rowStats['deny']>=0) $stats[$id]=['allow'=>$rowStats['allow'],'deny'=>$rowStats['deny'],'monitor'=>is_int($rowStats['monitor']??null)&&$rowStats['monitor']>=0?$rowStats['monitor']:null];}
        foreach($stats as $id=>&$entry){ $details=$parsed[$id]['protections']??null; if(is_array($details)&&count($details)<=128){ $entry['protections']=[]; foreach($details as $key=>$value) if(is_string($key)&&preg_match('/^[0-9]{1,10}:(tcp|udp):(source_rate|global_rate|syn_rate|new_rate|connection_limit|ttl|size):(monitor|deny)$/D',$key)&&is_int($value)&&$value>=0) $entry['protections'][$key]=$value; }} unset($entry);
        $inventory=DockerInventory::parse($r->header('X-Firewall-Docker-Inventory'));
        $rev=$r->header('X-Firewall-Applied','');$status=$r->header('X-Firewall-Status','');
        $this->row($uuid)->where('token_hash',$row->token_hash)->update(['last_seen'=>now(),'agent_version'=>$version,'docker_inventory'=>$inventory?json_encode($inventory,JSON_THROW_ON_ERROR):null,'server_stats'=>json_encode($stats,JSON_THROW_ON_ERROR),'applied_revision'=>(!$servers||$compatible)&&ctype_digit($rev)&&strlen($rev)<19?(int)$rev:null,'agent_status'=>substr(preg_replace('/[^\x20-\x7e]/','',$status),0,1000)]);
        if($servers&&!$compatible) return response()->json(['message'=>'Node agent must be upgraded to '.$minimum.'.'],409)->header('Cache-Control','no-store');
        $policy=$row->policy?json_decode($row->policy,true):null;
        if($policy!==null && $compatible) $policy['servers']=$servers;
        return response()->json(['revision'=>(int)$row->revision,'policy'=>$policy])->header('Cache-Control','no-store');
        });
    }
}
