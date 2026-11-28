<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
return new class extends Migration {
    public function up(): void {
        Schema::table('pterohub_firewall_nodes', function(Blueprint $t) { $t->string('agent_version',24)->nullable(); $t->text('server_stats')->nullable(); });
        Schema::create('pterohub_firewall_servers', function(Blueprint $t) {
            $t->uuid('server_uuid')->primary(); $t->uuid('node_uuid')->index();
            $t->unsignedBigInteger('owner_id'); $t->boolean('enabled')->default(false);
            $t->longText('policy')->nullable(); $t->timestamps();
        });
    }
    public function down(): void {
        Schema::dropIfExists('pterohub_firewall_servers');
        Schema::table('pterohub_firewall_nodes',fn(Blueprint $t)=>$t->dropColumn(['agent_version','server_stats']));
    }
};
