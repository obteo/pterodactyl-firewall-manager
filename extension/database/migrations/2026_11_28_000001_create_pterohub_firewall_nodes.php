<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
return new class extends Migration {
    public function up(): void {
        Schema::create('pterohub_firewall_nodes', function(Blueprint $t) {
            $t->uuid('node_uuid')->primary(); $t->string('token_hash',64)->nullable();
            $t->longText('policy')->nullable(); $t->longText('previous_policy')->nullable();
            $t->unsignedBigInteger('revision')->default(0); $t->unsignedBigInteger('applied_revision')->nullable();
            $t->text('agent_status')->nullable(); $t->timestamp('last_seen')->nullable(); $t->timestamps();
        });
        Schema::create('pterohub_firewall_audit', function(Blueprint $t) {
            $t->bigIncrements('id'); $t->uuid('node_uuid')->index(); $t->unsignedBigInteger('user_id');
            $t->string('action',32); $t->unsignedBigInteger('revision'); $t->timestamp('created_at');
        });
    }
    public function down(): void { Schema::dropIfExists('pterohub_firewall_audit'); Schema::dropIfExists('pterohub_firewall_nodes'); }
};
