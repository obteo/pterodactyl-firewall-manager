<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
return new class extends Migration {
    public function up(): void {
        Schema::table('pterohub_firewall_nodes', fn(Blueprint $t) => $t->text('docker_inventory')->nullable());
    }
    public function down(): void {
        Schema::table('pterohub_firewall_nodes', fn(Blueprint $t) => $t->dropColumn('docker_inventory'));
    }
};
