<?php
namespace PteroHub\Firewall;
use Pterodactyl\Extensions\ExtensionProvider;
class Provider extends ExtensionProvider {
    public function boot(): void {
        $this->registerAdminApiRoutes($this->extensionPath('routes','admin.php'));
        $this->registerServerApiRoutes($this->extensionPath('routes','server.php'));
        $this->registerWebRoutes($this->extensionPath('routes','agent.php'));
    }
}
