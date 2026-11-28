# Panel installation / upgrade

Requires the native extension SDK >=2.0.0-beta.6 <3.0 and PHP >=8.3. Tested baseline: Pterodactyl 2.0 beta with the supplied SDK. Back up the database and current extension; retain provider console access. Only install on the central Panel, not on every Wings node.

```sh
cd /var/www/pterodactyl
(umask 077; mariadb-dump --single-transaction panel > /root/panel-before-firewall.sql)
umask 022
php artisan p:extension:install /root/pterodactyl-firewall-1.2.5.pteroext --enable --replace
sudo -u www-data php artisan optimize:clear
systemctl restart php8.4-fpm
systemctl restart pteroq
sudo -u www-data php artisan p:extension:list
sudo -u www-data php artisan route:list --path=extensions/firewall-manager
```

Adjust database name, web-service user and PHP-FPM unit to your installation. Confirm the extension appears as the web user, the Panel returns HTTP 200 and both screens load. Hard refresh the browser. Version 1.2.5 accepts existing 1.1.0 agents. Upgrades from releases earlier than 1.2.3 install a nullable inventory column; existing rules and credentials are preserved. Upgrade each node agent to 1.1.1 for discovery using the dedicated in-place procedure in AGENT.md. If needed, reinstall the previous extension package with `--enable --replace` and clear caches; do not uninstall or delete policy tables as a rollback.
