# Panel installation / upgrade

Requires the native extension SDK >=2.0.0-beta.6 <3.0 and PHP >=8.3. Tested baseline: Pterodactyl 2.0 beta with the supplied SDK. Back up the database and current extension; retain provider console access. Only install on the central Panel, not on every Wings node.

```sh
cd /var/www/pterodactyl
(umask 077; mariadb-dump --single-transaction panel > /root/panel-before-firewall.sql)
umask 022
php artisan p:extension:install /root/firewall-manager-1.2.0.pteroext --enable --replace
sudo -u www-data php artisan optimize:clear
systemctl restart php8.4-fpm
systemctl restart pteroq
sudo -u www-data php artisan p:extension:list
sudo -u www-data php artisan route:list --path=extensions/firewall-manager
```

Adjust database name, web-service user and PHP-FPM unit to your installation. Confirm the extension appears as the web user, the Panel returns HTTP 200 and both screens load. Hard refresh the browser. Version 1.2.0 uses the unchanged 1.1.0 node agent; do not reinstall a working agent for this UI-only upgrade. Existing policy and database migrations are unchanged. If needed, reinstall the previous extension package with `--enable --replace` and clear caches; do not uninstall or delete policy tables as a rollback.
