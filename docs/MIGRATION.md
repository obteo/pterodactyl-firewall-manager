# Migrate a legacy firewall safely

Inventory `iptables-save`, `iptables -S DOCKER-USER`, `docker network inspect` and actual container IPs using `docker inspect`. Back up legacy scripts and service files. Verify destination subnets, interface, port and source lists, including old and new addresses during IP transitions. Never assume that the Docker network name reflects the actual container network.

The built-in legacy descriptor path is **specific** to three legacy jumps (UDP DROP, MARIADB-FILTER, COD4-FILTER) and those two chains. It is not a generic importer. A descriptor contains `policy` (the same global profiles), `jumps` (exact `iptables -S DOCKER-USER` lines), and `chains` (mapping both chain names to their exact rule lines, without `-N`). Build and review locally; do not publish live exports. See the fictional example in `examples/legacy.json`. For any other layout, plan a separate reviewed migration; never flush DOCKER-USER wholesale.

```sh
python3 /opt/pterohub-firewall/firewall_agent.py check --legacy-file /root/legacy.json
bash install.sh --activate /root/legacy.json
```

Keep old rules in place during validation. No policy changes or delegation while both firewalls coexist. Verify matching rules, new remote allowed and denied connections, and game traffic. Stop/disable the legacy service only when its restart/stop behavior has been reviewed. The exact takeover command removes the reviewed jumps and retains unrelated rules:

```sh
(umask 077; iptables-save > /root/firewall-before-takeover.rules)
python3 /opt/pterohub-firewall/firewall_agent.py takeover --legacy-file /root/legacy.json
```

Disable the old service after successful takeover, verify kernel rules and test again. Retain the backup and schedule a reboot test. For rollback, stop new polling and restore services, restore the reviewed old protections first, verify them, then run `python3 /opt/pterohub-firewall/firewall_agent.py detach`. Do not detach before protection is restored. Removing the Panel extension alone does not remove kernel rules.
