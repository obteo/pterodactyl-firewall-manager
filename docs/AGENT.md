# Install on each Wings node

Linux with systemd, Docker bridge networking and iptables DOCKER-USER, Python 3 and ipset. Keep existing firewall rules and provider console access. Select the correct node in Admin > Firewall Manager, generate its unique token, and publish reviewed global profiles before activation. At least one enabled global profile is required. For a clean node, import [the neutral policy](../examples/neutral-policy.json), verify the interface, and publish it. It adds no blocking or accepting rules. The database and legacy examples use documentation-only addresses and must not be deployed unchanged. Never copy another node's live policy without checking its network.

```sh
apt update
apt install -y unzip ipset iptables python3
(umask 077; iptables-save > /root/firewall-before-install.rules)
cd /root
unzip pterodactyl-firewall-manager-main.zip
cd pterodactyl-firewall-manager-main/agent
bash install.sh
python3 /opt/pterohub-firewall/firewall_agent.py check
```

Enter the HTTPS Panel origin, node UUID, and private token. Preparation installs files but does not apply rules; on an existing agent it pauses polling. If legacy rules exist, read [MIGRATION.md](MIGRATION.md) before activation. On a clean node only, after reviewing the printed policy:

```sh
bash install.sh --activate
python3 /opt/pterohub-firewall/firewall_agent.py status
iptables -S DOCKER-USER
systemctl list-timers --all | grep pterohub
journalctl -u pterohub-firewall-poll.service -n 30 --no-pager
```

Polling normally occurs every 30 seconds plus execution time. The agent reports its previously applied revision when requesting the next policy, so the Panel may acknowledge a new revision one poll later; allow roughly 60–70 seconds plus the UI refresh interval. Cached restoration is enabled at boot. Check real connections from allowed and denied sources and a scheduled reboot. Config: `/etc/pterohub-firewall/config.json` (root-only). To rotate a token, generate a new one in the Panel and update this file privately. For non-eth0 interfaces, review `server_interfaces` in the agent config.

## GeoIP installation and updates (optional)

DB-IP IP to Country Lite, monthly CSV, IPv4 subset, CC BY 4.0: https://db-ip.com/db/download/ip-to-country-lite . Attribution: IP Geolocation by DB-IP (https://db-ip.com). The application includes the required link. The dataset is not included in the release. The updater downloads a fixed monthly HTTPS URL, converts ranges into CIDRs, validates dataset size/coverage, and atomically replaces the local JSON file. If download or parsing fails, the previous file is retained. New sets are prepared before firewall replacement; old unreferenced agent-owned sets are cleaned up afterward.

```sh
systemctl start pterohub-firewall-geoip.service
systemctl enable --now pterohub-firewall-geoip.timer
```

Alternatively supply a previously downloaded official compressed CSV: `python3 /opt/pterohub-firewall/geoip.py --file /root/dbip-country-lite-YYYY-MM.csv.gz --month YYYY-MM` (replace placeholders). Timer checks daily and skips an already downloaded current month. If the current monthly file is not available, retry later or specify a previous month. Test `ipset` and the data file before enabling a GeoIP rule.

```sh
ls -lh /etc/pterohub-firewall/geoip.json
systemctl status pterohub-firewall-geoip.timer --no-pager
journalctl -u pterohub-firewall-geoip.service -n 30 --no-pager
```


## Upgrade an already running node agent (1.1.x → 1.2.0)

Install Panel extension 1.3.2 first. Upload the matching full ZIP to the node, then run:

```sh
cd /root
unzip -o pterodactyl-firewall-manager-main.zip
cd pterodactyl-firewall-manager-main/agent
bash install.sh --upgrade
journalctl -u pterohub-firewall-poll.service -n 10 --no-pager
```

The upgrade atomically replaces the entry point after installing its new inventory module. It retains tokens, caches, policies, GeoIP data and running timers. Do not use the preparation or activation installer on an already configured node. The new version and inventory appear after the next poll.
