# Install on each Wings node

Linux with systemd, Docker bridge networking and iptables DOCKER-USER, Python 3 and ipset. Keep existing firewall rules and provider console access. Select the correct node in Admin > Firewall Manager, generate its unique token, and publish reviewed global profiles before activation. At least one global profile is required. Never copy another node's live policy without checking its network.

```sh
apt install -y unzip ipset python3
cd /root
unzip pterohub-firewall-manager-1.2.0.zip
cd pterohub-firewall-manager-1.2.0/agent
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

Polling normally occurs every 30 seconds; cached restoration is enabled at boot. Check real connections from allowed and denied sources and a scheduled reboot. Config: `/etc/pterohub-firewall/config.json` (root-only). To rotate a token, generate a new one in the Panel and update this file privately. For non-eth0 interfaces, review `server_interfaces` in the agent config.

## GeoIP installation and updates (optional)

DB-IP IP to Country Lite, monthly CSV, IPv4 subset, CC BY 4.0: https://db-ip.com/db/download/ip-to-country-lite . Attribution: IP Geolocation by DB-IP (https://db-ip.com). The application includes the required link. The dataset is not included in the release. The updater downloads a fixed monthly HTTPS URL, converts ranges into CIDRs, validates dataset size/coverage, and atomically replaces the local JSON file. If download or parsing fails, the previous file is retained. New sets are prepared before firewall replacement; old unreferenced agent-owned sets are cleaned up afterward.

```sh
python3 /opt/pterohub-firewall/geoip.py
systemctl enable --now pterohub-firewall-geoip.timer
```

Alternatively supply a previously downloaded official compressed CSV: `python3 /opt/pterohub-firewall/geoip.py --file /root/dbip-country-lite-YYYY-MM.csv.gz --month YYYY-MM` (replace placeholders). Timer checks daily and skips an already downloaded current month. If the current monthly file is not available, retry later or specify a previous month. Test `ipset` and the data file before enabling a GeoIP rule.

```sh
ls -lh /etc/pterohub-firewall/geoip.json
systemctl status pterohub-firewall-geoip.timer --no-pager
journalctl -u pterohub-firewall-geoip.service -n 30 --no-pager
```

