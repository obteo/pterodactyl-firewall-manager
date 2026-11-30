#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo 'Run as root'; exit 1; }
command -v python3 >/dev/null
command -v ipset >/dev/null || { echo 'Install ipset first (apt install ipset).'; exit 1; }
command -v docker >/dev/null
# Upgrade a running agent without resetting config, touching policy, or stopping timers.
if [[ ${1:-} == '--upgrade' ]]; then
    [[ $# -eq 1 ]] || { echo 'Usage: install.sh --upgrade'; exit 1; }
    [[ -f /etc/pterohub-firewall/config.json && -f /opt/pterohub-firewall/firewall_agent.py ]] || { echo 'Existing agent not found; use the initial installation procedure.'; exit 1; }
    systemctl is-active --quiet pterohub-firewall-poll.timer || { echo 'Polling timer is not active; review the installation before upgrading.'; exit 1; }
    python3 -c 'from pathlib import Path; [compile(Path(p).read_text(), p, "exec") for p in ("network_inventory.py", "server_rules.py", "firewall_agent.py")]'
    # New module first, then atomic replacement of the entry point.
    for file in network_inventory.py server_rules.py firewall_agent.py; do
        install -m 755 "$file" "/opt/pterohub-firewall/$file.new"
        mv -f "/opt/pterohub-firewall/$file.new" "/opt/pterohub-firewall/$file"
    done
    echo 'Agent 1.2.2 upgraded. Existing credentials, cached policy, rules and timers retained. Inventory is reported at the next poll.'
    exit 0
fi
# Prepare only: the initial install must not apply any firewall rules.
[[ ${1:-} == '' || ${1:-} == '--activate' ]] || { echo 'Usage: install.sh [--activate [legacy.json] | --upgrade]'; exit 1; }
if [[ -f /etc/systemd/system/pterohub-firewall-poll.timer ]]; then
    systemctl stop pterohub-firewall-poll.timer pterohub-firewall-poll.service
fi
iptables -w 10 -S DOCKER-USER >/dev/null
install -d -m 700 /etc/pterohub-firewall
install -d -m 755 /opt/pterohub-firewall
install -m 755 firewall_agent.py geoip.py server_rules.py network_inventory.py /opt/pterohub-firewall/
install -m 644 pterohub-firewall-{restore.service,poll.service,poll.timer,geoip.service,geoip.timer} /etc/systemd/system/
python3 - <<'PY'
import json,getpass,os,re
from urllib.parse import urlsplit
p='/etc/pterohub-firewall/config.json'
if os.path.exists(p):
    print('Existing credentials retained. Edit config.json locally to rotate them.')
else:
    url=(print('Panel HTTPS URL: ',end='',flush=True) or open('/dev/tty').readline()).strip().rstrip('/')
    u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.path or u.query or u.fragment: raise SystemExit('Invalid URL')
    uuid=(print('Node UUID: ',end='',flush=True) or open('/dev/tty').readline()).strip(); token=getpass.getpass('Agent token: ').strip()
    if not re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',uuid) or not re.fullmatch(r'[a-f0-9]{64}',token): raise SystemExit('Invalid credentials')
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f: json.dump({'panel_url':url,'node_uuid':uuid,'token':token},f,indent=2)
PY
systemctl daemon-reload
if [[ ${1:-} == '--activate' ]]; then
    CHECK=(/usr/bin/python3 /opt/pterohub-firewall/firewall_agent.py check)
    if [[ -n ${2:-} ]]; then CHECK+=(--legacy-file "$2"); fi
    "${CHECK[@]}"
    echo 'Applying published policy. Existing firewall is not removed.'
    POLL=(/usr/bin/python3 /opt/pterohub-firewall/firewall_agent.py poll)
    if [[ -n ${2:-} ]]; then POLL+=(--legacy-file "$2"); fi
    "${POLL[@]}"
    systemctl enable --now pterohub-firewall-restore.service pterohub-firewall-poll.timer
else
    echo 'Prepared only; existing firewall rules unchanged. Run the check command in README, then run bash install.sh --activate [legacy.json] after review.'
fi
