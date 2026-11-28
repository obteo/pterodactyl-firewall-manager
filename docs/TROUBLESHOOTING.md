# Troubleshooting

| Symptom | Check |
|---|---|
| Panel HTTP 500 after install | Ensure shell umask 022 for installation. Inspect Laravel logs and cache/extension permissions; never use chmod 777. |
| Extension absent as web user | `namei -l` on extension and public asset paths; compare with working extensions. Directories need traversal and files need read access. |
| No published policy | Publish at least one valid global profile for the enrolled node. |
| Desired revision differs | Check poll timer, HTTPS connectivity, node UUID and token; use `systemctl start pterohub-firewall-poll.service` after reviewing changes. |
| MariaDB access denied (1045) | Server replied; check credentials/grants. It does not prove remote whitelist enforcement. |
| No ipset | Expected if no enabled GeoIP rules. Check data and agent logs otherwise. |
| Global rule never matches | Check actual container subnet, interface, port and counter. |
| Stopped container / inactive allocation | Check Docker published port and container state. Polling is asynchronous. |
| GeoIP update inactive (dead) | Normal for successful oneshot service; check journal and timer. |

Useful commands: `iptables -S PTEROHUB-FIREWALL`, `ipset list -t`, `journalctl -u pterohub-firewall-poll.service -n 50 --no-pager`, `python3 /opt/pterohub-firewall/firewall_agent.py status`. Never publish credentials or unredacted diagnostic exports.
