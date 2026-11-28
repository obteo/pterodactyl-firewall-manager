# Pterodactyl 2.0 Firewall Manager

**Version 1.2.0 · Pterodactyl 2.0 native extension · MIT**

Centralized IPv4 Docker forwarding firewall management for Pterodactyl Wings. Install the extension once on the Panel, then enroll an agent on each node. Manage node-wide protection and optionally delegate allocation-level policies to server owners.

## Architecture

```mermaid
flowchart TD
  P[Central Pterodactyl Panel] --> A[Node agent A]
  P --> B[Node agent B]
  A --> C[Docker forwarding / iptables / ipset]
  B --> D[Docker forwarding / iptables / ipset]
```

Agents pull policy over HTTPS; the arrows represent policy delivery, not inbound connections to agents. No Panel core edits and no root PHP process.

## Features and scope

- Root administrator: node profiles, ordered IPv4 allowlist/blocklist/drop, TCP/UDP/both, translated destination subnet/port, JSON import/export, agent enrollment, global rollback, audit log and aggregate counters.
- Root administrator explicitly grants or revokes server firewall access per server. Server owners and root admins only; subusers excluded. Granting access does not publish rules. Revocation clears the saved server policy. Server screens appear after access is granted and agent 1.1 is reported.
- Server: IP/CIDR, any source or countries, searchable country picker, numerical priority, edit/delete, description, enable flag, separate default allow/deny for TCP and UDP per allocation. First match wins. Counters are packets matched by server policy only, not final network delivery. Counter reset on rule replacement is expected.
- Agent checks server UUID, real Docker published ports, original public destination and translated container IP/port, direction ORIGINAL and DNAT. Public interface defaults to eth0; configure `server_interfaces` in root-only `/etc/pterohub-firewall/config.json` if needed. No user-controlled interface or destination address; server owner submits allocation IDs, which the Panel resolves. Allocation identity and ownership checked again at polling. Global rules run first. A global ACCEPT is terminal (as in 1.0.0 and legacy script); do not delegate protected database services. Server Allow returns to DOCKER-USER; it never bypasses downstream firewall decisions. Server deny drops matching packets.
- IPv4, Docker bridge forwarding, iptables with DOCKER-USER, ipset, systemd. No host INPUT/OUTPUT, IPv6, host networking, upstream DDoS mitigation, or non-Docker DNAT support. Port reassignment and container starts/stops are discovered on polling (normally 30s plus execution time). **Do not reassign allocations, transfer or delete delegated servers until you revoke access, confirm that the new policy is applied, and verify the rules on the node.** Polling introduces a temporary gap for new bindings and stale rules during reassignment; not suitable as a tenant security boundary by itself. Offline cache preserves prior policies; operator must reconcile before reallocating. For a strict multi-tenant deployment, add event-driven lifecycle integration and test race scenarios before granting public client access.
- Limits: 16 delegated servers/node, 16 allocation policies/server, 32 entries/allocation, 96 expanded source rules and 4 enabled GeoIP rules/server, 24 enabled GeoIP rules/node, plus agent kernel rule and set limits. Stopped/unpublished allocations have no compiled rules and are reported as inactive. GeoIP preparation failure blocks only the affected matched allocation/protocol and reports degraded state; never deploy such a policy without checking data. On restore errors, the agent prioritizes restoring global node protection; delegated rules may be unavailable. GeoIP is approximate and does not reliably identify VPN users.
- Agent pulls over HTTPS using per-node tokens (hashed in Panel DB). No inbound agent port, no arbitrary shell commands from the Panel, no root privileges for PHP. Node agent retains cached policy on connectivity failure. Keep the provider console and old firewall available.

## Documentation

- [Panel installation and upgrade](docs/INSTALL.md)
- [Node agent and GeoIP setup](docs/AGENT.md)
- [Legacy migration and rollback](docs/MIGRATION.md)
- [Admin and server usage](docs/USAGE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Security and limitations](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)

## Build and tests

`python3 build.py` packages the extension from `extension/`. The agent reports version 1.1.0 by design. Run `cd agent && python3 -m unittest discover -v` and `php tests/server_policy.php` from the repository root (or return there after Python tests). The SDK is supplied by the Panel at runtime. No node modules or PHP vendor tree are bundled.

The 1.1.x baseline was exercised on a live node for global policy synchronization, delegated country-rule generation and removal. Version 1.2.0 is a UI/documentation update; browser rendering and live upgrade of this exact release remain to be tested. Real denied geographic traffic, strict tenant isolation, reboot persistence and all supported Panel versions have not been independently certified. Treat as a preview and stage before production.

## License and attribution

MIT (see LICENSE). GeoIP dataset is not bundled. IP Geolocation by [DB-IP](https://db-ip.com), Country Lite data licensed CC BY 4.0. Not an official Pterodactyl project.
