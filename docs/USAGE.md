# Managing firewall policies

Global profiles match incoming interface, translated destination IPv4/CIDR, protocol and destination port or range. Profiles are evaluated in order. Allowlist accepts matching sources and drops the remaining matched traffic; blocklist drops matching sources and lets remaining traffic continue; drop rejects all traffic matching that profile. A global ACCEPT is terminal, so avoid delegating protected database allocations. Established connections can be accepted before allowlist evaluation. Save and publish to increment the desired revision. Compare it with the applied revision and last contact; matching revisions alone are not proof of traffic delivery or fresh connectivity.

## Enable per-server firewall

Only after legacy takeover and successful agent checks, enable a disposable game server in Admin > Firewall Manager > Server firewall access. Open its Firewall page, select an allocation, keep both default policies Allow initially and add a single test deny for a controlled external IPv4. Publish; wait for agent status, then test matching and nonmatching traffic. Verify other servers and the global database allowlist remain unaffected. Then try a country rule, after GeoIP data has been installed. Do not delegate your MariaDB container. A user's policy cannot remove global protections. If access is revoked, wait for the applied revision and verify no stale rules remain before changing allocations. Global rollback only restores the previous global profile, not server policies.


Server rules use ascending numerical priority, per allocation, with TCP/UDP/both, IP/CIDR or country or any source. Default policies apply after rules. Server allow returns to Docker processing, not unconditional ACCEPT. Unmapped countries do not match GeoIP rules. To remove a rule, remove it in the editor and publish, then verify the applied revision and `ipset list -name`.

## Live status and rule summaries

The UI polls status every five seconds without replacing the editor. If a revision changes elsewhere, reload explicitly before publishing. The node agent reports its previously applied revision during its next request, so acknowledgement may lag application by one polling interval. The offline indicator means no contact for more than 120 seconds; a failed UI request is shown separately. Admins can expand published server rules; server owners see only global profile names, modes, protocols and matching ports, not global IP source lists or internal networks. A port match does not establish actual applicability.

## Destination network detection

Agent 1.1.1 reads actual Docker IPv4 bridge subnets and the Docker IPv4 NAT DNAT rules on each poll. The administrator-only editor can automatically match a profile's protocol and translated destination port/range to a unique subnet. New profiles default to Automatic, rather than a hard-coded subnet. If multiple networks match, no published container matches, inventory is unavailable, or data is stale (over 120 seconds), select a detected subnet or specify the CIDR manually. A mismatch between a manual CIDR and observed destinations prompts for confirmation. The server independently rechecks automatic selection at publication. The selected CIDR is then stored as a fixed global policy; network inventory never silently modifies existing published protection. If a global service changes networks or ports, review and republish its profile. For a specific game server, allocation-level rules already track Docker-confirmed endpoints at polling. The translated port may differ from the public port.

The Recent changes section is collapsed by default and shows at most ten events. Full audit entries are retained in the database; no automatic deletion is performed.
