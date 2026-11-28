# Managing firewall policies

Global profiles match incoming interface, translated destination IPv4/CIDR, protocol and destination port or range. Profiles are evaluated in order. Allowlist accepts matching sources and drops the remaining matched traffic; blocklist drops matching sources and lets remaining traffic continue; drop rejects all traffic matching that profile. A global ACCEPT is terminal, so avoid delegating protected database allocations. Established connections can be accepted before allowlist evaluation. Save and publish to increment the desired revision. Compare it with the applied revision and last contact; matching revisions alone are not proof of traffic delivery or fresh connectivity.

## Enable per-server firewall

Only after legacy takeover and successful agent checks, enable a disposable game server in Admin > Firewall Manager > Server firewall access. Open its Firewall page, select an allocation, keep both default policies Allow initially and add a single test deny for a controlled external IPv4. Publish; wait for agent status, then test matching and nonmatching traffic. Verify other servers and the global database allowlist remain unaffected. Then try a country rule, after GeoIP data has been installed. Do not delegate your MariaDB container. A user's policy cannot remove global protections. If access is revoked, wait for the applied revision and verify no stale rules remain before changing allocations. Global rollback only restores the previous global profile, not server policies.


Server rules use ascending numerical priority, per allocation, with TCP/UDP/both, IP/CIDR or country or any source. Default policies apply after rules. Server allow returns to Docker processing, not unconditional ACCEPT. Unmapped countries do not match GeoIP rules. To remove a rule, remove it in the editor and publish, then verify the applied revision and `ipset list -name`.
