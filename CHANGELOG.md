## 1.3.2 preview

- Responsive aggregate statistic cards and per-protection counters with bounded telemetry.
- Allocation pause/resume retaining settings, requiring agent 1.2.2.
- Generic monitor-only game preset groups; existing protections preserved.
- No database migration. Protocol-specific filtering and advanced stateful tracking remain deferred.

# 1.3.1 preview

- Add TCP connection limit, minimum TTL and packet size filters; optional enable toggle, server monitor totals, activity tab, compact protection controls and generic UDP monitor baseline. Agent 1.2.1 required for new types.

## 1.3.0 preview
- Experimental per-allocation source/global packet and TCP SYN/NEW rate limits, monitor or enforce. Agent 1.2.0.
- Existing policies remain unchanged.

# Changelog

## 1.2.6
- Fix narrow-screen server access rows: keep server names and addresses above wrapping action buttons.
- Preserve desktop layout and all firewall behavior.

## 1.2.5
- Align global profile controls in a responsive two-column grid; place destination network on its own full-width row.
- Preserve and display saved CIDRs when inventory is unavailable, including older agents.
- Show manual CIDR, sources and established-connection controls only when relevant; retain underlying draft values.
- Move profile actions to a compact footer with an outlined delete control.
- No backend, database or agent changes.

## 1.2.4
- Fix an extra closing parenthesis in the admin audit-history renderer that prevented the entire native JavaScript module from loading.
- Validate the complete ES module before packaging, not only isolated helper functions.
- No agent, policy, or database changes.

## 1.2.3
- Restore Firewall Manager as the Panel extension/menu/title; public project remains Pterodactyl Firewall.
- Collapse recent activity by default, display the latest ten events, preserve stored audit history.
- Agent 1.1.1 reports read-only Docker bridge and actual translated port inventory.
- Automatic destination selection for new global profiles, network picker, mismatch warning and server-side freshness/uniqueness check. Published global CIDRs remain fixed.
- Add nullable node inventory column and safe in-place agent upgrade command. Existing rules, tokens and agent 1.1.0 compatibility retained.

## 1.2.2
- Use native PageContentBlock for administrative gutters, page spacing, title and footer.
- Constrain responsive grids, compact cards, badges and wrapping actions on narrow screens in both views.
- No backend, agent or migration changes.

## 1.2.1
- Public name changed to Pterodactyl Firewall (unofficial extension); internal identifiers remain compatible.
- Automatic status refresh every five seconds without replacing drafts; stale revisions require explicit reload.
- Compact status badges and offline indicator after 120 seconds.
- Read-only administrator view of published server rules and port-matched global profile summaries for server owners.
- Neutral initial policy and clarified node installation/acknowledgement timing.
- No agent or migration changes.

## 1.2.0
- Native SDK cards, headings, buttons, form controls, status badges and alerts in admin and server views.
- Responsive editor grids and consistent action colors.
- Public installation, agent, migration, usage, troubleshooting and security guides.
- Backend, migrations and agent remain compatible with 1.1.0.

## 1.1.1
- Native ServerContentBlock layout, title and footer.

## 1.1.0
- Delegated allocation policies, GeoIP sets and cleanup, priority rules and node polling.
