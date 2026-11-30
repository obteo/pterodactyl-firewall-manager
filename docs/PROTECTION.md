# Experimental protection (1.3.0 preview)

Agent 1.2.0 is required. Upgrade the Panel first, then each agent using `bash install.sh --upgrade`. Existing policies remain unchanged. No protection is enabled automatically.

Open a delegated server Firewall, select an allocation, then Protection. Add source packet rate, global packet rate, TCP SYN rate or new TCP packet rate. Each uses a bounded hashlimit table; monitor counts excess packets without a verdict. Enforce drops excess packets. The new TCP rate counts packets in conntrack NEW state, not unique connection attempts. Source limits share a bucket among clients using the same public IP. Global admin ACCEPT rules may bypass these delegated protections.

Use Monitor first, inspect `iptables -L PTEROHUB-FIREWALL -nvx --line-numbers` on the node, and only enforce after testing legitimate clients. No game-specific protocol validation, fragmentation, TTL, packet size, concurrent connection limit, per-protection UI counters or activity tab in this preview. Kernel module availability and live traffic must be tested. Do not downgrade agents while protections are configured. Local filtering cannot mitigate uplink saturation.

## 1.3.1 preview (agent 1.2.1)

Additional optional filters: TCP concurrent connection threshold per source (SYN packets), minimum IPv4 TTL, and IPv4 packet length outside an inclusive range. All new entries default to monitor. `enabled: false` retains the configuration but compiles no protection rule. Old entries without this field remain enabled. New types and disabled entries require agent 1.2.1. Maximum six entries per allocation still applies. The generic UDP baseline is not a game-specific filter; test with real traffic before enforcement. TTL is measured at the forwarding hook, and length is the IP packet length, not UDP payload length. TCP connlimit is conntrack-dependent and is not an exact application session count.

The Activity tab shows the last ten server policy changes (not network events); monitor counters aggregate rule matches per server and can count a packet more than once. Dropped counters include ordinary server deny rules. Counters reset on rule replacement. Actual kernel support and load behavior must be tested on a staging node. Stateful INVALID and fragment filtering are deferred: DNAT/conntrack may reassemble fragments or lack the original tuple, so these cannot safely be implemented by the existing allocation-scoped hook. Game-specific packet checks and individual protection counters are also deferred.

## 1.3.2 preview (agent 1.2.2)

The allocation firewall toggle preserves the saved rules and protections but skips delegated filtering for that allocation when paused. Publish to apply; global profiles are unaffected. Re-enable and publish to restore. Older agents cannot receive paused policies. Do not downgrade while a paused policy exists.

Per-protection counters identify the allocation, protocol, type and action. Counts reset when rules are replaced, are sampled at polling, and are not unique packets across monitor rules. If the bounded 4096-byte telemetry header cannot hold details, the agent sends aggregate totals only. Missing detail is not zero. Draft edits are not counted as applied.

Game preset groups add generic source and global packet rate monitors (1000/2000 and 10000/20000 pps/burst), without replacing existing entries. They are transport baselines, not validated protocol filters. Stateful INVALID filtering, fragments and protocol signatures remain deferred for safety. Test on a staging node before enforcement.
