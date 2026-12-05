# QIMEN — HY2 Android mirror rewrite (deployment preview)

This branch replaces the legacy multi-protocol source tree in an isolated PR. main and old PRs remain untouched.

## Design
- Android ARM64 app with three draggable areas: My Nodes, Relay Nodes, Exit Node. One selected exit; up to 16 relay nodes. Node settings: ID, IP/domain, main UDP port, port-hop range, auth, TLS SNI, trusted CA certificate.
- Client mirrors upload frames to every configured relay over independent Hysteria2 connections. All relays forward the same logical session to the client-selected fixed exit using Hysteria2. The exit dials the target TCP endpoint once per session ID, accepts the first copy of each sequence number and reorders frames. Downstream is carried over the first established path only; it is deliberately not mirrored because upload is the low-volume direction.
- If no relay is configured, direct-to-exit bootstrap is allowed. Normal configuration sends only to relay cards; the exit is not an additional mirrored ingress.
- Linux server binary is role-neutral. A server acts as a relay when its JSON peers list contains the selected exit; it acts as exit when the client-selected exit ID matches its own server ID.
- Hysteria core v2.13.0 and its UDP hopping transport are pinned. TLS verification stays enabled. Each server's cert/key is embedded in its single JSON config; client stores the trusted CA PEM.
- Main server listener is UDP 600. Client hops among UDP 601-699; server redirects that range to 600. The selected range was read-only checked on all four hosts and all 100 UDP bind probes succeeded. Existing unrelated services/rules are not changed by this repository.

## Runtime file budget
Each server deployment is limited to exactly one binary, one JSON config and one systemd unit. No separate certificate files, env files, scripts or persistent temp files. Example paths: /opt/qimen/qimen, /opt/qimen/config.json, /etc/systemd/system/qimen.service.

## Current preview limits
- Only TCP proxy streams and DNS-over-TCP via an IPv4 resolver. Arbitrary UDP, QUIC video transports, ICMP and direct client fallback are not implemented.
- Upload is replicated as framed bytes over independent HY2 streams, not literal replication of raw QUIC datagrams. The exit applies first-arrival duplicate elimination and ordered TCP writes.
- One downstream path is chosen by first successful HY2 session attachment; no downstream path failover yet.
- No cross-path retransmission, FEC, congestion-aware path weighting or session-resume buffer. Per-path queues are bounded; a full queue drops that path.
- Session tombstones expire after 30 minutes; max 4096 active/tombstoned sessions.
- This is not production-ready until actual relay/exit HTTPS and POST-once tests, Android device installation, port-hop tests, and sustained video playback succeed.

## Four-server deployment layout
- ColoCrossing: exit, ID `colo`.
- RackNerd: relay, ID `rack`.
- 140.238.32.206: relay, ID `node140`.
- 150.230.195.81: relay, ID `node150`.
- Every server listens on UDP :600 and redirects 601-699 to 600. Relay configs include the exit in `peers`, using exit auth, SNI and CA. The exit config has an empty peer list.
- RackNerd's existing UDP/TCP 43 service is unrelated and must remain untouched. Its existing UDP NAT rules cover 1000-65535 only and do not overlap this range.

## CI and acceptance
GitHub Actions produces Linux amd64 and Android arm64-v8a artifacts with SHA-256 files. Tests cover framing, duplicate elimination and bounded reordering. Before production use, verify fixed exit IP, exactly-once POST, slow/disconnected relay isolation, 601-699 hopping, Android 13 VPN routes/DNS, stop/restart cleanup and long video playback.
