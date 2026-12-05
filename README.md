# QIMEN — HY2 Android mirror rewrite (draft)

This branch replaces the old multi-protocol source tree; main and older PRs remain untouched.
User requirement: NekoRay-inspired Android arm64 app with three draggable node areas, HY2-only inter-node transport, fixed client-selected egress, redundant upload and one downstream copy. Linux one binary, default config.json, single UDP listener, optional configured port range redirect.

## Draft implementation
- Android: native node editor, drag cards between My nodes, Relay nodes, and one Exit node; persistent private app preferences; VPN permission; local SOCKS5 and TUN adapter (tun2socks, not an additional selected remote transport).
- Upstream Hysteria core and UDP hopping package, pinned v2.13.0. Certificate verification remains enabled; optional CA PEM for private CA.
- Each server uses the same binary. A relay has an explicit peer allowlist with credentials and addresses. Client selects an exit by its ID; server recognizes its own ID as exit. Only one hop relay -> exit; no mesh flooding. Direct exit also participates.
- One logical random session ID, framed upload sequence, bounded per-path queues, first accepted copy and ordered delivery; target TCP dial once per session ID. Downstream chosen from first attached path, not replicated.
- DNS UDP to IPv4 resolver translated to DNS/TCP; all other UDP unsupported. No direct fallback to Internet from client. IPv6 TCP is captured, but requires device testing.
- Linux optional IPv4 iptables REDIRECT for configured hop range; requires root/CAP_NET_ADMIN, compatible iptables and no conflicting rules. Empty hop disables rule installation. Does not change filter rules. Removes its own rule on normal SIGTERM/SIGINT. A killed process can leave a stale rule.
- Preview constraints: no seamless downstream failover, no retransmission across dead paths, no ACK/replay buffer or FEC; TCP streams are mirrored at application frame level (not literal QUIC datagram replication). Session map retains tombstones and currently has a total 512-session limit per process, requiring a lifecycle/expiry design before real use. No stable APK signing key, no Android device test, no throughput or security audit. Do not deploy as production.
- Trusted-node model: peer configuration must be consistent on every relay for the selected exit. Auth is required and cert validation enabled; private destinations blocked by default. Secrets stay in local configuration, never commit real values. All configured relays are trusted to handle the proxied stream.

## Configuration
Copy config.example.json to config.json locally and replace placeholders with actual PEM strings and generated secrets. On every relay include the chosen exit in peers: {"id":"node-d","host":"exit.example","port":8443,"hop":"","auth":"<exit auth>","sni":"exit.example","ca":""}. Every exit/relay may use the same binary. Set hop to an IPv4 UDP range only when you own the server and have checked conflicts. Client card hop is the corresponding range. The app supports one selected exit and up to 16 relays. Never commit config.json.

## CI
GitHub Actions builds a Linux amd64 binary and an Android arm64-v8a debug APK separately. Artifacts and SHA256 are published only when jobs succeed. Tests currently cover frame encoding, first arrival duplicate elimination and bounded reorder window. No claim of end-to-end success until network tests and Android installation complete.

## Acceptance remaining
1. Authenticated actual HY2 two-hop HTTPS, target observes fixed egress and a POST executes once.
2. Inject per-path delay, packet loss and disconnected relays; confirm later frames may arrive first, duplicates not forwarded and slow queues cannot block healthy paths.
3. Test port hopping across the configured range and normal cleanup in an isolated namespace.
4. Install APK on Android 13 arm64, check drag/edit/persistence, VPN routes, DNS, browser playback, stopping/cleanup, then test sustained throughput.
