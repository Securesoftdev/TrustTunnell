# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## SecureSoft fork changes before v1.3.1 integration

- [Fix] `allow_private_network_connections = false` no longer blocks the configured `[reverse_proxy]` origin; private client destinations remain forbidden.
- [Fix] `classic_agent` route action ACKs now report `apply_drain` as `applied` only after a configured drain hook exits successfully; missing hooks are reported as `skipped` with `drain_hook_not_configured`.
- [Feature] `classic_agent` can now opt into LK access-pair target lease polling and ACK delivery, reporting `applied` only after signed-auth keyring readiness or validated registry credential materialization.
- [Feature] `classic_agent` can now opt into `entrypoint_runtime_ack.v1` delivery, proving the advertised TT host/port is covered by the runtime bind and local TCP listener probe before LK uses it for rescue route actions.
- [Feature] `classic_agent` can now opt into `route_action_command.v1` polling for `observe_noop` and guarded `apply_drain`, persist command state, and retry `route_action_ack.v1` delivery from a dedicated ACK outbox.
- [Fix] `classic_agent` now restores db-worker heartbeat health to `ok` on clean no-change reconcile passes, so one transient bootstrap retry no longer leaves a healthy node stuck in permanent `degraded` status inside LK.
- [Feature] `classic_agent` now supports env-driven periodic speedtest probes and attaches last/average/peak throughput snapshots to LK telemetry.
- [Fix] `classic_agent` now skips steady-state reconcile export/write passes when no runtime changes are pending, preventing needless full TT-link regeneration and repeated LK bulk reposts on every apply tick.
- [Fix] `classic_agent` register payload now includes TT endpoint metadata (`public_host`, `endpoint_ip`, `port`, `cert_domain`, `custom_sni`) derived from `tt-link.toml`, so LK auto-registered nodes no longer fall back to placeholder `0.0.0.0` endpoint values.
- [Fix] `classic_agent` register failures now log a compact `response_preview` instead of dumping full HTML upstream error pages during temporary LK `503` incidents.
- [Feature] `classic_agent` can now push node metrics and telemetry snapshots into LK on a schedule, using `external_node_id` resolution plus optional endpoint Prometheus scraping for active sessions and throughput analytics.
- [Fix] `classic_agent` no longer emits per-account `phase=export_tt_link_stdout_normalized` diagnostics, keeping export logs readable while still normalizing endpoint stdout internally.
- [Fix] `classic_agent` now accepts canonical `tt-link.toml` fields `address_host` and `port` while retaining legacy `server_address`, so Kubernetes ConfigMaps can follow the documented link export contract.
- [Fix] `classic_agent` now emits startup build provenance diagnostics (`git_sha`, build timestamp, target triple, binary path), enforces v2 `import_batch_id` runtime format (`external_node_id:idempotency_key:request_id`) with fail-fast error reason `unexpected_batch_id_format_runtime`, and logs per-POST LK artifact diagnostics for deterministic export-cycle auditing.
- [Fix] `classic_agent` LK API mode now enforces strict local v1 payload validation (no silent artifact drops), emits request identifiers in 4xx/5xx diagnostics, uses stable retry idempotency keys, and exports full active snapshots to avoid contract drift and state corruption on failed writes.
- [Fix] `trusttunnel-classic-agent` image now includes `/usr/local/bin/trusttunnel_endpoint`, and `classic_agent` now performs startup fail-fast endpoint-binary checks with explicit `TRUSTTUNNEL_ENDPOINT_BIN` path resolution for unified runtime validation and TT-link export invocation.
- [Fix] `classic_agent` sidecar reconcile now falls back to runtime credentials as source inventory when bootstrap source is not configured, preventing false mass-delete plans (`found=0/deleted=N`) and preserving `[[client]]` candidate generation.
- [Fix] `classic_agent` candidate syntax validation is now fail-fast by default (with optional debug-only mode via `TRUSTTUNNEL_CANDIDATE_SYNTAX_DIAGNOSTIC_ONLY=true`), so invalid candidate credentials stop the pipeline before runtime startup validation.

- [Feature] `classic_agent` now reads TT link generation settings from `agent-link-config.toml`-compatible config (with `server_address`, `cert_domain`, `custom_sni`, `protocol`, and `dns_servers`) and exports a full connect bundle payload so LK can store and return ready-to-use TT links without rebuilding deep-link fields.
- [Feature] `classic_agent` now generates deterministic per-account TrustTunnel deep links from synced LK access bundles and sends them back in `sync-report` payloads for LK-side storage and user delivery.
- [Fix] `classic_agent` sync checksum validation now rejects mismatched 64-hex checksums instead of accepting any hex-like value, preventing false-positive sync applies.
- [Fix] Docker image builds no longer fail on `docker-entrypoint.sh` copy step because the Dockerfile now uses a build-context-relative path.

- [Fix] `classic_agent` now supports one-time bootstrap import from `TRUSTTUNNEL_BOOTSTRAP_CREDENTIALS_FILE` into `TRUSTTUNNEL_RUNTIME_DIR/<TRUSTTUNNEL_CREDENTIALS_FILE>`, then marks runtime credentials as primary after the first successful sync/apply and stops treating bootstrap storage as primary on restart.

- [Fix] `classic_agent` now persists failed `sync-report` deliveries in `pending_sync_reports.jsonl` under `TRUSTTUNNEL_RUNTIME_DIR` and retries them with backoff until they are delivered.
- [Feature] Optional per-user metrics behind the `per_client_metrics` metrics
  config flag (default `false`). When enabled, `/metrics` additionally exposes
  `client_sessions_per_user`, `inbound_traffic_bytes_per_user`, and
  `outbound_traffic_bytes_per_user` labelled with the authenticated `username`,
  and a new `/clients` JSON endpoint reports per-user aggregates (sessions,
  traffic, IP). Aggregate metrics are unchanged. Exposes usernames and client
  IPs, so only enable it on a protected metrics listener.

- [Fix] Docker endpoint image now provides `/usr/local/bin/trusttunnel-endpoint` as a compatibility path for orchestrators that start the endpoint via a hyphenated binary name.

- [Feature] `trusttunnel_endpoint -c` can now generate `client_random_prefix` values automatically, append matching allow rules to `rules.toml`, and embed the generated value into exported client configs.

## [Unreleased]

### Added

### Changed

### Deprecated

### Removed

### Fixed

### Security

## [1.3.1] - 2026-11-19

### Changed

- Added the setup wizard to the main endpoint binary as
  `trusttunnel_endpoint --setup-wizard` and removed the standalone setup wizard
  binary. Wizard options are unchanged.

## [1.3.1-rc.1] - 2026-11-18

### Added

- [Feature] Added the optional `tls_profile` field to the deep-link format (tag `0x10`) as a numeric `TlsProfile` identifier (`0x00`..`0x06`); parsers reject unknown values. This replaces the profile-name string form from the withdrawn `v1.3.0-rc.3`. `DeepLinkConfig::tls_profile` is now `Option<TlsProfile>`, the builder takes the same type, and decode reports `InvalidTlsProfile`; parsing an unknown profile name returns `UnknownTlsProfile`. Clients that do not implement the tag ignore it and use `chrome`.

### Fixed

- [Fix] `scripts/config_to_deeplink.py` and `scripts/deeplink_to_config.py` now encode and decode `client_random_auth_key` (tag `0x0F`) instead of dropping it on round-trip.
- [Fix] HTTP error responses (subscription, tunnel auth/proxy, metrics, speedtest) now include `Content-Length: 0` on HTTP/1.1, HTTP/2 and HTTP/3. Subscription refusals over HTTP/1.1 no longer depend on the client observing the connection close.

## [1.3.0-beta.2] - 2026-10-09

### Added

- [Feature] Added `client_random_auth_key` field to `Rule` in `rules.toml`. When set, the rules engine validates part of the TLS `client_random` (the second half, derived from the auth key, SNI, and other random bytes) using the HKDF-SHA256 + AES-128 algorithm, instead of prefix/mask matching. The auth key and prefix/mask are mutually exclusive; the auth key takes priority. Added the `--client-random-auth-key` CLI flag to `gen_client_config` for exporting the key in client config TOML and deep-links.

### Changed

- `gen_client_config` now fails with an error instead of warning and silently dropping the value when the explicit `--client-random-prefix` or `--client-random-auth-key` has no matching allow rule in `rules.toml`.
- `Rule::matches()` and `RulesEngine::evaluate()` now take an additional `sni: Option<&str>` parameter for auth key validation.

## [1.3.0-beta.1] - 2026-10-01

### Added

- Subscription URL: clients can provision and refresh their configuration from a stable HTTPS URL served by the endpoint.
    - Endpoint: serve a per-user subscription JSON over HTTPS via the new optional `[subscription]` section in `vpn.toml`; reload it on `SIGHUP`.
    - `--client_config` export: embed `subscription_url` into both TOML and deep-link outputs when `[subscription]` is enabled; add `--subscription-url` to override the base URL. For deep-links, add `--subscription-only` to emit a minimal link containing only the subscription URL.
    - Deep-link format v2: new `subscription_url` TLV tag (`0x0E`); when present, static connection parameters are optional, enabling subscription-only links.
- [Feature] macOS support in `scripts/install.sh`: on Darwin the script now downloads and installs the `macos-universal` release package instead of failing with "Unsupported operating system: 'Darwin'". The Linux-only systemd setup hints are not shown on macOS.

### Fixed

- [Fix] 32-bit targets (e.g. `linux/arm`): `net_utils::varint_len` compared the value against a literal that does not fit into a 32-bit `usize`, so `cargo build` failed with "literal out of range for `usize`".
- [Fix] `Dockerfile`: the build stage now uses Debian 12 (bookworm) instead of the end-of-life Debian 11 (bullseye), and pins Rust 1.95 to match `rust-toolchain.toml`.

## [1.1.0] - 2026-09-01

### Added

- [Feature] Optional per-user metrics behind the `per_client_metrics` metrics
  config flag (default `false`). When enabled, `/metrics` additionally exposes
  `client_sessions_per_user`, `inbound_traffic_bytes_per_user`, and
  `outbound_traffic_bytes_per_user` labelled with the authenticated `username`,
  and a new `/clients` JSON endpoint reports per-user aggregates (sessions,
  traffic, IP). Aggregate metrics are unchanged. Exposes usernames and client
  IPs, so only enable it on a protected metrics listener.

### Changed

- The released version is now derived from the git tag instead of a hardcoded value; `trusttunnel_endpoint --version` reports the version of the tag it was built from.

### Fixed

- `allow_private_network_connections = false` no longer blocks the `[reverse_proxy]` `server_address`: the origin server address comes from the endpoint configuration, so a loopback or private address stays reachable while tunneled client traffic to private networks remains forbidden.
- `is_global_ipv6` incorrectly classified global unicast IPv6 addresses (e.g. `2001:4860:4860::8888`) as non-global.
- UDP timeout cleanup no longer leaks outbound sockets: the expired-connection path now passes the reverse-oriented meta to `on_connection_closed`, matching the direct forwarder's orientation contract so the kernel UDP socket and its `outbound_udp_sockets` metric are actually released after `udp_connections_timeout_secs` of inactivity.

## [1.0.41] - 2026-04-30

### Added

- `non_connect_auth_failure_status_code` config key to control the HTTP status code returned on authentication failure for non-CONNECT requests. Extend allowed values for `auth_failure_status_code` and `non_connect_auth_failure_status_code` to 407, 405, 404, and 403.

## [1.0.28] - 2026-03-25

### Added

- `trusttunnel_endpoint -c` can now generate `client_random_prefix` values automatically, append matching allow rules to `rules.toml`, and embed the generated value into exported client configs.

## [1.0.17] - 2026-03-10

### Added

- `ping_enable`, `ping_path`, `speedtest_enable` and `speedtest_path` config keys to configure ping and speedtest handlers.
- `auth_failure_status_code` config key to control the HTTP status code returned on authentication failure (407 or 405). Defaults to 407.

### Fixed

- Reverse proxy routing for H2/H3.

## [1.0.16] - 2026-03-09

### Fixed

- HTTP/1.1 codec busy loop when receiving partial request headers.

## [1.0.13] - 2026-03-04

### Fixed

- Change deep-link format from `tt://` to `tt://?`. For backward compatibility, `tt://` is still supported.

## [1.0.11] - 2026-03-02

### Security

- Fixed traffic leaking to local network via UDP, ICMP, and SOCKS5 forwarders
  when `allow_private_network_connections` is set to `false`.
    - Added `is_global_ip` check to UDP forwarder
    - Added `is_global_ip` check to ICMP forwarder
    - Added `is_global_ip` check to SOCKS5 forwarder (TCP and UDP)
    - Handle IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) in `is_global_ip`
  (Based on [GitHub PR #79](https://github.com/TrustTunnel/TrustTunnel/pull/79) by @andrew-morris)

## [1.0.7] - 2026-02-26

### Added

- Per-client connection limits
    - Optional limits for simultaneous HTTP/2 and HTTP/3 connections per client credentials
    - Global default limits via `default_max_http2_conns_per_client` and `default_max_http3_conns_per_client` in main config
    - Per-client overrides via `max_http2_conns` and `max_http3_conns` in credentials file
    - Applies to both SNI-authenticated and proxy-basic authenticated connections
    - For proxy-basic: limit enforced on first authenticated request (not idle connections)

  API changes in the library:
    - Added `max_http2_conns` and `max_http3_conns` fields to `authentication::registry_based::Client`
    - Added `default_max_http2_conns_per_client` and `default_max_http3_conns_per_client` fields to `settings::Settings`
    - Added new `connection_limiter` module with `ConnectionLimiter` and `ConnectionGuard` types
    - Added `connection_limiter` field to `core::Context`

## [1.0.6] - 2026-02-26

### Added

- Support for X25519MLKEM768 post-quantum group.

## [1.0.5] - 2026-02-26

### Added

- The `-a` flag now accepts `domain` and `domain:port` in addition to `ip` and `ip:port`.
  The exported client configuration will contain the domain name, which the client resolves via DNS at connect time.
- Deep-link format (`tt://`) now supports domain names in the `addresses` field.
- When listening on `[::]`, the endpoint now explicitly sets `IPV6_V6ONLY=false` to accept
  both IPv4 and IPv6 connections on a single socket (dual-stack).

## [1.0.1] - 2026-02-25

### Added

- New `trusttunnel-deeplink` library crate for encoding/decoding `tt://` URIs
- `client_random_prefix` field to client configuration export
    - New CLI option `--client-random-prefix`
    - Validates hex format and checks against `rules.toml`
    - Added to deep-link format as tag 0x0B

## [0.9.127] - 2026-02-09

### Added

- GPG signing of the endpoint binaries.

## [0.9.122] - 2026-01-30

### Changed

- Endpoint now requires credentials when listening on a public address.
- Added support of shortened QUIC settings names in configuration files.

## [0.9.115] - 2026-01-23

### Security

- Fixed an issue where `client_random_prefix` rules didn't match when Anti-DPI or post-quantum cryptography was enabled.
  (<https://github.com/TrustTunnel/TrustTunnel/security/advisories/GHSA-fqh7-r5gf-3r87>)

## [0.9.114] - 2026-01-23

### Security

- Fixed an issue where `allow_private_network_connections` set to false could be bypassed
  when a numeric address was used.
  (<https://github.com/TrustTunnel/TrustTunnel/security/advisories/GHSA-hgr9-frvw-5r76>)

## [0.9.87] - 2025-12-22

### Added

- Automatic Let's Encrypt certificate generation to `setup_wizard`
- [CONFIGURATION.md](CONFIGURATION.md)
- Improved the CLI interface of `setup_wizard` and provided better post-setup
  guidance there.

## [0.9.77] - 2025-12-21

### Added

- Install script for the endpoint
- Linter scripts and reformatted the code accordingly

### Changed

- Structure of the `scripts` folder

### Fixed

- Project warnings

## [0.9.61] - 2024-12-10

### Changed

- Removed old docker image
- Added new [docker image](Dockerfile) with improved build and run logic

## [0.9.56] - 2023-07-20

### Added

- A [docker image](docker/Dockerfile) with a configured and running endpoint.
- A [Makefile](Makefile) to simplify building and running the endpoint.
- Setup Wizard now doesn't ask for parameters specified through command line arguments.
  E.g., with `setup_wizard --lib-settings vpn.toml` it won't ask a user for the library
  settings file path.

## [0.9.47] - 2023-06-26

### Removed

- RADIUS-based authenticator

## [0.9.45] - 2023-06-06

### Changed

- The executable now expects that the configuration files are TOML-formatted

## [0.9.38] - 2023-04-03

### Fixed

- Enormous timeout of TCP connections establishment procedure.
  API changes in the library:
    - added `connection_establishment_timeout` field into `settings::Settings`

  The executable related changes:
    - the settings file is changed accordingly to the changes described above

## [0.9.36] - 2023-04-03

### Changed

- The endpoint is now capable of handling service requests on the main tls domain.
  API changes in the library:
    - `tunnel_hosts` field of `settings::TlsHostsSettings` structure is renamed to `main_hosts`
    - `path_mask` field added into `settings::ReverseProxySettings`

  The executable related changes:
    - the settings file is changed accordingly to the changes described above

## [0.9.30] - 2023-03-06

### Added

- Support for dynamic reloading of TLS hosts settings.
  API changes in the library:
    - `tunnel_tls_hosts`, `ping_tls_hosts` and `speed_tls_hosts` from `settings::Settings`,
      and `tls_hosts` from `settings::ReverseProxySettings` were extracted into a dedicated
      structure `settings::TlsHostsSettings`
    - Added a new method for the reloading settings: `core::Core::reload_tls_hosts_settings()`

  The executable related changes:
    - The TLS hosts settings must be passed as a separate argument ([see here](./README.md#running) for details)
    - The new settings file structures are described ([see here](./README.md#library-configuration))
    - The executable is now handling the SIGHUP signal to trigger the reloading
      ([see here](./README.md#dynamic-reloading-of-tls-hosts-settings) for details)

## [0.9.29] - 2023-03-06

### Changed

- Removed blocking `core::Core::listen()` method. The library user must now set up a tokio runtime itself.
  The library API changes:
    - Removed `core::Core::listen()`
    - `core::Core::listen_async()` renamed to `core::Core::listen()`
    - Removed `threads_number` field from `settings::Settings`

  The executable related changes:
    - `threads_number` field in a settings file is now ignored
    - The number of worker threads may be specified via commandline argument (see the executable help for details)

## [0.9.28] - 2023-03-03

### Changed

- Added support for configuring the library with multiple TLS certificates.
  API changes:
    - `settings::Settings::tunnel_tls_host_info` is renamed to `settings::Settings::tunnel_tls_hosts` and is now a vector of hosts
    - `settings::Settings::ping_tls_host_info` is renamed to `settings::Settings::ping_tls_hosts` and is now a vector of hosts
    - `settings::Settings::speed_tls_host_info` is renamed to `settings::Settings::speed_tls_hosts` and is now a vector of hosts
    - `settings::ReverseProxySettings::tls_host_info` is renamed to `settings::ReverseProxySettings::tls_hosts` and is now a vector of hosts

## [0.9.24] - 2022-11-21

### Added

- Speedtest support

## [0.9.13]

### Changed

- Test changelog entry please ignore

[Unreleased]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.1...HEAD
[1.3.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.1-rc.1...v1.3.1
[1.3.1-rc.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.0-beta.2...v1.3.1-rc.1
[1.3.0-beta.2]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.0-beta.1...v1.3.0-beta.2
[1.3.0-beta.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.1.0...v1.3.0-beta.1
[1.1.0]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.41...v1.1.0
[1.0.41]: https://github.com/TrustTunnel/TrustTunnel/compare/32bc4a47...v1.0.41
[1.0.28]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.17...32bc4a47
[1.0.17]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.16...v1.0.17
[1.0.16]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.13...v1.0.16
[1.0.13]: https://github.com/TrustTunnel/TrustTunnel/compare/fcb591a5...v1.0.13
[1.0.11]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.7...fcb591a5
[1.0.7]: https://github.com/TrustTunnel/TrustTunnel/compare/4675d862...v1.0.7
[1.0.6]: https://github.com/TrustTunnel/TrustTunnel/compare/f116809c...4675d862
[1.0.5]: https://github.com/TrustTunnel/TrustTunnel/compare/c4534c94...f116809c
[1.0.1]: https://github.com/TrustTunnel/TrustTunnel/compare/1f2def68...c4534c94
[0.9.127]: https://github.com/TrustTunnel/TrustTunnel/compare/a3fb4efe...1f2def68
[0.9.122]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.115...a3fb4efe
[0.9.115]: https://github.com/TrustTunnel/TrustTunnel/compare/881d1fd8...v0.9.115
[0.9.114]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.87...881d1fd8
[0.9.87]: https://github.com/TrustTunnel/TrustTunnel/compare/e1b72906...v0.9.87
[0.9.77]: https://github.com/TrustTunnel/TrustTunnel/compare/8e018cd5...e1b72906
[0.9.61]: https://github.com/TrustTunnel/TrustTunnel/compare/a95f1ac9...8e018cd5
[0.9.56]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.47...a95f1ac9
[0.9.47]: https://github.com/TrustTunnel/TrustTunnel/compare/07bf6696...v0.9.47
[0.9.45]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.38...07bf6696
[0.9.38]: https://github.com/TrustTunnel/TrustTunnel/compare/ca3ca686...v0.9.38
[0.9.36]: https://github.com/TrustTunnel/TrustTunnel/compare/cfd1d175...ca3ca686
[0.9.30]: https://github.com/TrustTunnel/TrustTunnel/compare/02bff06b...cfd1d175
[0.9.29]: https://github.com/TrustTunnel/TrustTunnel/compare/fab0fa25...02bff06b
[0.9.28]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.24...fab0fa25
[0.9.24]: https://github.com/TrustTunnel/TrustTunnel/compare/c0005a6...v0.9.24
[0.9.13]: https://github.com/TrustTunnel/TrustTunnel/commit/c0005a6
