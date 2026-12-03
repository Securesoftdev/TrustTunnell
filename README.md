<!-- markdownlint-disable MD041 -->
<p align="center">
<picture>
<source media="(prefers-color-scheme: dark)" srcset="https://cdn.adguardcdn.com/website/github.com/TrustTunnel/logo_dark.svg" width="300px" alt="TrustTunnel" />
<img src="https://cdn.adguardcdn.com/website/github.com/TrustTunnel/logo_light.svg" width="300px" alt="TrustTunnel" />
</picture>
</p>

<p align="center"><a href="#clients">Clients</a>
  · <a href="https://agrd.io/ios_trusttunnel">App Store (iOS)</a>
  · <a href="https://agrd.io/macos_trusttunnel">App Store (macOS)</a>
  · <a href="https://agrd.io/android_trusttunnel">Play store</a>
</p>

> SecureSoft platform-level documentation is maintained in
> `Securesoftdev/securesoft-docs`. This repository keeps runtime, protocol,
> configuration, endpoint, and sidecar documentation close to the code.
>
> In SecureSoft sidecar mode, steady-state reconcile ticks do not regenerate or
> repost the full `tt://` inventory when the runtime plan is unchanged; full
> export/write runs only on bootstrap, on changed reconcile plans, or on
> explicit operator-forced regeneration.
>
> SecureSoft LK treats classic TT and Happ/Xray as two logical protocols that may
> share one physical endpoint. This repository owns the classic TT `tt://` export;
> LK pairs any Happ/Xray side by physical `endpoint_ip` and keeps it out of
> Windows/Android bootstrap.

---

## Table of Contents

- [Introduction](#introduction)
- [Server Features](#server-features)
- [Client Features](#client-features)
- [Quick start](#quick-start)
    - [Endpoint setup](#endpoint-setup)
        - [Install the endpoint](#install-the-endpoint)
        - [Updating the endpoint](#updating-the-endpoint)
        - [Endpoint configuration wizard](#endpoint-configuration-wizard)
        - [Let's Encrypt certificate lifecycle](#lets-encrypt-certificate-lifecycle)
        - [Running endpoint](#running-endpoint)
        - [Export client configuration](#export-client-configuration)
    - [Client setup](#client-setup)
        - [Install the client](#install-the-client)
        - [Updating the client](#updating-the-client)
        - [Client configuration wizard](#client-configuration-wizard)
        - [Running client](#running-client)
- [Clients](#clients)
- [See also](#see-also)
- [Roadmap](#roadmap)
- [License](#license)

---

## Introduction

TrustTunnel is a modern, open-source VPN protocol originally developed by
[AdGuard VPN][adguard-vpn] and now available for anyone to use and audit.

It delivers fast, secure, and reliable VPN connections without the usual trade-offs.
By design, TrustTunnel traffic is indistinguishable from regular HTTPS traffic,
allowing it to bypass throttling and deep-packet inspection while maintaining
strong privacy protections.

The TrustTunnel project includes the VPN endpoint (this repository), the
[library and CLI for the client][trusttunnel-client],
and the [GUI application][trusttunnel-flutter-client].

[adguard-vpn]: https://adguard-vpn.com
[trusttunnel-client]: https://github.com/TrustTunnel/TrustTunnelClient
[trusttunnel-flutter-client]: https://github.com/TrustTunnel/TrustTunnelFlutterClient
[app-store]: https://agrd.io/ios_trusttunnel
[play-store]: https://agrd.io/android_trusttunnel

## Server Features

- **VPN Protocol**: The library implements the VPN protocol compatible
  with HTTP/1.1, HTTP/2, and QUIC. By mimicking regular network traffic, it
  becomes impossible to detect and block.

- **Flexible Traffic Tunneling**: TrustTunnel can tunnel TCP, UDP, and ICMP
  traffic to and from the client.

- **Platform Compatibility**: The server is compatible with Linux and macOS.
  The client is available for Android, Apple, Windows, and Linux.

- **Subscription Endpoint**: Optionally serve a per-user subscription URL over
  HTTPS. When `[subscription]` is enabled in `vpn.toml`, each client can fetch
  its own JSON configuration (connection parameters, credentials, DNS upstreams,
  and more) over HTTPS using HTTP Basic Auth, enabling self-service and
  auto-refreshing client configuration without manual file redistribution.

---

## Client Features

- **Traffic Tunneling**: The library is capable of tunneling TCP, UDP, and ICMP
  traffic from the client to the endpoint and back.

- **Cross-Platform Support**: It supports Linux, macOS, and Windows platforms,
  providing a consistent experience across different operating systems.

- **System-Wide Tunnel and SOCKS5 Proxy**: It can be set up as a system-wide
  tunnel, utilizing a virtual network interface, as well as a SOCKS5 proxy.

- **Split Tunneling**: The library supports split tunneling, allowing users to
  exclude connections to certain domains or hosts from routing through the VPN
  endpoint, or vice versa, only routing connections to specific domains or hosts
  through the endpoint based on an exclusion list.

- **Custom DNS Upstream**: Users can specify a custom DNS upstream, which is
  used for DNS queries routed through the VPN endpoint.

---

## Quick start

### Endpoint setup

#### Install the endpoint

An installation script is available that can be run with the following command:

```bash
curl -fsSL https://raw.githubusercontent.com/TrustTunnel/TrustTunnel/refs/heads/master/scripts/install.sh | sh -s -
```

The installation script will download the prebuilt package from the latest
GitHub release for the appropriate system architecture and unpack it to
`/opt/trusttunnel`. The output directory could be overridden by specifying
`-o DIR` flag at the end of the command above.

If you want to install a specific version (instead of the latest), use `-V <version>`:

```bash
curl -fsSL https://raw.githubusercontent.com/TrustTunnel/TrustTunnel/refs/heads/master/scripts/install.sh | sh -s - -V <version>
```

> [!NOTE]
> Prebuilt packages are available for `linux-x86_64`, `linux-aarch64`, and
> `macos-universal` (Intel and Apple Silicon) architectures.

#### Updating the endpoint

The installation script always installs the latest available version.
So, to update your installation, run the install command again:

```bash
curl -fsSL https://raw.githubusercontent.com/TrustTunnel/TrustTunnel/refs/heads/master/scripts/install.sh | sh -s -
```

This re-runs the installer and replaces the binaries in the installation
directory (`/opt/trusttunnel` by default, or the directory you specified with `-o DIR`).

> [!NOTE]
> Don't forget to stop the endpoint before updating:
>
> ```bash
> sudo systemctl stop trusttunnel
> ```
>
> To start the endpoint again after updating:
>
> ```bash
> sudo systemctl start trusttunnel
> ```

#### Endpoint configuration wizard

Please refer to the [CONFIGURATION.md](CONFIGURATION.md) for the more detailed
documentation on how to configure the endpoint.

The endpoint binary includes the setup wizard that helps generate the config
files required for the endpoint to run:

```bash
cd /opt/trusttunnel/
./trusttunnel_endpoint --setup-wizard -h
```

The setup wizard supports interactive mode, so you could run it and it will ask
for data required for endpoint configuration.

```bash
cd /opt/trusttunnel/
sudo ./trusttunnel_endpoint --setup-wizard
```

> [!NOTE]
> `sudo` is required to manage TLS certificates properly.

The wizard will ask for the following fields, some of them have the default
values you could safely use:

- **The address to listen on** - specify the address for the endpoint to listen
  on. Use `0.0.0.0:443` for native deployments (HTTPS on all interfaces).
  If you run with Docker port mapping `443:8443`, set it to `0.0.0.0:8443`.
- **Path to credentials file** - path where the user credentials for
  authorization will be stored.
- **Username** - the username the user will use for authorization.
- **Password** - the user's password.
- **Add one more user?** - select `yes` if you want to add more users, or `no`
  to continue the configuration process.
- **Path to the rules file** - path to store the filtering rules.
- **Connection filtering rules** - you can add rules that the endpoint will use
  to allow or disallow user's connections based on:
    - Client IP address
    - TLS random prefix
    - TLS random with mask

  Press `n` to allow all connections.
- **Path to a file to store the library settings** - path to store the main
  endpoint configuration file.
- **Certificate selection** - choose how to obtain a TLS certificate:
    - **Issue a Let's Encrypt certificate** (requires a public domain) - the
      setup wizard has built-in ACME support and can automatically obtain a free,
      publicly trusted certificate from Let's Encrypt. You'll need:
        - A registered domain pointing to your server's IP address
        - Port 80 accessible from the internet (for HTTP-01 challenge), or
        - Ability to add DNS TXT records (for DNS-01 challenge)
    - **Generate a self-signed certificate** - supported by both the CLI client
      and the Flutter client. The generated certificate is automatically embedded
      into the exported client configuration.
    - **Provide path to existing certificate** - use your own certificate files
      obtained from another CA or tool like [certbot][certbot].
- **Path to a file to store the TLS hosts settings** - path to store the TLS host settings file.

At this point all required configuration files are created and saved on disk.

[certbot]: https://eff-certbot.readthedocs.io/en/stable/

#### Let's Encrypt certificate lifecycle

The setup wizard can obtain a Let's Encrypt certificate during initial setup, but you are responsible for ensuring it stays valid over time (renewal and service reload/restart).

If you're using Certbot to manage certificates and renew them automatically, follow the guide in [CERT_RENEWAL.md](CERT_RENEWAL.md).

#### Running endpoint

The installed package contains the systemd service template, named
`trusttunnel.service.template`.

This template can be used to set up the endpoint as a systemd service:

> [!NOTE]
> The template file assumes that the TrustTunnel Endpoint binary and all its
> configuration files are located in `/opt/trusttunnel` and have the default
> file names. Modify the template if you have used the different paths.

```bash
cd /opt/trusttunnel/
cp trusttunnel.service.template /etc/systemd/system/trusttunnel.service
sudo systemctl daemon-reload
sudo systemctl enable --now trusttunnel
```

#### Export client configuration

The endpoint binary can generate client configurations in two formats:

##### Deep-Link Format (Default)

Generate a compact `tt://?` URI suitable for QR codes and mobile apps:

```shell
# <client_name> - name of the client those credentials will be included in the configuration
# <address> - `ip`, `ip:port`, `domain`, or `domain:port` that the client will use to connect
#           If only `ip` or `domain` is specified, the port from the `listen_address` field will be used
cd /opt/trusttunnel/
./trusttunnel_endpoint vpn.toml hosts.toml -c <client_name> -a <address>

# Or explicitly specify the format:
./trusttunnel_endpoint vpn.toml hosts.toml -c <client_name> -a <address> --format deeplink
```

This outputs a `tt://?` deep-link URI that can be:

- Shared directly with mobile clients
- Used with the [CLI client][trusttunnel-client] or [TrustTunnel Flutter Client][trusttunnel-flutter-client]

You can also provide additional options:

- `--name <display_name>`: Set a custom display name for the server in the client app.
- `--dns-upstream <dns_upstream>`: Specify a DNS upstream for the client. Can be an IP address
  or a secure DNS URI (e.g., `tls://1.1.1.1`, `https://dns.google/dns-query`).
  This flag can be used multiple times to provide a list of DNS upstreams.

Example with custom name and DNS upstreams:

```shell
./trusttunnel_endpoint vpn.toml hosts.toml -c <client_name> -a <address> \
    --name "My Secure VPN" \
    --dns-upstream 1.1.1.1 --dns-upstream tls://8.8.8.8
```

When `--generate-client-random-prefix` is used, the endpoint also appends an
allow rule for the generated value to the `rules.toml` file referenced from
`vpn.toml`.

**Note**: If your certificate is signed by a trusted CA (e.g., Let's Encrypt), it will be
automatically omitted from the deep-link to keep it compact. Self-signed
certificates are included automatically.

##### TOML Format (For CLI Client)

Generate a traditional TOML configuration file:

```shell
cd /opt/trusttunnel/
./trusttunnel_endpoint vpn.toml hosts.toml -c <client_name> -a <public_ip> --format toml
```

This outputs a TOML configuration file suitable for the CLI client.

##### Subscription URL

The endpoint can serve a per-user subscription URL over HTTPS. When the
`[subscription]` section is enabled in `vpn.toml`, each client can fetch its own
JSON configuration — connection parameters, credentials, DNS upstreams, custom
SNI, and client random prefix — over HTTPS using HTTP Basic Auth against
`credentials.toml`. This lets a client provision and refresh its configuration
directly from the endpoint from a single URL, without manual file
redistribution.

When `[subscription]` is enabled, the client config export (both
`--format toml` and `--format deeplink`) additionally includes a
`subscription_url` field of the form:

```text
https://<username>:<password>@<host><path>
```

The embedded credentials belong to the client named by `-c <client_name>` (read
from `credentials.toml`); the host and path come from the `hostname` and `path`
keys of the `[subscription]` section (`/subscription` by default). Characters
outside the RFC 3986 unreserved set are percent-encoded, so the URL stays valid
even when a username or password contains `:`, `@`, `/`, or other reserved
characters.

To override the base URL — for example, when the endpoint is reachable through a
reverse proxy or a different public hostname — pass
`--subscription-url <base_url>`:

```shell
./trusttunnel_endpoint vpn.toml hosts.toml -c <client_name> -a <address> \
    --format toml --subscription-url https://sub.example.org/my-sub
```

Only the base URL (scheme, host, and path) is overridden; the credentials are
always embedded from `credentials.toml`.

With `--format deeplink` (the default), the subscription URL is embedded in
the deep link (deep-link format version 2). Clients that support it keep
their configuration current by fetching the URL.

To export a minimal link that contains only the subscription URL (no static
connection parameters), pass `--subscription-only`:

```shell
./trusttunnel_endpoint vpn.toml hosts.toml -c <client_name> -a <address> \
    --format deeplink --subscription-only
```

Clients importing a subscription-only link must fetch the subscription before
they can connect. Because such link carries no embedded certificate, the
export fails unless the certificate of the subscription host is verifiable by
system CAs (the check is skipped when `--subscription-url` overrides the URL).
Note that a deep link carrying a subscription URL embeds
HTTP Basic Auth credentials; treat such links as secrets.

The `[subscription]` section is hot-reloaded on `SIGHUP`; if the reloaded
section fails to parse or validate, the previous configuration is kept. See
[CONFIGURATION.md](CONFIGURATION.md#subscription-settings) for the full
reference.

Both formats contain all necessary information to connect to the endpoint. See the
[TrustTunnel Flutter Client documentation][trusttunnel-flutter-configuration] for setup instructions.

Congratulations! You've done setting up the endpoint!

[trusttunnel-flutter-configuration]: https://github.com/TrustTunnel/TrustTunnelFlutterClient/blob/master/README.md#server-configuration

### Client setup

Multiple clients are available for connecting to the endpoint — see the
[Clients](#clients) section for the full list. The instructions below cover
the official **[CLI client][trusttunnel-client]** setup.

#### Install the client

##### Linux / macOS

An installation script is available:

```bash
curl -fsSL https://raw.githubusercontent.com/TrustTunnel/TrustTunnelClient/refs/heads/master/scripts/install.sh | sh -s -
```

The installation script will download the prebuilt package from the latest GitHub release for the appropriate system architecture and unpack it to `/opt/trusttunnel_client`. The output directory could be overridden by specifying `-o DIR` flag at the end of the command above.

> [!NOTE]
> Install script supports x86_64, aarch64, armv7, mips and mipsel architectures
> for linux and arm64 and x86_64 for macos.

##### Windows

Download the latest release archive from the
[TrustTunnel Client releases page][trusttunnel-client-releases].

Extract the archive to a directory of your choice, for example `C:\TrustTunnel\`.

[trusttunnel-client-releases]: https://github.com/TrustTunnel/TrustTunnelClient/releases/latest

##### Router setup

For router deployments, please refer to router-specific client installation
guides.

- Keenetic routers: [TrustTunnel-Keenetic](https://github.com/artemevsevev/TrustTunnel-Keenetic)
  (guide in Russian)

#### Updating the client

##### Linux / macOS

The installation script always installs the latest available version.
So, to update your installation, run the install command again:

```bash
curl -fsSL https://raw.githubusercontent.com/TrustTunnel/TrustTunnelClient/refs/heads/master/scripts/install.sh | sh -s -
```

This re-runs the installer and replaces the binaries in the installation directory (`/opt/trusttunnel_client` by default, or the directory you specified with `-o DIR`).

> [!NOTE]
> Don't forget to stop the client before updating (for example, by stopping the running process).

##### Windows

Download the latest release from the
[releases page][trusttunnel-client-releases] and replace the files
in your installation directory.

#### Client configuration wizard

The client binary includes the setup wizard that helps generate the config
files required for the client to run.

##### Linux / macOS

```bash
cd /opt/trusttunnel_client/
./trusttunnel_client --setup-wizard -h
```

To configure the client to use the config that was generated by endpoint, run
the following command:

```bash
./trusttunnel_client --setup-wizard --mode non-interactive \
     --endpoint_config <endpoint_config> \
     --settings trusttunnel_client.toml
```

##### Windows

```cmd
trusttunnel_client.exe --setup-wizard --mode non-interactive ^
    --endpoint_config <endpoint_config> ^
    --settings trusttunnel_client.toml
```

In both cases, `<endpoint_config>` is the path to the configuration file
generated by the endpoint.

`trusttunnel_client.toml` will contain all required configuration for the
client.

> [!TIP]
> The generated configuration contains basic settings to connect to the endpoint.
> For advanced features, edit `trusttunnel_client.toml` directly. You can configure:
>
> - **VPN mode**: Route all traffic (`general`) or only specific destinations (`selective`)
> - **Kill switch**: Block traffic when VPN disconnects
> - **DNS upstreams**: Custom DNS resolvers (DoH, DoT, DoQ supported)
> - **Exclusions**: Domains/IPs to bypass or route through VPN
> - **Listener type**: TUN device or SOCKS5 proxy
>
> See the [TrustTunnel CLI Client README](https://github.com/TrustTunnel/TrustTunnelClient/blob/master/trusttunnel/README.md#configuration-reference) for all available options.

<!-- markdownlint-disable MD028 -->
> [!NOTE]
> After editing the config, restart the client for the changes to take effect.

#### Running client

##### Linux / macOS

```bash
cd /opt/trusttunnel_client/
sudo ./trusttunnel_client -c trusttunnel_client.toml
```

`sudo` is required to set up the routes and tun interface.

##### Windows

Open a terminal **as Administrator** and run:

```cmd
trusttunnel_client.exe -c trusttunnel_client.toml
```

Administrator privileges are required to set up routes and the TUN interface.

## Clients

### Official

#### CLI

[TrustTunnel Client][trusttunnel-client] — Linux, macOS, Windows

#### GUI

[TrustTunnel Flutter Client][trusttunnel-flutter-client] —
iOS, Android (macOS, Windows — coming soon).
Available on [App Store][app-store]* and [Play Store][play-store].

> [!NOTE]
> \* In some countries, the iOS app is not available in the App Store. You may need an Apple ID from another country to download it. [Learn how to change your App Store country](https://change-appstore-country.com/).

### Community

> [!NOTE]
> Community clients are developed and maintained independently.
> They are not officially supported by the TrustTunnel team.

#### GUI

[Trusty](https://github.com/Meddelin/trusty) - A cross-platform GUI client built with Flutter (Windows stable, macOS alpha). Features include real-time logs, 1-click SSH server deployment, and split-tunneling domain groups auto-discovery.

[TrustTunnel-GUI-Client](https://github.com/blazuryk/TrustTunnel-GUI-Client) — Windows GUI client, implemented as a Python wrapper for [TrustTunnel Client][trusttunnel-client]

[Surge](https://nssurge.com) — macOS and iOS network toolbox with experimental TrustTunnel support. (Commercial)

[FireTunnel](https://github.com/pnsrc/firetunnel) - A cross-platform client written in QT used modified [TrustTunnel Client](https://github.com/pnsrc/TrustTunnelClient/)

[FreeTunnel](https://github.com/dimmmmmmmer/freetunnel) — A free, open-source desktop client for Windows, macOS, and Linux with a native Qt 6 interface, built on the official [TrustTunnel Client][trusttunnel-client]. One-click connect, split tunneling, kill switch, system tray, and signed auto-updates.

[Shadowrocket](https://shadowlaunch.com) — Rule based proxy utility client for iPhone/iPad with TrustTunnel support. (Commercial)

## See Also

- [CONFIGURATION.md](CONFIGURATION.md) - Configuration documentation
- [DEVELOPMENT.md](DEVELOPMENT.md) - Development documentation
- [PROTOCOL.md](PROTOCOL.md) - Protocol specification
- [CHANGELOG.md](CHANGELOG.md) - Changelog
- [VERIFY_RELEASES.md](VERIFY_RELEASES.md) - How to verify releases

## Roadmap

While our VPN currently supports tunneling TCP/UDP/ICMP traffic, we plan to add support for
peer-to-peer communication between clients.

Stay tuned for this feature in upcoming releases.

## License

This project is licensed under the Apache 2.0 License. See [LICENSE](LICENSE) for details.

## Production container image targets

Repository Docker build has two production targets:

- Endpoint image target: `trusttunnel-endpoint`
- Classic agent image target: `trusttunnel-classic-agent`

GitHub Actions image workflows:

- `.github/workflows/build-images.yml` builds and publishes both production images and is intentionally manual (`workflow_dispatch`). Use this workflow when endpoint-related changes must be built and published together with the sidecar image.
- `.github/workflows/build-classic-agent-image.yml` builds and publishes only the classic agent sidecar image. Use this workflow for sidecar-only changes and for regular pull request validation of sidecar image builds.

Build commands:

```sh
docker build --target trusttunnel-endpoint -t trusttunnel-endpoint:local .
docker build --target trusttunnel-classic-agent -t trusttunnel-classic-agent:local .
```

Example classic agent run (default `db_worker` mode):

```sh
docker run --rm \
  -e CLASSIC_AGENT_MODE="db_worker" \
  -e LK_WRITE_CONTRACT="api" \
  -e LK_DB_DSN="https://lk.example/internal/trusttunnel/v1/nodes/{externalNodeId}/artifacts" \
  -e LK_SERVICE_TOKEN="service-token" \
  -e NODE_EXTERNAL_ID="node-1" \
  -e NODE_HOSTNAME="trusttunnel-node-1" \
  -e AGENT_RECONCILE_INTERVAL_SEC="15" \
  -e AGENT_APPLY_INTERVAL_SEC="15" \
  -e TRUSTTUNNEL_RUNTIME_DIR="/var/lib/trusttunnel" \
  -e TRUSTTUNNEL_RUNTIME_CREDENTIALS_FILE="credentials.runtime.toml" \
  -e TRUSTTUNNEL_LINK_CONFIG_FILE="links.toml" \
  -e TRUSTTUNNEL_CONFIG_FILE="vpn.toml" \
  -e TRUSTTUNNEL_HOSTS_FILE="hosts.toml" \
  -v "$(pwd)/runtime:/var/lib/trusttunnel" \
  trusttunnel-classic-agent:local
```

Classic agent environment variables from `Config::from_env()`:

Required in all modes:

- `LK_DB_DSN` (HTTP(S) bulk endpoint or Postgres DSN for LK artifact writes)
- `LK_WRITE_CONTRACT` (`api`, `pg_function`, or `legacy_table`; primary deployment mode is `api`)
- `NODE_EXTERNAL_ID`
- `NODE_HOSTNAME`
- `AGENT_RECONCILE_INTERVAL_SEC`
- `AGENT_APPLY_INTERVAL_SEC`
- `TRUSTTUNNEL_RUNTIME_DIR`
- `TRUSTTUNNEL_RUNTIME_CREDENTIALS_FILE`
- `TRUSTTUNNEL_LINK_CONFIG_FILE`
- `TRUSTTUNNEL_CONFIG_FILE`
- `TRUSTTUNNEL_HOSTS_FILE`

Required for lifecycle writes (`register` + `heartbeat`) in both `db_worker` and `legacy_http`:

- `LK_SERVICE_TOKEN`
- one of:
  - `LK_LIFECYCLE_BASE_URL` (preferred)
  - `LK_BASE_URL`
  - derivation from `LK_DB_DSN` when it is an HTTP(S) artifacts endpoint URL

Required only when `CLASSIC_AGENT_MODE=legacy_http`:

- `AGENT_HEARTBEAT_INTERVAL_SEC`

Optional:

- `CLASSIC_AGENT_MODE` (`db_worker` by default; `legacy_http` requires build feature `legacy-lk-http`)
- `AGENT_STATE_PATH` (default `agent_state.json`)
- `AGENT_METRICS_ADDRESS` (default `127.0.0.1:9901`, Prometheus endpoint exposed as `GET /metrics`)
- `AGENT_METRICS_PUSH_ENABLED` (default `true`; enables periodic LK node metrics push)
- `AGENT_METRICS_PUSH_INTERVAL_SEC` (default `30`)
- `AGENT_TELEMETRY_PUSH_ENABLED` (default `true`; enables periodic LK telemetry snapshot push)
- `AGENT_TELEMETRY_PUSH_INTERVAL_SEC` (default `60`)
- `LK_METRICS_PATH` (default `/internal/trusttunnel/metrics`)
- `LK_TELEMETRY_SNAPSHOTS_PATH` (default `/internal/telemetry/snapshots`)
- `TRUSTTUNNEL_ROUTE_ACTIONS_ENABLED` (default `false`; enables LK route action command polling and ACK delivery)
- `TRUSTTUNNEL_ROUTE_ACTION_POLL_INTERVAL_SEC` (default `5`)
- `TRUSTTUNNEL_ROUTE_ACTION_STATE_FILE` (default `<TRUSTTUNNEL_RUNTIME_DIR>/route_action_state.json`)
- `TRUSTTUNNEL_ROUTE_ACTION_ACK_OUTBOX_FILE` (default `<TRUSTTUNNEL_RUNTIME_DIR>/pending_route_action_acks.jsonl`)
- `TRUSTTUNNEL_ROUTE_ACTION_DRAIN_MARKER_FILE` (default `<TRUSTTUNNEL_RUNTIME_DIR>/route_action_drain_marker.json`)
- `TRUSTTUNNEL_ROUTE_ACTION_DRAIN_CMD` (optional shell command run for `apply_drain`; only successful hooks are ACKed as `applied`)
- `LK_ROUTE_ACTION_COMMANDS_PATH_TEMPLATE` (default `/internal/trusttunnel/v1/nodes/{externalNodeId}/route-actions/commands`)
- `LK_ROUTE_ACTION_ACK_PATH` (default `/internal/trusttunnel/v1/nodes/route-actions/acks`)
- `TRUSTTUNNEL_RUNTIME_ENTRYPOINT_ACK_ENABLED` (default `false`; sends LK proof that the advertised entrypoint is covered by the runtime bind and local TCP probe)
- `TRUSTTUNNEL_RUNTIME_ENTRYPOINT_ACK_INTERVAL_SEC` (default `30`)
- `TRUSTTUNNEL_RUNTIME_ENTRYPOINT_ACK_PROBE_TIMEOUT_SEC` (default `2`)
- `TRUSTTUNNEL_ENTRYPOINT_ID` (optional stable LK entrypoint id)
- `LK_RUNTIME_ENTRYPOINT_ACK_PATH` (default `/internal/trusttunnel/v1/nodes/runtime-entrypoint-acks`)
- `TRUSTTUNNEL_ACCESS_PAIR_TARGET_SYNC_ENABLED` (default `false`; enables LK access-pair target lease polling and ACK delivery)
- `TRUSTTUNNEL_ACCESS_PAIR_TARGET_SYNC_INTERVAL_SEC` (default `10`)
- `TRUSTTUNNEL_ACCESS_PAIR_TARGET_LEASE_SEC` (default `120`, max `600`)
- `TRUSTTUNNEL_ACCESS_PAIR_TARGET_RUNTIME_ID` (optional runtime lease owner; falls back to `TRUSTTUNNEL_RUNTIME_ID` then `NODE_EXTERNAL_ID`)
- `TRUSTTUNNEL_ACCESS_PAIR_SECRETS_FILE` (optional local `[[client]]` secret source for legacy registry credential targets)
- `LK_ACCESS_PAIR_TARGETS_PATH_TEMPLATE` (default `/internal/trusttunnel/v1/nodes/{externalNodeId}/access-pair-targets`)
- `LK_ACCESS_PAIR_TARGET_ACK_PATH_TEMPLATE` (default `/internal/trusttunnel/v1/nodes/{externalNodeId}/access-pair-targets/ack`)
- `TRUSTTUNNEL_ENDPOINT_METRICS_URL` (optional override for scraping endpoint Prometheus metrics; otherwise derived from `[metrics].address` in `vpn.toml`)
- `AGENT_SPEEDTEST_ENABLED` (default `false`; enables periodic sidecar speedtest probes)
- `AGENT_SPEEDTEST_INTERVAL_SEC` (default `300`)
- `TRUSTTUNNEL_SPEEDTEST_URL` (optional explicit probe base URL; otherwise derived from `tt-link.toml` plus endpoint speedtest config)
- `AGENT_SPEEDTEST_DOWNLOAD_MB` (default `25`)
- `AGENT_SPEEDTEST_UPLOAD_MB` (default `10`)
- `AGENT_SPEEDTEST_TIMEOUT_SEC` (default `20`)
- `AGENT_SPEEDTEST_HISTORY_LIMIT` (default `24`)
- `TRUSTTUNNEL_BOOTSTRAP_CREDENTIALS_FILE` (read-only bootstrap credentials source)
- `TRUSTTUNNEL_APPLY_CMD` (command executed after runtime credentials update)
- `TRUSTTUNNEL_ENDPOINT_BIN` (default `/usr/local/bin/trusttunnel_endpoint`; falls back to `trusttunnel_endpoint` from `PATH` only when default path is unavailable)
- `TRUSTTUNNEL_ENDPOINT_BINARY` (legacy alias for `TRUSTTUNNEL_ENDPOINT_BIN`)
- `TRUSTTUNNEL_AGENT_VERSION` (default `classic_agent` package version)
- `TRUSTTUNNEL_RUNTIME_VERSION` (default `unknown`)
- `LK_DB_TABLE` (default `access_artifacts` for Postgres sink)
- `LK_DB_WRITE_FUNCTION` (default `trusttunnel_apply_access_artifacts` for Postgres function sink)
- `LK_LIFECYCLE_BASE_URL` (preferred explicit lifecycle API base URL)
- `LK_SYNC_PATH_TEMPLATE` (legacy mode only; default built-in template)
- `LK_SYNC_REPORT_PATH` (legacy mode only; default built-in path)
- `TRUSTTUNNEL_RUNTIME_PID_FILE` (legacy mode only; default `<TRUSTTUNNEL_RUNTIME_DIR>/trusttunnel.pid`)
- `TRUSTTUNNEL_RUNTIME_PROCESS_NAME` (legacy mode only; default `trusttunnel_endpoint`)
- `NODE_STAGE` / `NODE_CLUSTER` / `NODE_NAMESPACE` / `NODE_ROLLOUT_GROUP` (legacy mode metadata)

TT-link legacy fallback env vars (used only when `TRUSTTUNNEL_LINK_CONFIG_FILE` cannot be loaded):

- `TRUSTTUNNEL_TT_LINK_HOST`
- `TRUSTTUNNEL_TT_LINK_PORT` (default `443`)
- `TRUSTTUNNEL_TT_LINK_PROTOCOL` (`http2`/`http3`)
- `TRUSTTUNNEL_TT_LINK_CUSTOM_SNI`
- `TRUSTTUNNEL_TT_LINK_DISPLAY_NAME`
- `TRUSTTUNNEL_TT_LINK_CERT_DOMAIN` (defaults to host)
- `TRUSTTUNNEL_TT_LINK_DNS_SERVERS` (comma-separated)

Prefer mounting a file-based `tt-link.toml` through a ConfigMap:

```toml
node_external_id = "tt-worker2"
address_host = "89.110.100.165"
port = 443
cert_domain = "edge.example.com"
protocol = "http2"
custom_sni = "edge.example.com"
display_name = "tt-worker2"
dns_servers = ["1.1.1.1", "8.8.8.8"]
```

If `address_host` is an IP address, `custom_sni` and `cert_domain` must point
to the public certificate domain; otherwise TT-link export is invalid.

Classic agent runtime credentials migration and restart recovery:

- Startup bootstrap pass: if `TRUSTTUNNEL_BOOTSTRAP_CREDENTIALS_FILE` is set, runtime credentials are absent, and runtime has not yet been marked as primary, the agent imports bootstrap credentials once.
- Periodic reconcile plan phase: every `AGENT_RECONCILE_INTERVAL_SEC`, the sidecar compares desired credentials with runtime credentials and prepares a plan.
- Periodic apply/export-write phase: every `AGENT_APPLY_INTERVAL_SEC`, the sidecar applies the latest prepared plan (if changed) and runs inventory export/write.
- After the first successful apply, the agent creates `.runtime_credentials_primary` in `TRUSTTUNNEL_RUNTIME_DIR` and treats runtime credentials as the source of truth.
- After this marker exists, restarts do not re-import credentials from bootstrap source.
- If runtime credentials are lost after migration, bootstrap source is not reused; next successful reconcile reconstructs credentials from current desired state.
- When `TRUSTTUNNEL_ROUTE_ACTIONS_ENABLED=true`, the sidecar polls LK for `route_action_command.v1` commands, supports `observe_noop` and `apply_drain`, persists processed command ids in `route_action_state.json`, and stores `route_action_ack.v1` ACKs in `pending_route_action_acks.jsonl` until LK accepts them. `apply_drain` is reported as `applied` only when `TRUSTTUNNEL_ROUTE_ACTION_DRAIN_CMD` is configured and exits successfully; without that hook it is reported as `skipped` with `drain_hook_not_configured`.

Classic agent architecture boundaries:

- `trusttunnel_endpoint` container is the data plane (traffic handling and runtime parser/validation).
- `classic_agent` sidecar owns control-plane inventory and synchronization (credentials inventory snapshot, delta detection, LK bulk upsert/deactivate).
- `tt://` generation is delegated only to the endpoint export command (`trusttunnel_endpoint ... --format deeplink`); sidecar does not construct deep links itself.
- `trusttunnel-classic-agent` image also ships `trusttunnel_endpoint` binary for local startup validation and link export execution; this does not replace the separate `trusttunnel_endpoint` container in the pod.

Classic agent sidecar observability:

- Structured JSON logs include `ts`, `level`, `revision`, `node`, `status`, and `error_class` (plus `message` for errors).
- Sidecar sync pass summaries include stable counters: `found`, `generated`, `updated`, `missing`, `skipped`, `errors` (plus `new`, `stale`, `deleted`).
- Internal Prometheus endpoint is exposed on `AGENT_METRICS_ADDRESS` via `GET /metrics`.
- `classic_agent` can also push LK-facing node metrics and telemetry snapshots on a schedule, keyed by `external_node_id`; endpoint traffic counters are scraped from `TRUSTTUNNEL_ENDPOINT_METRICS_URL` or derived from `[metrics].address` in `vpn.toml`.
- Lifecycle register payload now carries endpoint metadata from `tt-link.toml`: `public_host`, `endpoint_ip`, `port`, `cert_domain`, `custom_sni`. This keeps LK auto-registered TT nodes aligned with the real client deep-link contract.
- Speedtest telemetry can include `status`, `target_url`, sample count, and `last/average/peak` download-upload throughput in LK snapshots.
- Register failures now keep only a compact `response_preview` in logs, which avoids flooding the operator console with raw HTML upstream pages.
- Metrics include:
  - `classic_agent_reconcile_total{node,revision,status,error_class}`
  - `classic_agent_apply_total{node,revision,status,error_class}`
  - `classic_agent_sidecar_sync_pass_total{node,pass,status}`
  - `classic_agent_sidecar_sync_item_total{node,pass,outcome}` with outcomes `found/generated/updated/skipped/errors/new/missing/stale/deleted`
  - `classic_agent_tt_link_generation_total{node,revision,status,error_class}`
  - `classic_agent_runtime_health_total{node,revision,status,error_class}`
  - `classic_agent_runtime_health_status{node}`
  - `classic_agent_endpoint_process_status{node}`
  - `classic_agent_last_successful_reconcile_timestamp_seconds{node}`
  - `classic_agent_last_failed_reconcile_timestamp_seconds{node}`
  - `classic_agent_apply_duration_milliseconds{node}`
  - `classic_agent_credentials_count{node}`

Classic agent log bookkeeping guidance:

- Keep `phase=*` records stable across retries and rollbacks (`register_*`, `heartbeat_*`,
  `inventory_payload_*`, `artifacts_payload_*`, `credentials_validation_*`, `reconcile_*`).
- Ensure each line includes correlation fields used by LK troubleshooting:
  `node`, `revision`, `request_id`, `idempotency_key`, and `error_class`.
- Do not introduce ad-hoc field names for existing events; extend with additive keys only.

Bulk upsert idempotency and stale detection policy:

- Sidecar computes credentials inventory delta as `missing`, `stale`, and `removed` using username/password hash plus export configuration hash.
- Bulk upsert input is deterministic: `missing + stale` are written as active records; `removed` are written as `active=false` (deactivation).
- Postgres sink uses `INSERT ... ON CONFLICT (dedupe_key) DO UPDATE`, so repeated writes with the same content are idempotent.
- API sink expects the same idempotent contract semantics from LK bulk endpoint.
- Any change in export configuration hash marks credentials as stale and forces TT-link regeneration and LK update. The hash includes `address`, `domain`, `port`, `sni`, `dns`, and `protocol`; therefore address/domain/port changes trigger full stale reconciliation.
