# Gateway and AWS overview

The gateway has two jobs. It authenticates a short-lived WireGuard peer and limits that peer to an approved service. The example uses a TCP proxy on the gateway so the Mac can run a standard PostgreSQL client without receiving a route to the VPC.

```mermaid
flowchart LR
    client[macOS client]
    admin[Separate administrator]
    subgraph VPC
        subgraph gateway[EC2 gateway]
            api[HTTPS reverse proxy]
            auth[FIDO2 verifier]
            wg[WireGuard and nftables]
            proxy[TCP pass-through]
            api --> auth
            auth -->|300 second grant| wg
            wg -->|Only TCP 5432| proxy
        end
        db[(Private RDS)]
        proxy -->|PostgreSQL over TLS| db
    end
    client -->|TCP 443| api
    client -->|UDP 51820| wg
    admin -->|Private management path| auth
```

## Linux configuration

| Component | Configuration and purpose |
| --- | --- |
| [HTTPS reverse proxy](deploy/Caddyfile.example) | Serve a valid certificate for the relying party domain. Forward only `/v1/*` to the Go API on loopback. Apply request limits at the edge. |
| [Authorization service](main.go) | Bind a 90-second, single-use challenge to the proposed WireGuard public key. Verify the signature, origin, relying party ID, user presence and verification. Reject backup-eligible credentials and counter regressions. |
| [WireGuard](deploy/wg-access.conf.example) | Use a dedicated interface with a persistent server private key and no static client peers. Install one ephemeral peer at `10.203.0.2/32` after authentication. |
| [nftables](deploy/firewall.nft) | Check membership in a [timed set](https://netfilter.org/projects/nftables/manpage.html) on inbound and outbound traffic, including established connections. Allow only the gateway's tunnel address on TCP 5432 and drop forwarding through the tunnel. |
| TCP proxy | Bind only to `10.203.0.1:5432`. Forward the byte stream to one approved database hostname on port 5432. Preserve TLS end to end and refresh DNS when the database fails over. Supply this component separately, for example with HAProxy in TCP mode. |

The kernel entry expires after 300 seconds without refresh. The service removes the peer on expiry, explicit disconnect or restart. The timer begins on the gateway before the client configures its interface. A crashed authorization service cannot extend the firewall entry. Keep this table loaded for the entire lifetime of the interface. A ruleset flush would remove the enforcement point.

### Deployment outline

1. On a dedicated Linux host, install WireGuard tools, nftables, Caddy, a TCP proxy, curl and OpenSSL. Generate a unique WireGuard private key on the host. Store it root-only at `/etc/fidovpn/gateway.key`. Distribute only its [public key](https://www.wireguard.com/quickstart/) to clients.
2. Install the example firewall at `/etc/fidovpn/firewall.nft` and the interface configuration at `/etc/wireguard/wg-access.conf`. Start `wg-quick@wg-access` before the API and TCP proxy. The example rules cover the VPN interface only. Maintain a separate host firewall.
3. Build the Go service for the host architecture and install it as `/usr/local/bin/fidovpn`. Create the unprivileged `fidovpn` user and group. Set `FIDOVPN_DOMAIN=vpn.example.com` in `/etc/fidovpn/gateway.env`, using your own domain in both the API and Caddy. The [systemd unit](deploy/fidovpn.service) provides the private state directory and network administration capability.
4. Configure the TCP proxy, HTTPS front end and enrollment path. Confirm that unauthenticated traffic fails, a valid key opens only the intended service, and an existing database connection stops carrying data after five minutes. Repeat the expiry test with the API stopped and automatic restart disabled in an isolated environment.

## Enrollment

Install [fidovpn-add-key](deploy/fidovpn-add-key) and, if needed, [fidovpn-enroll](deploy/fidovpn-enroll) under `/usr/local/sbin` for authorized administrators only. The CLI uses the SSH alias `fidovpn-admin` to invoke these commands. Restrict that account to the required helpers through your management system. Keep SSH private.

Alternatively, an administrator on the gateway can import an offline registration directly.

```sh
sudo /usr/local/sbin/fidovpn-add-key 'yubikey:<verified-sha256>' < device.json
```

The helper talks to a local Unix socket. It verifies the file against the independently confirmed fingerprint and the service validates the signed registration. This establishes possession at registration time. A connection always requires a fresh challenge. Protect the credential store and counters in `/var/lib/fidovpn`.

## AWS placement

- **Edge.** Place a hardened EC2 gateway in a [public subnet](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html) with a stable public IPv4 address and DNS record. Permit TCP 443 and UDP 51820 from approved source ranges where possible. Use a certificate validation method compatible with that ingress policy. Keep the administration interface and TCP proxy off the public network.
- **Data.** Keep RDS private. Allow TCP 5432 from the [gateway security group](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.RDSSecurityGroups.html). Restrict gateway egress to the database and required infrastructure services. The proxy originates the database connection, so no client subnet route or IP forwarding is needed.
- **Operations.** Prefer [Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html) with a separate administrator role. Run the import helper through that protected path. Scope the instance role narrowly and send audit events off-host. Exclude PINs, registration files and disconnect tokens from logs.
- **Log access.** Treat CloudWatch Logs as a separate IAM permission. If private connectivity is required, review [interface VPC endpoints](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch-logs-and-interface-VPC.html) and IAM conditions restricting the allowed path. The included database-only route does not gate access to public AWS APIs.

For PostgreSQL, set [libpq's host and hostaddr](https://www.postgresql.org/docs/current/libpq-connect.html) separately. The network connection goes to the tunnel address and [TLS verification](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html) uses the real database hostname. Substitute your RDS endpoint and trusted CA bundle.

```sh
psql "host=db.example.com hostaddr=10.203.0.1 port=5432 dbname=app user=reader sslmode=verify-full sslrootcert=/path/to/rds-ca.pem"
```

## Before production

The reference has a single account and one active peer. All enrolled keys have equivalent access. For a team, add per-person identities, key removal, per-session network isolation, rate limits and audit events for approvals, revocation and expiry. The public API exposes enrollment status, key count and credential IDs. Review the privacy implications and restrict discovery. Separate the internet-facing verifier from privileged networking operations and review the native client's trust model before granting access to sensitive systems.
