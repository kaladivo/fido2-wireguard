# FIDO2 + WireGuard

A macOS CLI and a Linux gateway for **five minutes of access to a private service**. Every connection needs a fresh FIDO2 approval. The gateway expires access even if the laptop goes offline or the CLI is modified.

This is a single-operator reference implementation for security review. It supports multiple enrolled keys, one active peer and a single private destination. It has not been audited for production use.

```mermaid
sequenceDiagram
    participant Mac as macOS CLI
    participant Key as USB security key
    participant API as Gateway API
    participant WG as WireGuard + nftables
    participant DB as Private PostgreSQL
    Mac->>API: HTTPS · new ephemeral WireGuard public key
    API-->>Mac: Single-use challenge bound to that key
    Mac->>Key: Request user verification and approval
    Key-->>Mac: Signed assertion
    Mac->>API: Submit assertion
    API->>WG: Install peer and 300-second firewall entry
    Mac->>WG: Encrypted tunnel to one address
    WG->>DB: TCP proxy · PostgreSQL TLS passes through
    Note over WG: At expiry, drop packets in both directions
```

[Gateway and AWS overview](server/README.md) · [Client source](cli/Sources) · [Gateway source](server) · [Configuration examples](server/deploy)

## Try the CLI

Use macOS with Xcode Command Line Tools, Go 1.27.1 or later and Homebrew. Attach one supported USB device, either a FIDO2 YubiKey with a PIN or a Trezor Safe 3 with Universal firmware and PIN protection.

```sh
brew install go libfido2
./fidovpn help
```

The launcher builds the Swift CLI and Go tunnel helper on first use. Configure the client with values supplied by the gateway administrator. The examples below are placeholders. Verify the WireGuard public key through a trusted channel.

```sh
export FIDOVPN_DOMAIN=vpn.example.com
export FIDOVPN_GATEWAY_IP=192.0.2.10
export FIDOVPN_PUBLIC_KEY='<base64 WireGuard server public key>'
./fidovpn status
```

### Enroll a key

On a trusted Mac with the key attached, run the following command. After the build, only the domain is needed. The Mac can be offline.

```sh
./fidovpn generate device.json
```

Send the unmodified public registration file to the administrator. Check its full fingerprint over a separate trusted channel. The file contains a credential ID, public key and signed registration data. The hardware retains the private key.

On a separate admin machine, configure the SSH alias `fidovpn-admin` for the [gateway enrollment helpers](server/README.md#enrollment). Supply the printed fingerprint including its device prefix.

```sh
./fidovpn add-key device.json 'trezor:<sha256>'
```

Repeat for backup keys. All keys share the same access policy and have independent signature counters. Alternatively, `./fidovpn enroll` can bootstrap the first key on an administrator Mac with the device attached.

### Connect

```sh
./fidovpn connect
```

Approve the FIDO2 request, then the macOS privilege prompt for the tunnel. Keep the command running. Use your normal database client in a second terminal. Ctrl-C requests early revocation. A new approved connection replaces the previous peer. To select a specific credential by enrollment order, use `./fidovpn connect 2`.

Only `10.203.0.1/32` is routed through WireGuard. The tunnel helper reports local configuration, so verify application access separately. Traffic and WireGuard handshakes cannot extend the grant.

## Security boundary

- A compromised laptop can use an active grant and capture data. Unplugging the key does not end a session. Keep gateway administration, cloud credentials and enrollment authority off the client.
- The gateway verifies a fresh signature, user presence and verification. A native client supplies its own origin. Malware can misrepresent a prompt or request approval for a different connection. Confirm only requests you initiated.
- The YubiKey path checks packed attestation against [Yubico certificates](https://developers.yubico.com/U2F/Attestation_and_Metadata/). The [Trezor path](https://github.com/trezor/trezor-firmware/blob/main/core/src/apps/webauthn/fido2.py) accepts self-attestation. Its model identifier cannot independently establish hardware provenance.
- Packet expiry does not cancel submitted queries or revoke database credentials. Use separate database authentication, least-privilege roles and statement timeouts.

## Local checks

```sh
./cli/test.sh
(cd server && go test -race ./... && go vet ./...)
```

The default checks require no gateway or hardware key. They cover client encoding, helper integrity, signed registrations, challenge replay, independent key counters and grant duration. Add `--live` to the CLI tests to check a configured HTTPS API.
