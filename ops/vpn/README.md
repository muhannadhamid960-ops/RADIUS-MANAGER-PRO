# VPN Server Management — RADIUS MANAGER PRO

RADIUS MANAGER PRO is the central Ubuntu VPN server. MikroTik routers connect outward as VPN clients.

## Supported server components

- **WireGuard** — managed by the restricted root-owned Unix-socket controller. The API generates the server configuration from encrypted database keys and registered peers.
- **L2TP/IPsec** — ACCEL-PPP provides L2TPv2 and RADIUS PPP authentication/accounting; strongSwan provides the separate IKEv1 transport-mode IPsec layer. The daemon has a distinct systemd unit from its root-only control service, and its pre-start guard requires active IPsec whenever the config includes L2TP.
- **SSTP** — ACCEL-PPP provides SSTP over TLS. The certificate chain and private key are configured as separate existing files.

The ACCEL-PPP and strongSwan controllers accept only fixed allowlisted actions. API-to-root communication uses a local Unix socket owned by root and group `www-data`; no general sudo or shell command is exposed.

## Installation and update

The normal installer and updater install:
- `wireguard-tools` and the WireGuard control socket;
- ACCEL-PPP 1.14.0 and its restricted service/controller;
- strongSwan starter packages and the ACCEL-PPP control socket;
- `iputils-ping`.

The RADIUS setup provisions a dedicated strong random secret for the existing IPv4 localhost FreeRADIUS client and stores it in the root-only environment file as `RMP_ACCEL_RADIUS_SECRET`. The secret is not displayed in the dashboard. The update path provisions it once on older installations that do not yet have it.

The VPN listeners are deliberately **not** started by installation or update. Clicking Start from the dashboard enables the selected service at boot as well as starting it now. No UFW rules, AWS Security Group rules, IP forwarding, routes, or NAT rules are changed automatically.

## WireGuard workflow

1. Open VPN → WireGuard → Server. The server workspace is Arabic RTL and responsive on mobile and desktop.
2. Save the endpoint, listen port, server interface and client address range. Saving stores settings only; it does not change the running service.
3. Use **Apply settings to server** to validate and atomically write the root-owned `/etc/wireguard/wg0.conf`, then restart `wg-quick@wg0`. Confirm the restart prompt because existing tunnels may briefly disconnect.
4. Use the enable switch to start or stop the service and inspect the reported service state. A successful apply is not proof that a peer has completed a handshake.
5. Register each MikroTik client (RouterOS 7+), then review the generated RouterOS command before running it on the intended router.
6. The dashboard exposes only the server public key. The private key remains encrypted in the database and is decrypted only by the backend when building the server configuration.
7. **Regenerate keys** rotates the server keypair, updates the stored server public key in every registered WireGuard client profile, and records an audit event. Newly generated RouterOS scripts therefore contain the rotated key. Reapply each generated client script on its MikroTik and apply the new server configuration before expecting clients to reconnect; already-running peers are not changed automatically.

## L2TP/IPsec workflow

1. Open VPN → L2TP/IPsec → Server and save the server pool, endpoint, port and a strong shared IPsec secret.
2. Apply the IPsec configuration, then start strongSwan.
3. Apply the ACCEL-PPP L2TP configuration, then start L2TP. The API refuses to start/restart the L2TP listener unless strongSwan reports active.
4. Generate the MikroTik L2TP client command and run it on the intended RouterOS device.

The IPsec secret is encrypted in the application database and written to `/etc/ipsec.secrets` with mode 0600 only when the administrator applies IPsec settings. The L2TP daemon itself is not an IPsec implementation; both layers are required for L2TP/IPsec.

## SSTP workflow

1. Open VPN → SSTP → Server.
2. Save the public domain, server interface/pool, the full-chain certificate path and its separate private-key path.
3. Ensure both files already exist on Ubuntu and are readable by the ACCEL-PPP service.
4. Apply the ACCEL-PPP SSTP configuration, then start the service.
5. Generate the MikroTik SSTP client command.

Certificate issuance and renewal are not automated yet. Use a trusted certificate authority and keep private-key permissions restricted.

## Remote MikroTik onboarding (initial implementation)

- The router record stores the selected `wireguard`, `l2tp` or `sstp` protocol, reserved VPN address, encrypted client credentials, public WireGuard key, reserved API/Winbox ports, connection state and last-seen timestamp.
- `POST /api/routers/{id}/remote-vpn/provision` creates a matching `vpn_clients` record, registers a Managed NAS entry when selected, and returns a RouterOS command. The generated command adds a narrowly scoped input-chain allow rule for the configured VPN gateway and adds RADIUS configuration for Managed NAS. It deliberately leaves RouterOS API/Winbox service enablement and address allowlists unchanged, so it cannot silently expose a disabled service or overwrite an operator's existing management allowlist. Before activating remote forwarding, verify that RouterOS service address restrictions and the existing input firewall permit only trusted management sources.
- `GET /api/routers/{id}/remote-vpn` returns the non-secret provisioning state.
- A background application task checks TCP/8728 at each router's VPN address every 60 seconds. This verifies API-port reachability only; it is not a successful authenticated RouterOS API probe.
- The API and Winbox external port numbers are reserved uniquely in the database. `POST /api/routers/{id}/remote-vpn/port-forward` accepts `activate` or `deactivate`; activation requires `source_cidr` (a public trusted IPv4 CIDR), and the `remote_forward_active` field tracks successful activation. Change the allowlist only after deactivating existing forwarding. DNAT/SNAT is managed by the separate root-owned `rmp-remote-port-forward` controller. The installer only installs the controller/socket and iptables package; it adds no firewall rules and does not enable `net.ipv4.ip_forward`. An authorized operator must explicitly activate forwarding from the router list after the API-port health check reports online. Activation fails closed while IPv4 forwarding is disabled. The manager maps only the reserved external API/Winbox ports to RouterOS TCP 8728/8291, requires a trusted public source CIDR with prefix `/16` or narrower, applies that allowlist before DNAT/forwarding, SNATs replies to the configured VPN gateway address, and removes only rules tagged for that router. Do not use `0.0.0.0/0`; the API rejects unrestricted and private source networks.
- Provisioning attempts to apply the WireGuard server configuration (including the new peer), or the L2TP/IPsec and aggregate ACCEL-PPP configuration, or the aggregate ACCEL-PPP SSTP configuration immediately after saving the client. L2TP provisioning applies the strongSwan PSK configuration and checks IPsec state before restarting ACCEL-PPP; if IPsec is inactive, it saves the L2TP configuration without claiming that the tunnel service is running. For SSTP, it checks service state and restarts ACCEL-PPP only when it is already active; when the service is stopped, the API reports `configured` rather than claiming a live server. The UI confirms that a VPN service reload may briefly interrupt existing sessions. Run the MikroTik command only after the server-side state is reported as applied, or after manually starting the stopped service.
- L2TP and SSTP onboarding create a unique FreeRADIUS `radcheck` password and `radreply` fixed tunnel address, including for Monitor Only (which still needs PPP authentication). Managed NAS additionally creates a `nas` row and receives the RADIUS shared secret in the generated RouterOS command.
- Deleting the VPN client first removes any active remote forwarding rules, removes its associated RADIUS rows, clears the router's VPN allocation and attempts to reapply the server config without that client. The API reports whether server config cleanup succeeded.
- The generated command is returned only to an authorized network operator; it contains the router's private WireGuard key or SSTP/L2TP credentials and IPsec PSK, and for Managed NAS its RADIUS shared secret. Treat it as a secret and do not paste it into public logs.

## Current limits — do not treat these as completed

- The service controllers perform structural validation and safe file writes; they do not replace a real end-to-end MikroTik handshake test.
- L2TP/IPsec and SSTP do not yet have full live client/session telemetry in the dashboard.
- The VPN clients view refreshes live snapshots every 10 seconds while that view is open and estimates current WireGuard/PPP upload and download rates from successive byte-counter samples. This is a short-window dashboard estimate, not persisted rate history. Scheduled ping history is not implemented; the existing Ping button is a manual reachability test and is separate from tunnel state.
- `Managed NAS` now creates a FreeRADIUS NAS client with a generated encrypted shared secret; L2TP/SSTP credentials and fixed tunnel addresses are added to FreeRADIUS. The generated MikroTik script configures RADIUS on the router, and deleting the VPN client removes its associated RADIUS rows. `Monitor only` creates only the PPP tunnel-authentication records when required, and does not register the router as a subscriber NAS.
- The dashboard now reads WireGuard peer handshakes and RX/TX byte counters, plus active PPP sessions and accounting bytes from FreeRADIUS for L2TP/SSTP and Managed NAS. These are live snapshots; rate history, scheduled polling and full subscriber-session correlation still need implementation.
- Router polling and automatic cleanup after an unreachable router still need implementation.
- Remote forwarding requires IPv4 forwarding to be enabled explicitly by the operator and appropriate upstream AWS Security Group/network ACL access to the selected external TCP port ranges. The updater does not change either policy.
- L2TP/IPsec and WireGuard require the relevant UDP ports to be allowed by the operator in the cloud firewall/security group and host firewall. SSTP requires TCP 443. Confirm existing SSH access before changing any firewall policy.

## Security notes

- Secrets are not returned in API responses or written to audit logs.
- ACCEL-PPP config and strongSwan secrets files are written with restrictive permissions.
- The service listeners are not enabled at boot by the installer.
- Never expose `RMP_ACCEL_RADIUS_SECRET`, WireGuard private keys, or IPsec PSKs in support messages.


## Default address pools for new installations

- WireGuard: gateway `10.254.254.1/24`, client pool `10.254.254.0/24`.
- L2TP/IPsec: gateway `10.254.253.1/24`, client pool `10.254.253.0/24`.
- SSTP: shares the ACCEL-PPP gateway and pool with L2TP by default: `10.254.253.1/24`, `10.254.253.0/24`. L2TP and SSTP use one ACCEL-PPP daemon and therefore must share gateway and DNS; address allocation remains unique across both protocols.

Remote router onboarding allocates from the selected protocol saved client pool and excludes its gateway. Existing saved settings and legacy `10.99.0.0/16` forwarding state are not rewritten. The API passes the saved client pool to the forwarding controller, which validates both gateway and peer against that exact network. Legacy persisted forwarding entries without a `server_network` field retain the previous /24 or legacy /16 validation behavior.
