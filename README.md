# wg-gateway

A WireGuard VPN for reaching private servers: users add their devices,
download a ready-made config, and reach only the servers their groups have
been granted. One or more **exit nodes** carry the traffic; each runs this
app, and their databases replicate, so any node can be managed from any
other.

Built on Rails 8.1 with [vue_scaffold](Gemfile) (its screens, users, groups,
permissions, audit trail and replication) and skiplock (background jobs).

## How it works

```
 device ──WireGuard──▶ exit node ──▶ servers its user's groups have access to
 device ──WireGuard──▶ exit node ──▶ (each node enforces the same rules)
```

- **Exit nodes** run WireGuard. Every device is a peer of every node, with an
  address in each node's tunnel subnet, so a user can connect through
  whichever node is nearest or up. Each node applies only its own WireGuard
  config and iptables rules (NodeSync), rebuilt whenever something that
  affects access changes, and checked every minute.
- **Servers** are what users reach: by their own address, or, for a server
  behind NAT, through a WireGuard tunnel it runs to every node (with the
  networks behind it).
- **Access** goes from a **security group** to a **server**, and nothing
  else: Server's own vue_scaffold permission, `access`, granted to a group
  on one server (Add to / Remove from security group on the Servers menu).
  A user reaches a server only as an enabled member of an enabled group with
  enabled access to it, the server enabled. Nothing is inherited: not by the
  groups under it, not by a grant on every server. A server may be given to
  several groups, or none (then nobody reaches it).
- **Seeing is not connecting.** vue_scaffold's other permissions decide what
  someone sees and manages in the app; only access decides what they can
  connect to. A group admin can manage servers without reaching them.

## Features

- **Devices and downloads:** users add their own devices (10 each by
  default). Download gives one `.conf` per exit node, named after the node;
  Download all gives them in one zip named after the device. A user with no
  access is told so instead of getting a config that would route nothing.
  Every download is recorded in the audit trail.
- **Security groups:** a group given access gets the dashboard permission
  too. Deleting a server deletes its access grants with it; recovering it
  from the recycle bin brings them back.
- **VPN: Administrators** (seeded) manage every server and may give access
  to it; its group admins manage the groups under it, their members, and
  which servers those groups reach.
- **Home dashboard:** a user's access and tunnels (last handshake, traffic);
  for site admins, the exit nodes, replication and sign-ins too. Shown to the
  members of groups holding the dashboard permission.
- **Firewall per peer:** each device's tunnel addresses may reach only its
  user's servers, both ways; replies to closed access are cut too. Kept as
  two nftables sets per security group (its devices, its servers), replaced
  atomically: 3,000 devices and 3,000 servers in 50 groups (1.7 million
  device-server pairs) is 28,000 entries, rebuilt in under half a second.
  The exit node itself is closed to the tunnels, except at an address a
  server has on its own (the node's LAN address, for SSH, say): a
  network a group is given opens the servers behind the node, never the
  node's own services.
- **Safe subnets:** a node's tunnel subnet may not overlap another node's, a
  server's address or networks, or the replication mesh; a server's networks
  may not overlap another server's networks or address, whoever reaches them.
- **Servers behind NAT:** a server's context menu adds its tunnel, edits the
  networks behind it, and downloads its configs; each node routes those
  networks into the tunnel. Masquerade, on the tunnel, writes the PostUp
  lines that NAT the tunnels out to its LAN. See
  [A network behind NAT](#a-network-behind-nat).
- **VPN names:** each node runs a resolver (dnsmasq, on its tunnel interface
  only) answering each server's DNS name (a short field of its own, beside
  the descriptive name) in a zone (`set :vpn_dns_zone`, `vpn` by
  default), at the address that node reaches it at; other
  names are passed to the node's own DNS. A device uses it only when its
  owner ticks VPN names on it: its DNS then all goes through the node while
  connected.
- **Help pages** (`config/helps`): connecting devices on each platform, reaching
  a home server, and administering servers, who reaches them, and exit
  nodes; loaded at boot, shown in the app's Help.
- **Pritunl import:** moves users, organizations' access, servers and routes
  over from a Pritunl `mongodump` (never its keys); a dry run by default.
- **Capistrano deploy** for a fresh Debian or Ubuntu server: builds what it
  needs and sets up the exit node.

## Requirements

**An exit node** (production):

- a current Debian or Ubuntu release, and a user with sudo
- a kernel with WireGuard (5.6+, or the module), `wireguard-tools`
  (installed, or built from source by the deploy), iproute2, iptables,
  nftables (the access list: each group's devices and servers as sets, so
  it grows as devices + servers, not their product)
- a public address, and a UDP port open for WireGuard (51821 by default)
- PostgreSQL 18, Redis (cache and Action Cable), nginx, Node.js (asset
  build), Ruby 4.0 (built by the deploy when missing)

The deploy installs all of these (`cap <stage> deploy`).

**Development:**

- Ruby 4.0.10, PostgreSQL 18, Redis, Node.js
- WireGuard and passwordless sudo for the exact commands NodeSync runs, to
  sync a node locally (`bin/rails vpn:sudoers` prints them), and its route
  helper installed root-owned:
  `sudo install -o root -g root -m 0755 lib/sbin/vpn-routes /usr/local/sbin/vpn-routes`
  (the deploy installs it)

## Getting started (development)

```sh
bundle install
npm install
bin/rails db:create db:migrate db:seed
bin/rails runner 'VueScaffold::User.create!(login: "admin", name: "Administrator",
  email: "admin@example.invalid", password: "change-me-now-123", admin: true)'
bin/dev            # Rails and the Vite dev server
```

Then sign in, add an exit node (VPN → Exit nodes), and run the app as that
node so it syncs its WireGuard interface:

```sh
VPN_NODE=hub1 VPN_INTERFACE=wg-vpn0 bin/rails server
```

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `VPN_NODE` | the replication node name | the machine's key: its exit node is the one it claimed (Runs as), else the one of that name, claimed at its first sync; the node may be renamed afterwards (the deploy sets it to `vs_node`) |
| `VPN_INTERFACE` | `wg-vpn` | its WireGuard interface (not the replication mesh's `wg0`) |
| `VPN_DIR` | `storage/wireguard` | where its config and rules are written (private keys: the app's user only) |
| `VPN_MAX_DEVICES` | `10` | devices per user |
| `VPN_STALE_DAYS` | `90` | a device idle this many days is stale: flagged, its owner emailed |
| `VPN_STALE_DISABLE_DAYS` | `180` | a device idle this many days is disabled (`0`: never) |
| `VPN_CONNECTION_DAYS` | `90` | connections (Devices › Connections) kept this many days after they ended (`0`: for good) |

Replication is configured in `config/replication.yml` (see
`config/replication.yml.example`), single sign-on in `config/sso.yml` (see
`config/sso.yml.example`; none there: no single sign-on), background jobs
in `config/skiplock.yml` (see `config/skiplock.yml.example`). Each is the
server's own, not checked in: the deploy writes them from the examples the
first time.

Sign-in places ("City, Region (CC)" in the audit trail, sessions and security
emails) come from IP2Location's free DB3 LITE database, its IPv6 edition
(IPv4 and IPv6 addresses both): put an IP2Location
token in the credentials as `ip2location_token` (`bin/rails credentials:edit`).
Each node fetches its own copy into `storage/ip2location/` within a day, then
monthly (`UpdateGeoIPJob`). Without a token, no places are shown.

## Deploying

Describe each exit node in `config/deploy/<stage>.rb` (examples in
`config/deploy/production.rb`):

```ruby
server 'node1.vpn.example.org', user: 'vpn', roles: %i[app db web], vs_node: 'node1', mesh: '10.77.0.1',
       vpn: { name: 'helsinki', endpoint: 'node1.vpn.example.org', port: 51821,
              tunnel_ipv4: '10.100.0.0/16', ipv4: '203.0.113.10', dns: %w[1.1.1.1] }
```

Give each node a tunnel subnet of its own (10.100.0.0/16, 10.101.0.0/16,
...). Leave out `mesh:` on a single server: replication stays off. Then:

```sh
cap production deploy     # VPN_REPO_URL=... to deploy from another repository
```

The first deploy asks for the database settings, uploads
`config/master.key`, and writes `config/sso.yml` commented out (fill in its
providers in `shared/config/sso.yml`, then restart; a node added later gets
a copy of another node's, once: a server's own providers are never
replaced); it creates the exit node from `vpn:` once (change it in
the app afterwards), installs NodeSync's sudo rules, and runs puma and the
replicator as systemd services behind nginx (a self-signed certificate until
you replace it). Open TCP 80 and 443 and the node's UDP port in your
provider's firewall.

A deploy restarts puma one node at a time, hot (its socket kept open, so
requests wait while the release boots rather than fail), each serving again
before the next. Where a node's puma doesn't answer, its nginx passes the
request over the mesh to another node's (TCP 8080 on the mesh addresses,
allowed only from the other nodes; `set :nginx_mesh_port` to change it), so
one node's puma down is not an error for the visitor. A node edited by hand
keeps its `shared/nginx/vpn.conf` (the template's beside it as
`vpn.conf.new`); `FORCE=1` replaces it.

## A network behind NAT

A home or office network reaches the VPN through a machine there that
connects out to every exit node; no port is opened on its side. Like any
server, it's reached by the groups given access to it, and whoever reaches
it may download its tunnel (its private key included): give it to a group of
only the people who may run it.

1. **Security → Groups**, e.g. "Home network", under VPN: Administrators,
   with its owner as a member.
2. **Servers → New**, e.g. "home-server", with no address, then **Add to
   security group** on its context menu, picking that group.
3. On the server's context menu: **Add tunnel (behind NAT)**, then **Edit
   tunnel (behind NAT)** to set its allowed IPs: the networks behind it.
   Prefer single hosts (`192.168.201.10/32`) or an unusual range: a common
   one (`192.168.1.0/24`) clashes with the users' own local networks.
4. **Download tunnel** (the owner, on the server's context menu): a zip with
   one `.conf` per exit node.
5. On the machine (Linux), run them all at once, so users reach it through
   whichever node they connect to:

   ```sh
   sudo cp *.conf /etc/wireguard/
   sudo systemctl enable --now wg-quick@hub1 wg-quick@hub2 wg-quick@hub3
   ```

   They don't clash: each routes only its own node's tunnel subnet, and
   carries no DNS or listen port. (The WireGuard apps for Windows, macOS and
   phones run one tunnel at a time: use Linux, or a router that runs several
   WireGuard interfaces, such as OpenWrt, pfSense or OPNsense.)
6. If the networks behind it are other machines, let it forward to them, and
   masquerade the tunnels' traffic so replies come back (or route the exit
   nodes' subnets to it on the home router):

   ```sh
   echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/90-vpn.conf
   sudo sysctl -p /etc/sysctl.d/90-vpn.conf
   sudo iptables -t nat -A POSTROUTING -s 10.100.0.0/16 -d 192.168.201.0/24 -j MASQUERADE  # each node's subnet
   ```
7. Users with access download their devices' configs again: those now route
   the networks too.

## Importing from Pritunl

```sh
mongodump --db pritunl --out dump        # on the Pritunl server
bin/rails vpn:import:pritunl DUMP=dump/pritunl            # dry run: a report
bin/rails vpn:import:pritunl DUMP=dump/pritunl APPLY=1    # writes it
```

| Pritunl | Becomes |
| --- | --- |
| server | a security group "VPN: <server>" |
| organization on a server | its users in that server's group |
| route | a server per address, given to the group of every server routing to it |
| user | a user (no password: they set one), by login or email |
| enabled super user | a site admin, when it matches exactly one user |

Not imported, and listed in the report: client-to-client and full-tunnel
routes, Pritunl's hosts (they aren't exit nodes) and its user groups. Users
without an email get a placeholder address and no group. Running it again
adds only what's missing.

## Tasks

| Task | |
| --- | --- |
| `bin/rails vpn:import:pritunl` | import a Pritunl dump (above) |
| `bin/rails vpn:sudoers` | the sudo rules this node's sync needs (exact commands, no wildcards: made from the node's address, MTU and paths, so run it again after changing them) |
| `bin/rails test` | the test suite |

## Not supported

- Full-tunnel VPN (all of a device's traffic through a node) and
  client-to-client traffic: the VPN routes only to granted servers.
- Grants to a single user: access is always group → server.
