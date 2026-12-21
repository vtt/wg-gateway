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
 device ──WireGuard──▶ exit node ──▶ servers of the teams its user's groups reach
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
- **Teams** group servers. A server may be in several teams, or none (then
  nobody reaches it).
- **Access** goes from a **group** to a **team**, and nothing else: a user
  reaches a server only as an enabled member of an enabled group with an
  active access route to an enabled team the server is in. Access routes can
  start and expire at set times, and carry the reason they were granted.
- **Seeing is not connecting.** vue_scaffold's permissions decide what
  someone sees and manages in the app; access routes decide what they can
  connect to. A group admin can manage a team without reaching its servers.

## Features

- **Devices and downloads:** users add their own devices (10 each by
  default). Download gives one `.conf` per exit node, named after the node;
  Download all gives them in one zip named after the device. A user with no
  access is told so instead of getting a config that would route nothing.
  Every download is recorded in the audit trail.
- **Security groups:** a team's context menu creates "VPN Team: <team>",
  with read on the team, the dashboard, and an access route to the team, in
  one step.
- **VPN: Administrators** (seeded) manage every team, server and access
  route; its group admins manage the members of the groups under it.
- **Home dashboard:** a user's access and tunnels (last handshake, traffic);
  for site admins, the exit nodes, replication and sign-ins too. Shown to the
  members of groups holding the dashboard permission.
- **Firewall per peer:** each device's tunnel addresses may reach only its
  user's servers, both ways; replies to closed access are cut too.
- **Safe subnets:** a node's tunnel subnet may not overlap another node's, a
  server's address or networks, or the replication mesh.
- **Pritunl import:** moves users, organizations' access, servers and routes
  over from a Pritunl `mongodump` (never its keys); a dry run by default.
- **Capistrano deploy** for a fresh Debian or Ubuntu server: builds what it
  needs and sets up the exit node.

## Requirements

**An exit node** (production):

- a current Debian or Ubuntu release, and a user with sudo
- a kernel with WireGuard (5.6+, or the module), `wireguard-tools`
  (installed, or built from source by the deploy), iproute2, iptables
- a public address, and a UDP port open for WireGuard (51821 by default)
- PostgreSQL 18, Redis (cache and Action Cable), nginx, Node.js (asset
  build), Ruby 4.0 (built by the deploy when missing)

The deploy installs all of these (`cap <stage> deploy`).

**Development:**

- Ruby 4.0.10, PostgreSQL 18, Redis, Node.js
- WireGuard and passwordless sudo for the exact commands NodeSync runs, to
  sync a node locally (`bin/rails vpn:sudoers` prints them)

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
| `VPN_NODE` | the replication node name | the exit node this instance runs as |
| `VPN_INTERFACE` | `wg-vpn` | its WireGuard interface (not the replication mesh's `wg0`) |
| `VPN_DIR` | `storage/wireguard` | where its config and rules are written (private keys: the app's user only) |
| `VPN_MAX_DEVICES` | `10` | devices per user |

Replication is configured in `config/replication.yml` (see
`config/replication.yml.example`), single sign-on in `config/sso.yml` (see
`config/sso.yml.example`; none there: no single sign-on), background jobs
in `config/skiplock.yml` (see `config/skiplock.yml.example`). Each is the
server's own, not checked in: the deploy writes them from the examples the
first time.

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
providers in `shared/config/sso.yml`, then restart); it creates the exit node from `vpn:` once (change it in
the app afterwards), installs NodeSync's sudo rules, and runs puma and the
replicator as systemd services behind nginx (a self-signed certificate until
you replace it). Open TCP 80 and 443 and the node's UDP port in your
provider's firewall.

## Importing from Pritunl

```sh
mongodump --db pritunl --out dump        # on the Pritunl server
bin/rails vpn:import:pritunl DUMP=dump/pritunl            # dry run: a report
bin/rails vpn:import:pritunl DUMP=dump/pritunl APPLY=1    # writes it
```

| Pritunl | Becomes |
| --- | --- |
| server | a team, and its security group "VPN Team: <team>" |
| organization on a server | its users in that team's group |
| route | a server per address, in every team routing to it |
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
| `bin/rails vpn:sudoers` | the sudo rules this node's sync needs (exact commands) |
| `bin/rails test` | the test suite |

## Not supported

- Full-tunnel VPN (all of a device's traffic through a node) and
  client-to-client traffic: the VPN routes only to granted servers.
- Grants to a single user or a single server: access is always group → team.
