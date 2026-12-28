# The VPN's own tables, a WireGuard hub-and-spoke network:
#
#   teams              servers grouped (a team's, a site's): access is granted
#                      to a whole team (every server in it, those added later
#                      too) or to one server
#   team_servers       which servers are in which teams: a server may be in
#                      several teams, or none
#   servers            the resources users reach. Every exit node's public
#                      address is allowed in their firewalls, so any node
#                      reaches a server at its own ipv4 / ipv6; a server
#                      behind NAT (none of its own) peers with the nodes
#                      instead, and is reached at its tunnel address on each;
#                      a host on the network behind it may be a server of its
#                      own (via_server: reached through that tunnel)
#   nodes              the hubs (exit nodes): each runs one WireGuard interface,
#                      hands out tunnel addresses from its own subnets, and
#                      restricts what each peer may reach with iptables
#   wireguard_configs  one WireGuard identity (a key pair) of a Node (its
#                      interface), a Server (behind NAT) or a VueScaffold::User
#                      (one per device)
#   wireguard_peers    a config on one node: its tunnel addresses there. A
#                      user's device is a peer of every node: its download
#                      holds one tunnel per node, with the same key pair
#   wireguard_sessions a peer's connections: when it connected to its node and
#                      disconnected, from where, and its traffic meanwhile
#                      (NodeSync: each node its own peers'; kept a while)
#   node_usages        each exit node's traffic and peak connections, an hour a row
#   access_notices     what each user was last told they reach (an email when
#                      it changes, an hour after the last change)
#   access_paths       (a view) every way a user reaches a server
#   access_routes      which users reach which servers: a grant of one team
#                      (every server in it) to one group (its enabled
#                      members): a user reaches a server only through a
#                      group, and only through a team the server is in
#
# How access is enforced: a node's iptables rules allow, for each user peer's
# tunnel addresses, only the addresses of the servers its user was granted
# (a server's ipv4 / ipv6, or its tunnel address on that node), and drop the
# rest. They hold because a tunnel address belongs to one peer on a node
# (unique) and WireGuard takes a peer's packets only from its own addresses:
# a user's peer is given no allowed_ips beyond them (a check below). The
# AllowedIPs in a user's download are the same routes, for routing only.
#
# vue_scaffold's permissions (admin.permissions) stay for administration only:
# who may manage servers, nodes and their access_routes (a team admin, its
# team's servers), not who may reach them.
#
# Keys are secrets: private_key and preshared_key hold Active Record
# encryption's ciphertext (text) and are kept out of the audit trail
# (scaffold secrets).
#
# Primary keys are UUIDv7, like the platform tables. The audited tables have
# the gem's __vs_data__ column from the start (VueScaffold::Auditable).
#
# Until the initial release, schema changes are folded into this migration.
class CreateVPNSchema < ActiveRecord::Migration[8.1]
  CONFIGURABLE_TYPES = %w[Node Server VueScaffold::User].freeze

  def change
    uuidv7 = VueScaffold::AuditPartitions.uuidv7_sql(connection)

    create_table :teams, id: :uuid, default: -> { uuidv7 } do |t|
      t.string :name, null: false
      t.string :description
      t.boolean :enabled, null: false, default: true # off: none of its servers is reached
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {} # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false
    end
    add_index :teams, :name, unique: true
    add_index :teams, :enabled

    create_table :servers, id: :uuid, default: -> { uuidv7 } do |t|
      t.string :name, null: false
      t.string :description
      t.boolean :enabled, null: false, default: true
      t.inet :ipv4 # the addresses the nodes reach it at; none behind NAT (its tunnel addresses then)
      t.inet :ipv6
      t.string :dns_name # its name in the nodes' resolver (VPN names: <dns_name>.<zone>); none: not named
      t.references :via_server, type: :uuid, index: true, foreign_key: { to_table: :servers, on_delete: :restrict } # reached through that server's tunnel (behind NAT): its address in the networks behind it
      t.string :monitor # how each exit node checks it answers (VPNAlerts.reachability): ping, or tcp (a connect to monitor_port); none: not checked
      t.integer :monitor_port
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {} # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint "dns_name IS NULL OR dns_name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'", name: 'servers_dns_name_format'
      t.check_constraint 'ipv4 IS NULL OR family(ipv4) = 4', name: 'servers_ipv4_family'
      t.check_constraint 'ipv6 IS NULL OR family(ipv6) = 6', name: 'servers_ipv6_family'
      t.check_constraint 'via_server_id IS NULL OR via_server_id <> id', name: 'servers_via_other'
      t.check_constraint "monitor IS NULL OR monitor IN ('ping', 'tcp')", name: 'servers_monitor_kind'
      t.check_constraint "(monitor IS NOT DISTINCT FROM 'tcp') = (monitor_port IS NOT NULL) AND (monitor_port IS NULL OR monitor_port BETWEEN 1 AND 65535)", name: 'servers_monitor_port'
    end
    add_index :servers, :name, unique: true
    add_index :servers, :dns_name, unique: true # (one server a name: NULLs apart)
    add_index :servers, :enabled
    add_index :servers, :created_at
    add_index :servers, :updated_at
    add_index :servers, :ipv4
    add_index :servers, :ipv6

    # a server in a team: a server may be in several teams (or none), and a
    # team route reaches every server in it
    create_table :team_servers, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :team, type: :uuid, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.references :server, type: :uuid, null: false, index: true, foreign_key: { on_delete: :cascade }
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {} # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false
    end
    add_index :team_servers, %i[team_id server_id], unique: true # (once a pair; a team's servers)
    add_index :team_servers, :created_at
    add_index :team_servers, :updated_at

    create_table :nodes, id: :uuid, default: -> { uuidv7 } do |t|
      t.string :name, null: false
      t.string :instance                                  # the machine it runs on: the key its app runs as (VPN_NODE: the deploy's vs_node), set once; so the name can change
      t.string :description
      t.boolean :enabled, null: false, default: true
      t.string :endpoint, null: false                     # host name or address the peers dial (Endpoint = endpoint:listen_port)
      t.integer :listen_port, null: false, default: 51821 # (51820: vue_scaffold replication's mesh)
      t.inet :ipv4                                        # public addresses: the ones the servers allow
      t.inet :ipv6
      t.cidr :tunnel_ipv4                                 # the subnet its peers' addresses come from (10.10.0.0/24);
      t.cidr :tunnel_ipv6                                 # its own address is the first host (10.10.0.1, fd10:10::1)
      t.inet :dns, array: true, null: false, default: [] # DNS pushed to its clients
      t.integer :mtu
      t.datetime :synced_at                               # its peers and iptables rules last applied (a skiplock job)
      t.text :sync_error                                  # the last sync's failure; none when it worked
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {}      # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint "name ~ '^[a-z0-9_]{1,15}$'", name: 'nodes_name_format' # (a device's tunnel file, <name>.conf: wg-quick's interface name, 15 at most)
      t.check_constraint "name !~ '^(con|prn|aux|nul|com[1-9]|lpt[1-9])$'", name: 'nodes_name_windows' # (names Windows keeps: its WireGuard refuses them)
      t.check_constraint 'listen_port BETWEEN 1 AND 65535', name: 'nodes_listen_port_range'
      t.check_constraint 'mtu IS NULL OR mtu BETWEEN 1280 AND 9000', name: 'nodes_mtu_range'
      t.check_constraint 'ipv4 IS NULL OR family(ipv4) = 4', name: 'nodes_ipv4_family'
      t.check_constraint 'ipv6 IS NULL OR family(ipv6) = 6', name: 'nodes_ipv6_family'
      # room for the node and its peers (a cidr has no host bits: PostgreSQL checks that)
      t.check_constraint 'tunnel_ipv4 IS NULL OR (family(tunnel_ipv4) = 4 AND masklen(tunnel_ipv4) BETWEEN 8 AND 30)',
                         name: 'nodes_tunnel_ipv4_subnet'
      t.check_constraint 'tunnel_ipv6 IS NULL OR (family(tunnel_ipv6) = 6 AND masklen(tunnel_ipv6) BETWEEN 48 AND 126)',
                         name: 'nodes_tunnel_ipv6_subnet'
      t.check_constraint 'tunnel_ipv4 IS NOT NULL OR tunnel_ipv6 IS NOT NULL', name: 'nodes_tunnel_present'
    end
    add_index :nodes, :name, unique: true
    add_index :nodes, :instance, unique: true # (one node per machine)
    add_index :nodes, %i[endpoint listen_port], unique: true
    add_index :nodes, :enabled
    add_index :nodes, :created_at
    add_index :nodes, :updated_at
    # two hubs never hand out the same addresses
    add_exclusion_constraint :nodes, 'tunnel_ipv4 inet_ops WITH &&', using: :gist, name: 'nodes_tunnel_ipv4_excl'
    add_exclusion_constraint :nodes, 'tunnel_ipv6 inet_ops WITH &&', using: :gist, name: 'nodes_tunnel_ipv6_excl'

    create_table :wireguard_configs, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :configurable, polymorphic: true, type: :uuid, null: false, index: false
      t.string :name                                  # a user's device ("laptop"); none for nodes and servers
      t.boolean :enabled, null: false, default: true
      t.string :public_key, null: false               # base64, 44 characters
      t.text :private_key, null: false                # secret (encrypted): the download holds it, and a node's interface
      t.cidr :allowed_ips, array: true, null: false, default: [] # a server's networks behind it (its LAN), routed to it on every node
      t.integer :persistent_keepalive                 # seconds (a peer behind NAT: 25)
      t.boolean :masquerade, null: false, default: false # a server's: its download's PostUp NATs the tunnels out to its LAN
      t.boolean :vpn_dns, null: false, default: false    # a device's: its DNS the exit node's resolver (the servers' names)
      t.datetime :expires_at                          # a device may be time-limited
      # a device's housekeeping (DeviceHousekeeping): the expiry reminder last
      # sent ("<expires_at epoch>/<days before>"), the stale warning sent, when
      # it was disabled for being stale, and when its owner enabled it again
      # (its idle time counted from then)
      t.string :expiry_reminded
      t.datetime :stale_notified_at
      t.datetime :stale_disabled_at
      t.datetime :kept_at
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {}  # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint "configurable_type IN (#{CONFIGURABLE_TYPES.map { "'#{it}'" }.join(', ')})",
                         name: 'wireguard_configs_configurable_type'
      # a user's devices are named; a node or a server has one config
      t.check_constraint "(configurable_type = 'VueScaffold::User') = (name IS NOT NULL)", name: 'wireguard_configs_name'
      # only a server routes more than its own addresses: a user's peer must
      # not, or it could send from addresses the iptables rules don't know
      t.check_constraint "configurable_type = 'Server' OR allowed_ips = '{}'", name: 'wireguard_configs_allowed_ips'
      t.check_constraint "configurable_type = 'Server' OR NOT masquerade", name: 'wireguard_configs_masquerade'
      t.check_constraint "configurable_type = 'VueScaffold::User' OR NOT vpn_dns", name: 'wireguard_configs_vpn_dns'
      t.check_constraint 'length(public_key) = 44', name: 'wireguard_configs_public_key_length'
      t.check_constraint 'persistent_keepalive IS NULL OR persistent_keepalive BETWEEN 1 AND 65535',
                         name: 'wireguard_configs_keepalive_range'
    end
    add_index :wireguard_configs, %i[configurable_type configurable_id name], unique: true, nulls_not_distinct: true,
                                  name: 'index_wireguard_configs_unique_name'
    add_index :wireguard_configs, :public_key, unique: true
    add_index :wireguard_configs, :enabled
    add_index :wireguard_configs, :expires_at
    add_index :wireguard_configs, :created_at
    add_index :wireguard_configs, :updated_at

    # a config's peer on one node (a node's own config has none: its address
    # is the first host of the node's tunnel subnets)
    create_table :wireguard_peers, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :wireguard_config, type: :uuid, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.references :node, type: :uuid, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.inet :ipv4                                    # its tunnel addresses there (Address), in the node's subnets:
      t.inet :ipv6                                    # the source the node's iptables rules match
      t.text :preshared_key                           # secret (encrypted)
      t.datetime :last_handshake_at                   # from the node (wg show dump), synced by a skiplock job
      t.bigint :rx_bytes, null: false, default: 0
      t.bigint :tx_bytes, null: false, default: 0
      # its config as its owner last downloaded it (ConfigReminder): when, a
      # digest of all but its routes (keys, addresses, endpoint, DNS, MTU),
      # and its routes (AllowedIPs); a reminder to download it again, once
      # for each change that leaves the device missing something (the digest
      # of what it's missing)
      t.datetime :downloaded_at
      t.string :downloaded_digest
      t.string :downloaded_routes, array: true, null: false, default: []
      t.string :reminded_digest
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {}  # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint 'ipv4 IS NULL OR (family(ipv4) = 4 AND masklen(ipv4) = 32)', name: 'wireguard_peers_ipv4_host'
      t.check_constraint 'ipv6 IS NULL OR (family(ipv6) = 6 AND masklen(ipv6) = 128)', name: 'wireguard_peers_ipv6_host'
      t.check_constraint 'ipv4 IS NOT NULL OR ipv6 IS NOT NULL', name: 'wireguard_peers_address_present'
    end
    add_index :wireguard_peers, %i[wireguard_config_id node_id], unique: true # one peer per node
    add_index :wireguard_peers, %i[node_id ipv4], unique: true # an address is one peer's on a node
    add_index :wireguard_peers, %i[node_id ipv6], unique: true
    add_index :wireguard_peers, :last_handshake_at
    add_index :wireguard_peers, :created_at
    add_index :wireguard_peers, :updated_at

    # a peer's connection to its node (NodeSync, each minute: opened when it
    # connects, closed when it hasn't had a handshake for Node::CONNECTED_WITHIN):
    # when, from where (its endpoint, and its place by GeoIP), its traffic
    # (the counters at the start; the difference at the end). Kept after its
    # device is deleted (its peer, node: NULL; its label says whose it was),
    # for the history; deleted after a while (DeviceHousekeeping)
    create_table :wireguard_sessions, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :wireguard_peer, type: :uuid, index: false, foreign_key: { on_delete: :nullify }
      t.references :node, type: :uuid, index: false, foreign_key: { on_delete: :nullify }
      t.string :label, null: false                    # the device or server's, when it connected ("Alice: laptop")
      t.inet :endpoint                                # where it connected from (WireGuard's endpoint, no port)
      t.string :location                              # its place (GeoIP): "City, Region (CC)"
      t.datetime :started_at, null: false             # its first handshake
      t.datetime :ended_at                            # its last handshake (it went within Node::CONNECTED_WITHIN); NULL: connected
      t.bigint :rx_start, null: false, default: 0     # the node's counters when it connected
      t.bigint :tx_start, null: false, default: 0
      t.bigint :rx_bytes, null: false, default: 0     # its traffic meanwhile (at the end)
      t.bigint :tx_bytes, null: false, default: 0
      t.timestamps null: false

      t.check_constraint 'ended_at IS NULL OR ended_at >= started_at', name: 'wireguard_sessions_ended_after_started'
    end
    add_index :wireguard_sessions, %i[wireguard_peer_id started_at]
    add_index :wireguard_sessions, %i[node_id ended_at] # (a node's open ones, each minute; its foreign key's)
    add_index :wireguard_sessions, :started_at
    add_index :wireguard_sessions, :ended_at
    add_index :wireguard_sessions, :created_at
    add_index :wireguard_sessions, :updated_at

    # a grant: one team (every server in it, those added later too) to one
    # group (vue_scaffold's: its enabled members); a deleted team or group
    # takes its routes
    create_table :access_routes, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :team, type: :uuid, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.uuid :group_id, null: false
      t.boolean :enabled, null: false, default: true
      t.string :description                          # why it was granted (a ticket, a project)
      t.datetime :starts_at                          # none: from now
      t.datetime :expires_at                         # none: until revoked
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {} # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint 'expires_at IS NULL OR starts_at IS NULL OR expires_at > starts_at', name: 'access_routes_period'
    end
    add_index :access_routes, %i[team_id group_id], unique: true # (one route a pair; a team's routes)
    add_index :access_routes, :group_id # a user's servers (their groups')
    add_foreign_key :access_routes, "#{platform_schema}.groups", column: :group_id, on_delete: :cascade
    add_index :access_routes, :enabled
    add_index :access_routes, :expires_at
    add_index :access_routes, :created_at
    add_index :access_routes, :updated_at

    # each exit node's usage, an hour a row (NodeUsage: Home's Usage): the
    # traffic through it in that hour (every tunnel's, devices' and servers'
    # behind NAT) and the most devices and servers connected at once;
    # written by the node's own sync when the hour is over (one write an hour)
    create_table :node_usages, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :node, type: :uuid, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.datetime :hour, null: false                  # its start
      t.bigint :rx_bytes, null: false, default: 0    # received from the tunnels' far ends
      t.bigint :tx_bytes, null: false, default: 0    # sent to them
      t.integer :devices_peak, null: false, default: 0
      t.integer :servers_peak, null: false, default: 0
      t.timestamps null: false
    end
    add_index :node_usages, %i[node_id hour], unique: true # (an hour once a node; a node's)
    add_index :node_usages, :hour
    add_index :node_usages, :created_at
    add_index :node_usages, :updated_at

    # what a user was last told they reach (AccessNotice): the servers in
    # their last email (or found when the notices began: none sent for those),
    # the servers they reached at the last check and when that last changed
    # (an email waits for an hour without changes: one for a burst of them)
    create_table :access_notices, id: :uuid, default: -> { uuidv7 } do |t|
      t.uuid :user_id, null: false
      t.uuid :notified_server_ids, array: true, null: false, default: []
      t.string :seen_digest                          # the servers reached at the last check (a digest)
      t.datetime :changed_at                         # when that last changed (NULL: as notified)
      t.datetime :notified_at                        # the last email
      t.timestamps null: false
    end
    add_index :access_notices, :user_id, unique: true
    add_foreign_key :access_notices, "#{platform_schema}.users", column: :user_id, on_delete: :cascade
    add_index :access_notices, :created_at
    add_index :access_notices, :updated_at

    # every way a user reaches a server (AccessPath, VPN › Access): through
    # one group's access route to one team the server is in, with what stops
    # it if anything does (the rules the exit nodes apply: AccessRoute,
    # Server.accessible_by). A view: each node's own, over the replicated
    # tables (replication leaves views alone)
    reversible do |dir|
      dir.up { execute ACCESS_PATHS_VIEW.call(platform_schema) }
      dir.down { execute 'DROP VIEW access_paths' }
    end
  end

  ACCESS_PATHS_VIEW = lambda do |schema|
    <<~SQL
      CREATE VIEW access_paths AS
      SELECT md5(r.id::text || m.user_id::text || ts.server_id::text)::uuid AS id,
             m.user_id, ts.server_id, r.team_id, r.group_id, r.id AS access_route_id,
             r.starts_at, r.expires_at,
             CASE WHEN NOT u.enabled THEN 'user disabled'
                  WHEN NOT m.enabled THEN 'membership disabled'
                  WHEN NOT g.enabled THEN 'group disabled'
                  WHEN NOT r.enabled THEN 'route disabled'
                  WHEN r.starts_at > (now() AT TIME ZONE 'UTC') THEN 'not started'
                  WHEN r.expires_at <= (now() AT TIME ZONE 'UTC') THEN 'expired'
                  WHEN NOT t.enabled THEN 'team disabled'
                  WHEN NOT s.enabled THEN 'server disabled'
                  ELSE 'active' END AS status
      FROM access_routes r
      JOIN #{schema}.groups g ON g.id = r.group_id
      JOIN #{schema}.memberships m ON m.group_id = r.group_id
      JOIN #{schema}.users u ON u.id = m.user_id
      JOIN teams t ON t.id = r.team_id
      JOIN team_servers ts ON ts.team_id = r.team_id
      JOIN servers s ON s.id = ts.server_id
    SQL
  end

  private

  def platform_schema = (defined?(VueScaffold::SCHEMA) ? VueScaffold::SCHEMA : 'admin')
end
