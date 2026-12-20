# The VPN's own tables, a WireGuard hub-and-spoke network:
#
#   servers            the resources users reach. Every exit node's public
#                      address is allowed in their firewalls, so any node
#                      reaches a server at its own ipv4 / ipv6; a server
#                      behind NAT (none of its own) peers with the nodes
#                      instead, and is reached at its tunnel address on each
#   nodes              the hubs (exit nodes): each runs one WireGuard interface,
#                      hands out tunnel addresses from its own subnets, and
#                      restricts what each peer may reach with iptables
#   wireguard_configs  one WireGuard identity (a key pair) of a Node (its
#                      interface), a Server (behind NAT) or a VueScaffold::User
#                      (one per device)
#   wireguard_peers    a config on one node: its tunnel addresses there. A
#                      user's device is a peer of every node: its download
#                      holds one tunnel per node, with the same key pair
#   server_accesses    which users reach which servers: a grant to one user,
#                      or to a group (its enabled members)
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
# who may manage servers, nodes and their server_accesses (a team admin, its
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

    create_table :servers, id: :uuid, default: -> { uuidv7 } do |t|
      t.string :name, null: false
      t.string :description
      t.boolean :enabled, null: false, default: true
      t.inet :ipv4 # the addresses the nodes reach it at; none behind NAT (its tunnel addresses then)
      t.inet :ipv6
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {} # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint 'ipv4 IS NULL OR family(ipv4) = 4', name: 'servers_ipv4_family'
      t.check_constraint 'ipv6 IS NULL OR family(ipv6) = 6', name: 'servers_ipv6_family'
    end
    add_index :servers, :name, unique: true
    add_index :servers, :enabled
    add_index :servers, :created_at
    add_index :servers, :updated_at
    add_index :servers, :ipv4
    add_index :servers, :ipv6

    create_table :nodes, id: :uuid, default: -> { uuidv7 } do |t|
      t.string :name, null: false
      t.string :description
      t.boolean :enabled, null: false, default: true
      t.string :endpoint, null: false                     # host name or address the peers dial (Endpoint = endpoint:listen_port)
      t.string :replication_node                          # the app instance running on it: its replication name (config/replication.yml node:)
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
    add_index :nodes, %i[endpoint listen_port], unique: true
    add_index :nodes, :replication_node, unique: true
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
      t.datetime :expires_at                          # a device may be time-limited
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

    # a grant: one user, or one group (vue_scaffold's, in its schema), to one
    # server; real foreign keys, so a deleted user, group or server takes its
    # grants with it
    create_table :server_accesses, id: :uuid, default: -> { uuidv7 } do |t|
      t.references :server, type: :uuid, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.uuid :user_id
      t.uuid :group_id
      t.boolean :enabled, null: false, default: true
      t.string :description                          # why it was granted (a ticket, a project)
      t.datetime :starts_at                          # none: from now
      t.datetime :expires_at                         # none: until revoked
      t.integer :lock_version, null: false, default: 0
      t.jsonb :__vs_data__, null: false, default: {} # who created / updated it (VueScaffold::Auditable)
      t.timestamps null: false

      t.check_constraint 'num_nonnulls(user_id, group_id) = 1', name: 'server_accesses_one_grantee'
      t.check_constraint 'expires_at IS NULL OR starts_at IS NULL OR expires_at > starts_at', name: 'server_accesses_period'
    end
    add_foreign_key :server_accesses, "#{platform_schema}.users", column: :user_id, on_delete: :cascade
    add_foreign_key :server_accesses, "#{platform_schema}.groups", column: :group_id, on_delete: :cascade
    add_index :server_accesses, %i[server_id user_id], unique: true, where: 'user_id IS NOT NULL'
    add_index :server_accesses, %i[server_id group_id], unique: true, where: 'group_id IS NOT NULL'
    add_index :server_accesses, :user_id   # a user's servers (with their groups')
    add_index :server_accesses, :group_id
    add_index :server_accesses, :enabled
    add_index :server_accesses, :expires_at
    add_index :server_accesses, :created_at
    add_index :server_accesses, :updated_at
  end

  private

  def platform_schema = (defined?(VueScaffold::SCHEMA) ? VueScaffold::SCHEMA : 'admin')
end
