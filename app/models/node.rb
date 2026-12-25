# An exit node: a hub of the WireGuard network. It runs one interface (its
# wireguard_config's key pair), has every other config as a peer (one
# wireguard_peer each, with addresses from its tunnel subnets), and lets each
# user's peer reach only the servers they were granted (team_access: the
# access list NodeSync applies).
#
# Its own tunnel addresses are the first host of its subnets (10.10.0.1); its
# peers get 2 and up, the same host number in both subnets (10.10.0.7 and
# fd10:10::7).
class Node < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  has_one :wireguard_config, as: :configurable, dependent: :destroy # its interface's key pair
  has_many :wireguard_peers, inverse_of: :node, dependent: :destroy
  has_many :node_usages, dependent: nil # (its hours: the foreign key takes them with it)

  scope :enabled, -> { where(enabled: true) }
  # the nodes whose tunnel subnets overlap network (a CIDR: one holds the other)
  scope :overlapping, ->(network) { where('nodes.tunnel_ipv4 && CAST(:network AS inet) OR nodes.tunnel_ipv6 && CAST(:network AS inet)', network: network.to_s) }

  # (the name its app instance runs as, and its devices' tunnel file, <name>.conf:
  # wg-quick names the interface after it, Linux's limit 15 characters)
  validates :name, presence: true, uniqueness: true, format: { with: /\A[a-z0-9_]{1,15}\z/, message: 'is lowercase letters, digits and _ (at most 15): the tunnel\'s name on devices' }
  # (and never a name Windows keeps for its devices: its WireGuard refuses
  # such a tunnel, whatever the letters' case)
  WINDOWS_RESERVED = %w[con prn aux nul] + (1..9).flat_map { [ "com#{it}", "lpt#{it}" ] }
  validates :name, exclusion: { in: WINDOWS_RESERVED, message: 'is a name Windows keeps for a device: its WireGuard refuses the tunnel' }
  validates :instance, uniqueness: true, allow_nil: true # (one node per machine)
  validates :endpoint, presence: true
  validates :listen_port, numericality: { only_integer: true, in: 1..65_535 }
  validates :mtu, numericality: { only_integer: true, in: 1280..9000 }, allow_nil: true
  validate :tunnel_subnets
  validate :tunnel_subnets_apart

  after_create :provision

  def self.vs_untracked_columns = %w[synced_at sync_error]

  # The node this app instance runs on, found by the machine's own key, not
  # its name (which admins may change): VPN_NODE (the deploy sets it: the
  # server's vs_node), else its replication node name (config/replication.yml
  # node:); nil on an instance that runs on no node. A node not yet claimed
  # by a machine (instance: none: made in the app, or before instances) is
  # found by its name, and claimed by its first sync (claim!), so it may be
  # renamed afterwards.
  def self.local_name = ENV['VPN_NODE'].presence || VueScaffold::Replication.settings&.node
  def self.local
    key = local_name or return
    find_by(instance: key) || where(instance: nil).find_by(name: key)
  end

  # this machine's node from now on, whatever it's renamed to (the machine's
  # own write, from its sync or its deploy). instance is unique across the
  # cluster: claimed there first, as a save would (a cluster refuses it
  # unclaimed), and refused if another node holds it
  def claim!(key = self.class.local_name)
    return self if instance == key || key.blank?

    VueScaffold.trusted_write do
      self.class.transaction do
        self.instance = key
        result = VueScaffold::Replication::Claiming.claim_records!(self.class, [ self ])
        raise ActiveRecord::RecordNotUnique, "node instance #{key} is another node's (#{result[:status]})" if result[:refused]

        update_columns(instance: key)
      end
    end
    self
  end

  # a device connected: its handshake within this (WireGuard renews it every
  # 2 minutes while traffic flows)
  CONNECTED_WITHIN = 3.minutes

  # what each connected peer is: a user's device, a server behind NAT
  CONNECTED_KINDS = { 'VueScaffold::User' => :devices, 'Server' => :servers }.freeze

  # { node id => peers connected now }: devices and servers behind NAT
  # (connected_by_kind, added up)
  def self.connected_counts(sync: nil) = connected_by_kind(sync:).transform_values { it.values.sum }

  # { node id => { devices: n, servers: n } } connected now: this app's own
  # node live from WireGuard (one `wg show dump`, nothing written); the other
  # nodes from the handshakes their syncs recorded (every NodeSync::STATS_EVERY:
  # a peer stays counted that long longer, never dropping out between two
  # records). Its own from the database too when WireGuard can't be read.
  def self.connected_by_kind(sync: nil)
    counts = {}
    WireguardPeer.joins(:wireguard_config).where(last_handshake_at: (NodeSync::STATS_EVERY + CONNECTED_WITHIN).ago..)
                 .group(:node_id, 'wireguard_configs.configurable_type').count.each do |(node_id, type), count|
      next unless (kind = CONNECTED_KINDS[type])

      (counts[node_id] ||= { devices: 0, servers: 0 })[kind] += count
    end
    if (node = sync&.node || local)
      live = begin
        (sync || NodeSync.new(node)).connected_by_kind
      rescue NodeSync::Error, SystemCallError
        nil
      end
      counts[node.id] = live unless live.nil?
    end
    counts
  end

  # the Exit nodes page's Connected and Devices columns (Peers: those set up, connected or not)
  module ScaffoldColumns
    def node_connected_column(record, _config)
      @connected_by_kind ||= Node.connected_by_kind
      count = @connected_by_kind.fetch(record.id, {}).values.sum
      { value: count, sort_value: count }
    end

    # (users' devices alone: Connected less the servers behind NAT)
    def node_devices_connected_column(record, _config)
      @connected_by_kind ||= Node.connected_by_kind
      count = @connected_by_kind.dig(record.id, :devices).to_i
      { value: count, sort_value: count }
    end
  end

  def to_label = name

  # The grants, plus reading the nodes their own devices' tunnels end on: a
  # tunnel shows its exit node, and the node's endpoint and key are in the
  # configs they download anyway. Not its operational columns (below).
  def self.authorized_query(user, permission = 'read', options = {})
    query = super
    user = WireguardConfig.acting(user)
    return query unless permission.to_s == 'read' && WireguardConfig.signed_in?(user) && !user.admin?

    tunnels = WireguardPeer.joins(:wireguard_config).merge(WireguardConfig.devices.where(configurable_id: user.id))
    return query unless tunnels.exists? # (none: nothing added, so no Exit nodes screen either)

    theirs = unscoped.where(id: tunnels.select(:node_id))
    VueScaffold.denied_query?(query) ? theirs : query.or(theirs)
  end

  OPERATOR_COLUMNS = %w[description ipv4 ipv6 synced_at sync_error].freeze

  # (to whoever reads a node by its tunnels alone: the operators' columns
  # need a grant on nodes)
  def self.authorized_column_for?(user, permission = 'read', column)
    return false unless super
    acting = WireguardConfig.acting(user)
    return true unless OPERATOR_COLUMNS.include?(column.to_s) && WireguardConfig.signed_in?(acting) && !acting.admin?

    VueScaffold::Permission.unscoped.where(enabled: true, name: permission.to_s, item_type: name, group_id: acting.grant_group_ids).exists?
  end

  def self.vs_config
    {
      label: 'Exit nodes',
      menu: { name: 'vpn.nodes', parent: 'vpn', label: 'Exit nodes', icon: 'fa-door-open', order: 30 },
      list: { columns: %i[name enabled endpoint listen_port tunnel_ipv4 tunnel_ipv6 synced_at sync_error wireguard_peers connected devices_connected] },
      create: { columns: %i[name description enabled endpoint listen_port ipv4 ipv6 tunnel_ipv4 tunnel_ipv6 dns mtu] },
      show: { columns: %i[name instance description enabled endpoint listen_port ipv4 ipv6 tunnel_ipv4 tunnel_ipv6 dns mtu synced_at sync_error wireguard_peers connected devices_connected] },
      columns: {
        name: { description: 'its tunnel\'s name on devices (their .conf files): rename it freely; the machine finds its node by its own key (Runs as)' },
        instance: { label: 'Runs as', description: 'the machine it runs on: the key its app runs as (VPN_NODE, the deploy\'s vs_node); set by its deploy or first sync' },
        wireguard_peers: { label: 'Peers' },
        connected: { description: 'peers connected now (a handshake in the last 3 minutes): users\' devices and servers behind NAT' },
        devices_connected: { label: 'Devices', description: 'users\' devices connected now (Connected without the servers behind NAT)' },
        connected: { label: 'Connected' },
        synced_at: { label: 'Last synced' }
      }
    }
  end
  def public_key = wireguard_config&.public_key

  # its own tunnel addresses
  def address_ipv4 = host(tunnel_ipv4, 1)
  def address_ipv6 = host(tunnel_ipv6, 1)

  # host number n in each of its subnets: [ipv4, ipv6], nil for one it hasn't
  def addresses_at(number) = [ host(tunnel_ipv4, number), host(tunnel_ipv6, number) ]

  # the lowest host number no peer has (nil: full). An IPv4 subnet's last
  # address is its broadcast address, never handed out.
  def free_host_number
    used = WireguardPeer.where(node_id: id).pluck(:ipv4, :ipv6).flatten.compact
                        .map { it.to_i - (it.ipv4? ? tunnel_ipv4 : tunnel_ipv6).to_i }.to_set
    (2..last_host_number).find { !used.include?(it) }
  end

  # the endpoint as WireGuard writes it: an IPv6 address in brackets
  def endpoint_with_port = "#{endpoint.include?(':') ? "[#{endpoint}]" : endpoint}:#{listen_port}"

  # A team's access through this node: the addresses of the device peers
  # whose users reach it (IPAddr), and its enabled servers' destinations
  # (CIDRs: Server#destinations_on). A device may reach a destination when
  # one team holds both.
  TeamAccess = Data.define(:team, :sources, :destinations)

  # What reaches what through this node, now, team by team (the teams with
  # both a device and a destination here; by name): the access list, kept
  # as two sets per team, so it grows as devices + servers, not as their
  # product. The same grants as access_rules, from a few queries for every
  # team at once: a user reaches a team as an enabled member of an enabled
  # group with an active route to it (AccessRoute.granted_to); an enabled
  # team, an enabled server in it (Server.accessible_by); the device active,
  # its user enabled.
  def team_access
    teams = Team.enabled.order(:name, :id).to_a
    return [] if teams.empty?

    by_first = ->(rows) { rows.group_by(&:first).transform_values { |pairs| pairs.map(&:last) } }
    groups = by_first.(AccessRoute.active.where(team_id: teams.map(&:id)).pluck(:team_id, :group_id))
    members = by_first.(VueScaffold::Membership.joins(:group).where(group_id: groups.values.flatten.uniq, enabled: true, group: { enabled: true })
                                               .pluck(:group_id, :user_id))
    addresses = wireguard_peers.joins(:wireguard_config).merge(WireguardConfig.active.devices)
                               .where(wireguard_configs: { configurable_id: VueScaffold::User.where(enabled: true).select(:id) })
                               .pluck('wireguard_configs.configurable_id', :ipv4, :ipv6)
                               .group_by(&:first).transform_values { |rows| rows.flat_map { |_, ipv4, ipv6| [ ipv4, ipv6 ] }.compact }
    servers = by_first.(TeamServer.where(team_id: teams.map(&:id)).pluck(:team_id, :server_id))
    destinations = Server.enabled.where(id: servers.values.flatten.uniq).includes(wireguard_config: :wireguard_peers)
                         .to_h { [ it.id, it.destinations_on(self) ] }

    teams.filter_map do |team|
      users = groups[team.id].to_a.flat_map { members[it].to_a }.uniq
      sources = users.flat_map { addresses[it].to_a }.uniq
      reached = servers[team.id].to_a.flat_map { destinations[it].to_a }.uniq
      TeamAccess.new(team:, sources:, destinations: reached) if sources.any? && reached.any?
    end
  end

  # what each user's device may reach through this node, now, device by
  # device: { peer => [destination CIDRs] }. The same grants as team_access
  # (which the node applies: this one's size is devices x servers), worked
  # out user by user: the tests check one against the other.
  def access_rules
    peers = wireguard_peers.joins(:wireguard_config).merge(WireguardConfig.active.devices)
                           .includes(wireguard_config: :configurable)
    peers.select { it.wireguard_config.configurable.enabled? }
         .group_by { it.wireguard_config.configurable }
         .flat_map do |user, user_peers|
           destinations = Server.accessible_by(user).includes(wireguard_config: :wireguard_peers)
                                .flat_map { it.destinations_on(self) }.uniq
           user_peers.map { [ it, destinations ] }
         end.to_h
  end

  private

  def host(subnet, number) = subnet && IPAddr.new(subnet.to_i + number, subnet.family)

  def last_host_number
    [ (2**(32 - tunnel_ipv4.prefix) - 2 if tunnel_ipv4), (2**(128 - tunnel_ipv6.prefix) - 1 if tunnel_ipv6) ].compact.min
  end

  # its key pair, and a peer for every server and device config there is
  def provision
    create_wireguard_config!
    WireguardConfig.where.not(configurable_type: 'Node').find_each { it.peer_on!(self) }
  end

  def tunnel_subnets
    errors.add(:base, 'needs a tunnel subnet (IPv4, IPv6 or both)') unless tunnel_ipv4 || tunnel_ipv6
    errors.add(:tunnel_ipv4, :invalid) if tunnel_ipv4 && !(tunnel_ipv4.ipv4? && tunnel_ipv4.prefix.between?(8, 30))
    errors.add(:tunnel_ipv6, :invalid) if tunnel_ipv6 && !(tunnel_ipv6.ipv6? && tunnel_ipv6.prefix.between?(48, 126))
    # peers have addresses in them
    %i[tunnel_ipv4 tunnel_ipv6].each do |column|
      errors.add(column, 'cannot change while the node has peers') if persisted? && will_save_change_to_attribute?(column) && wireguard_peers.exists?
    end
  end

  # A subnet is the node's alone: its interface takes the whole range, so it
  # overlaps no other node's (a server behind NAT routes each node's subnet
  # back through that node's tunnel; a device may have several up), no
  # server's address or networks behind it (the node would send their
  # traffic into its tunnel), and not the replication mesh.
  def tunnel_subnets_apart
    { tunnel_ipv4:, tunnel_ipv6: }.each do |column, subnet|
      next unless subnet && errors[column].empty?

      network = self.class.cidr(subnet)
      Node.overlapping(network).where.not(id:).order(:name).each do
        errors.add(column, "overlaps exit node #{it.name}'s #{[ it.tunnel_ipv4, it.tunnel_ipv6 ].compact.map { self.class.cidr(it) }.join(', ')}: each node needs a subnet of its own")
      end
      Server.where('servers.ipv4 && CAST(:network AS inet) OR servers.ipv6 && CAST(:network AS inet)', network:).order(:name).each do
        errors.add(column, "holds server #{it.name}'s address (#{[ it.ipv4, it.ipv6 ].compact.join(', ')}): the node couldn't reach it")
      end
      WireguardConfig.where(configurable_type: 'Server').where('EXISTS (SELECT 1 FROM unnest(wireguard_configs.allowed_ips) n WHERE n && CAST(:network AS inet))', network:)
                     .includes(:configurable).each do
        errors.add(column, "overlaps the networks behind server #{it.configurable&.name} (#{it.allowed_ips.map { self.class.cidr(it) }.join(', ')})")
      end
      self.class.mesh_addresses.select { subnet.include?(it) }.each do
        errors.add(column, "holds the replication mesh's address #{it}")
      end
    end
  end

  # the replication mesh's addresses this node knows (its own, its seeds); none without replication
  def self.mesh_addresses
    settings = VueScaffold::Replication.settings or return []
    [ settings.address, *settings.seeds ].filter_map do |value|
      text = value.to_s
      host = text[/\A\[([^\]]+)\]/, 1] || (text.count(':') == 1 ? text.split(':').first : text) # (host[:port])
      IPAddr.new(host)
    rescue IPAddr::Error
      nil # (a name)
    end
  end
end
