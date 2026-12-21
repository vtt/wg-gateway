# An exit node: a hub of the WireGuard network. It runs one interface (its
# wireguard_config's key pair), has every other config as a peer (one
# wireguard_peer each, with addresses from its tunnel subnets), and lets each
# user's peer reach only the servers they were granted (iptables: access_rules).
#
# Its own tunnel addresses are the first host of its subnets (10.10.0.1); its
# peers get 2 and up, the same host number in both subnets (10.10.0.7 and
# fd10:10::7).
class Node < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  has_one :wireguard_config, as: :configurable, dependent: :destroy # its interface's key pair
  has_many :wireguard_peers, inverse_of: :node, dependent: :destroy

  scope :enabled, -> { where(enabled: true) }

  validates :name, presence: true, uniqueness: true, format: { with: /\A[a-z0-9_]{1,32}\z/, message: 'is lowercase letters, digits and _ (at most 32): the name its app instance runs as' }
  validates :endpoint, presence: true
  validates :listen_port, numericality: { only_integer: true, in: 1..65_535 }
  validates :mtu, numericality: { only_integer: true, in: 1280..9000 }, allow_nil: true
  validate :tunnel_subnets

  after_create :provision

  def self.vs_untracked_columns = %w[synced_at sync_error]

  # the node this app instance runs on: the one named as the instance (its replication name
  # in config/replication.yml node:, or VPN_NODE when replication is off); nil
  # on an instance that runs on no node
  def self.local_name = VueScaffold::Replication.settings&.node || ENV['VPN_NODE'].presence
  def self.local = (name = local_name) && find_by(name:)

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
      list: { columns: %i[name enabled endpoint listen_port tunnel_ipv4 tunnel_ipv6 synced_at sync_error wireguard_peers] },
      create: { columns: %i[name description enabled endpoint listen_port ipv4 ipv6 tunnel_ipv4 tunnel_ipv6 dns mtu] },
      columns: {
        name: { description: 'the name the app on that machine runs as: VPN_NODE, then its vue_scaffold replication node name' },
        wireguard_peers: { label: 'Peers' },
        synced_at: { label: 'Last synced' }
      },
      sorting: { name: :asc }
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

  # what each user's device may reach through this node, now: the iptables
  # allow list, { peer => [destination CIDRs] }. Anything else they send is
  # dropped.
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
end
