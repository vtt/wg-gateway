# A resource users reach through the VPN. Every exit node's public address is
# allowed in its firewall, so a node reaches it at its own ipv4 / ipv6; one
# behind NAT runs WireGuard as a peer of every node instead (its
# wireguard_config), and is reached at its tunnel addresses on each, and the
# networks behind it (its allowed_ips).
class Server < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  has_one :wireguard_config, as: :configurable, dependent: :destroy # behind NAT only
  has_many :server_accesses, inverse_of: :server, dependent: :destroy

  scope :enabled, -> { where(enabled: true) }
  # the servers a user may reach now: granted to them or to one of their groups
  scope :accessible_by, ->(user) { enabled.where(id: ServerAccess.active.granted_to(user).select(:server_id)) }

  validates :name, presence: true, uniqueness: true
  validate :address_families

  def to_label = name

  # where it is reached through node, as CIDRs: the routes in a download, the
  # destinations in the node's iptables rules
  def destinations_on(node)
    own = [ ipv4, ipv6 ]
    config = wireguard_config if wireguard_config&.enabled?
    peer = config&.wireguard_peers&.find { it.node_id == node.id }
    (own + [ peer&.ipv4, peer&.ipv6 ]).compact.map { self.class.cidr(it) } + Array(config&.allowed_ips).map { self.class.cidr(it) }
  end

  private

  def address_families
    errors.add(:ipv4, :invalid) if ipv4 && !ipv4.ipv4?
    errors.add(:ipv6, :invalid) if ipv6 && !ipv6.ipv6?
  end
end
