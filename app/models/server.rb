# A resource users reach through the VPN. Every exit node's public address is
# allowed in its firewall, so a node reaches it at its own ipv4 / ipv6; one
# behind NAT runs WireGuard as a peer of every node instead (its
# wireguard_config), and is reached at its tunnel addresses on each, and the
# networks behind it (its allowed_ips). It may belong to a team: access
# granted to the team reaches it too, while the team is enabled.
class Server < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger
  include AddsAccessRoutes

  belongs_to :team, optional: true, inverse_of: :servers
  has_one :wireguard_config, as: :configurable, dependent: :destroy # behind NAT only
  has_many :access_routes, as: :target, inverse_of: :target, dependent: :destroy

  scope :enabled, -> { where(enabled: true) }
  # in an enabled team, or in none
  scope :team_enabled, -> { left_joins(:team).where(team_id: nil).or(left_joins(:team).where(teams: { enabled: true })) }
  # the servers a user may reach now: granted to them or to one of their
  # groups, one by one or by their team
  scope :accessible_by, lambda { |user|
    grants = AccessRoute.active.granted_to(user)
    enabled.team_enabled.where(id: grants.where(target_type: 'Server').select(:target_id))
           .or(enabled.team_enabled.where(team_id: grants.where(target_type: 'Team').select(:target_id)))
  }

  validates :name, presence: true, uniqueness: true
  validate :address_families

  def to_label = name

  def self.vs_config
    {
      menu: [
        { name: 'vpn', label: 'VPN', icon: 'fa-network-wired', order: 100 }, # (site admins, and the groups granted these models)
        { name: 'vpn.servers', parent: 'vpn', label: 'Servers', icon: 'fa-server', order: 10 }
      ],
      list: { columns: %i[name team enabled ipv4 ipv6 description access_routes wireguard_config] },
      create: { columns: %i[name team description enabled ipv4 ipv6] },
      columns: {
        access_routes: { label: 'Access routes' },
        wireguard_config: { label: 'Tunnel (behind NAT)' }
      },
      sorting: { name: :asc },
      actions: AddsAccessRoutes::ACTION # (its context menu: a grant of this server)
    }
  end

  module ScaffoldActions
    include AddsAccessRoutes::Actions
  end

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
