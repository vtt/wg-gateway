# An access route: one group's enabled members (enabled memberships, an
# enabled group) may reach one team, every server in it (those added later
# too), while the route and the team are enabled and it's within its
# period. Routes go from a group to a team, nothing else: a user reaches a
# server only through a group, and only through a team the server is in.
# vue_scaffold's permissions decide who may manage these, not who may
# reach servers.
#
# It belongs_to its team, so the team's grants with descendants reach it
# (a team's security group reads its routes). A deleted team or group takes
# its routes (dependent: :destroy; the foreign keys too).
#
# Its group holds the site-wide dashboard (Home: its members' access and
# tunnels), as Create security group and the Pritunl import give it: a
# route added by hand gives it too, and saving one gives it back to a group
# that lost it (one held but disabled is left as an administrator set it).
class AccessRoute < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  belongs_to :team, inverse_of: :access_routes
  belongs_to :group, class_name: 'VueScaffold::Group', inverse_of: :access_routes

  scope :active, lambda {
    now = Time.current
    where(enabled: true).where('access_routes.starts_at IS NULL OR access_routes.starts_at <= ?', now)
                        .where('access_routes.expires_at IS NULL OR access_routes.expires_at > ?', now)
  }
  # granted to an enabled group the user is an enabled member of
  scope :granted_to, lambda { |user|
    where(group_id: VueScaffold::Membership.joins(:group).where(user_id: user.id, enabled: true, group: { enabled: true }).select(:group_id))
  }

  validates :group_id, uniqueness: { scope: :team_id, message: 'already has an access route to this team' }, if: -> { team_id && group_id }
  validate :period
  after_save :grant_dashboard

  def to_label = "#{group&.to_label} → #{team&.to_label}"

  def self.vs_config
    {
      label: 'Access routes',
      menu: { name: 'vpn.access_routes', parent: 'vpn', label: 'Access routes', icon: 'fa-user-lock', order: 20 },
      list: { columns: %i[team group enabled starts_at expires_at description] },
      create: { columns: %i[team group enabled starts_at expires_at description] },
      columns: {
        team: { label: 'Team', description: 'Every server in it, those added later too' },
        group: { label: 'Group', description: 'Its enabled members reach the team\'s servers' }
      }
    }
  end

  def active? = enabled? && (starts_at.nil? || starts_at.past?) && (expires_at.nil? || expires_at.future?)

  private

  # (no check of who saves the route: the dashboard comes with reaching servers)
  def grant_dashboard
    return unless group

    attributes = Team.dashboard_permission_attributes
    group.permissions.find_or_create_by!(attributes.slice(:name, :item_type, :item_id)) { it.assign_attributes(attributes) }
  end

  def period
    errors.add(:expires_at, 'must be after it starts') if starts_at && expires_at && expires_at <= starts_at
  end
end
