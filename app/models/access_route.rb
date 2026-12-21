# An access route: one user, or one group (its enabled members), may reach
# one team (every server in it, those added later too) or one server, while
# it's enabled and within its period. vue_scaffold's permissions decide who
# may manage these, not who may reach servers.
#
# Its target (Team or Server) and its grantee (User or Group) are
# polymorphic: the form offers a type and then a record of it, and a list
# nested under a team or a server leaves out the target column (every row
# has the same). No foreign keys: the four models delete their routes.
class AccessRoute < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  TARGET_TYPES = %w[Team Server].freeze
  GRANTEE_TYPES = %w[VueScaffold::User VueScaffold::Group].freeze

  belongs_to :target, polymorphic: true, inverse_of: :access_routes
  belongs_to :grantee, polymorphic: true, inverse_of: :access_routes

  scope :active, lambda {
    now = Time.current
    where(enabled: true).where('access_routes.starts_at IS NULL OR access_routes.starts_at <= ?', now)
                        .where('access_routes.expires_at IS NULL OR access_routes.expires_at > ?', now)
  }
  # granted to user, or to an enabled group they're an enabled member of
  scope :granted_to, lambda { |user|
    groups = VueScaffold::Membership.joins(:group).where(user_id: user.id, enabled: true, group: { enabled: true }).select(:group_id)
    where(grantee_type: 'VueScaffold::User', grantee_id: user.id).or(where(grantee_type: 'VueScaffold::Group', grantee_id: groups))
  }

  validates :target_type, inclusion: { in: TARGET_TYPES }
  validates :grantee_type, inclusion: { in: GRANTEE_TYPES }
  validates :grantee_id, uniqueness: { scope: %i[target_type target_id grantee_type], message: 'already has an access route here' }, if: -> { target_id && grantee_id }
  validate :period

  def to_label = "#{grantee&.to_label} → #{target&.to_label}"

  # the grants, plus reading the routes of the servers the user reads through
  # a team (Server.authorized_query: the gem passes grants down belongs_to
  # only, and a server belongs to no team)
  def self.authorized_query(user, permission = 'read', options = {})
    query = super
    return query unless permission.to_s == 'read' && WireguardConfig.signed_in?(user) && !WireguardConfig.acting(user).admin?

    links = TeamServer.authorized_query(user, permission)
    return query if VueScaffold.denied_query?(links)

    theirs = unscoped.where(target_type: 'Server', target_id: links.select(:server_id))
    VueScaffold.denied_query?(query) ? theirs : query.or(theirs)
  end

  def self.vs_config
    {
      label: 'Access routes',
      menu: { name: 'vpn.access_routes', parent: 'vpn', label: 'Access routes', icon: 'fa-user-lock', order: 20 },
      list: { columns: %i[target grantee enabled starts_at expires_at description] },
      create: { columns: %i[target grantee enabled starts_at expires_at description] },
      columns: {
        target: { label: 'To', description: 'A team (every server in it, those added later too) or one server' },
        grantee: { label: 'Granted to', description: 'A user, or a group (its enabled members)' }
      }
    }
  end

  def active? = enabled? && (starts_at.nil? || starts_at.past?) && (expires_at.nil? || expires_at.future?)

  private

  def period
    errors.add(:expires_at, 'must be after it starts') if starts_at && expires_at && expires_at <= starts_at
  end
end
