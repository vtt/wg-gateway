# A grant: one user, or one group (its enabled members), may reach one
# server, while it's enabled and within its period. vue_scaffold's
# permissions decide who may manage these, not who may reach servers.
class ServerAccess < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  belongs_to :server, inverse_of: :server_accesses
  belongs_to :user, class_name: 'VueScaffold::User', optional: true, inverse_of: :server_accesses
  belongs_to :group, class_name: 'VueScaffold::Group', optional: true, inverse_of: :server_accesses

  scope :active, lambda {
    now = Time.current
    where(enabled: true).where('server_accesses.starts_at IS NULL OR server_accesses.starts_at <= ?', now)
                        .where('server_accesses.expires_at IS NULL OR server_accesses.expires_at > ?', now)
  }
  # granted to user, or to an enabled group they're an enabled member of
  scope :granted_to, lambda { |user|
    groups = VueScaffold::Membership.joins(:group).where(user_id: user.id, enabled: true, group: { enabled: true }).select(:group_id)
    where(user_id: user.id).or(where(group_id: groups))
  }

  validates :server_id, uniqueness: { scope: :user_id }, if: :user_id
  validates :server_id, uniqueness: { scope: :group_id }, if: :group_id
  validate :one_grantee
  validate :period

  def to_label = "#{(user || group)&.to_label} → #{server&.to_label}"

  def active? = enabled? && (starts_at.nil? || starts_at.past?) && (expires_at.nil? || expires_at.future?)

  private

  def one_grantee
    errors.add(:base, 'grants a user or a group, not both') unless [ user_id, group_id ].compact.one?
  end

  def period
    errors.add(:expires_at, 'must be after it starts') if starts_at && expires_at && expires_at <= starts_at
  end
end
