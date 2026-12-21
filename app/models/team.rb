# Servers grouped (a team's, a site's), so access is granted once for all of
# them: a grant to a team reaches every server in it, those added later too.
# Disabled, none of its servers is reached, whatever their own grants.
#
# Each team has its own group, "Team: <name>", made with it (after_create:
# the system's write, not checked against whoever created the team), renamed
# with it and deleted with it. The group holds one permission: read on the
# team, itself and below it (its servers, and the access routes of the team
# and its servers, all belong_to it). Its members are added on the Groups
# screen.
#
# The team groups sit under "VPN: Administrators" (seeded, made when first
# needed too), which holds every permission on every team and what's below
# it: its members manage the teams, their servers and access routes, and its
# group admins the team groups' members (delegation: each team group's read
# is within what it holds).
class Team < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger
  include AddsAccessRoutes

  # (its servers stay: moved to another team or deleted first, so a team's
  # delete never takes 30 servers' grouping with it by accident)
  has_many :servers, inverse_of: :team, dependent: :restrict_with_error
  has_many :access_routes, as: :target, inverse_of: :target, dependent: :destroy
  belongs_to :group, class_name: 'VueScaffold::Group', optional: true

  scope :enabled, -> { where(enabled: true) }

  validates :name, presence: true, uniqueness: true
  validate :group_name_free, if: :name_changed?

  after_create :create_group!
  after_update :rename_group, if: :saved_change_to_name?
  after_destroy :destroy_group

  GROUP_PREFIX = 'Team: '
  ADMINISTRATORS = 'VPN: Administrators'
  # every permission a model's records take (the site-wide ones aren't)
  ADMINISTRATOR_PERMISSIONS = (VueScaffold::Permission::NAMES - VueScaffold::Permission::SITE_WIDE).freeze

  # "VPN: Administrators", with every permission on every team and below it
  # (made once; a permission missing, added again)
  def self.administrators_group!
    group = VueScaffold::Group.find_or_create_by!(name: ADMINISTRATORS) do |made|
      made.description = 'Manage every team, its servers and their access routes; the team groups are below it'
    end
    ADMINISTRATOR_PERMISSIONS.each do |permission|
      group.permissions.find_or_create_by!(name: permission, item_type: name, item_id: nil) do |made|
        made.permissible_self = true
        made.permissible_descendants = true
        made.description = 'Seeded: every team and what is below it'
      end
    end
    group
  end

  def group_name = "#{GROUP_PREFIX}#{name}"

  # its group and the group's permission (made once; again if the group was
  # deleted by hand)
  def create_group!
    return group if group

    made = VueScaffold::Group.create!(name: group_name, parent_id: self.class.administrators_group!.id,
                                      description: "Read access to the team #{name}, its servers and their access routes")
    made.permissions.create!(name: 'read', item_type: self.class.name, item_id: id, permissible_self: true, permissible_descendants: true,
                             description: 'Made with the team')
    update_columns(group_id: made.id)
    self.group = made
  end

  def to_label = name

  def self.vs_config
    {
      menu: { name: 'vpn.teams', parent: 'vpn', label: 'Teams', icon: 'fa-sitemap', order: 5 },
      list: { columns: %i[name enabled description group servers access_routes] },
      create: { columns: %i[name description enabled] },
      columns: {
        access_routes: { label: 'Access routes' },
        group: { label: 'Group', description: 'Made with the team: its members read the team and its servers' }
      },
      sorting: { name: :asc },
      actions: AddsAccessRoutes::ACTION # (its context menu: a grant of the whole team)
    }
  end

  module ScaffoldActions
    include AddsAccessRoutes::Actions
  end

  private

  # (a group of that name not this team's: not taken over, whoever made it)
  def group_name_free
    taken = VueScaffold::Group.where(name: group_name).where.not(id: group_id).exists?
    errors.add(:name, "can't be used: a group named \"#{group_name}\" already exists") if taken
  end

  def rename_group = group ? group.update!(name: group_name) : create_group!

  def destroy_group = group&.destroy!
end
