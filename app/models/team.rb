# Servers grouped (a team's, a site's), so access is granted once for all of
# them: a grant to a team reaches every server in it, those added later too.
# A server may be in several teams (team_servers). Disabled, its routes reach
# nothing (its servers are still reached through their other teams). Access
# routes go from a group to a team only: a server is reached through its
# teams alone.
#
# Who sees a team in the app is vue_scaffold's permissions: a group granted
# read on it, itself and below it (its server links and its access routes,
# which belong_to it; its servers and their routes: Server and AccessRoute
# add them), reads it. A group may be granted any number of teams, a team
# any number of groups; deleted, a team takes their permissions on it (the
# gem's), never the groups. "Create security group" in a team's context menu makes
# one for it: "VPN Team: <name>", under VPN: Administrators, with read on
# the team (a group like any other afterwards: renamed, granted more teams
# or deleted on the Groups screen, the team untouched).
#
# "VPN: Administrators" (seeded, made when first needed too) holds every
# permission on every team and every server, and what's below them: its
# members manage the teams, the servers, the links and the access routes,
# and the groups under it are its group admins' to manage (delegation: what
# it grants them is within what it holds).
class Team < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger
  include AddsAccessRoutes

  # (deleted, its servers stay, in their other teams or none)
  has_many :team_servers, inverse_of: :team, dependent: :destroy
  has_many :servers, through: :team_servers
  has_many :access_routes, inverse_of: :team, dependent: :destroy # (the groups reaching it)
  has_many :access_paths, -> { where(status: 'active') }, inverse_of: :team # (who reaches its servers now, and how: a view)

  scope :enabled, -> { where(enabled: true) }

  validates :name, presence: true, uniqueness: true

  ADMINISTRATORS = 'VPN: Administrators'
  GROUP_PREFIX = 'VPN Team: '
  # (servers too: a server is in a team by a link, not below it; and one in
  # no team is theirs as well)
  ADMINISTERED = %w[Team Server].freeze
  # every permission a model's records take (the site-wide ones aren't)
  ADMINISTRATOR_PERMISSIONS = (VueScaffold::Permission::NAMES - VueScaffold::Permission::SITE_WIDE).freeze

  # "VPN: Administrators", with every permission on every team and every
  # server, and below them, and the dashboard (Home: theirs, and what the
  # groups under it are given)
  # (made once; a permission missing, added again)
  def self.administrators_group!
    group = VueScaffold::Group.find_or_create_by!(name: ADMINISTRATORS) do |made|
      made.description = 'Manage every team, every server and their access routes'
    end
    group.permissions.find_or_create_by!(dashboard_permission_attributes.slice(:name, :item_type, :item_id)) { it.assign_attributes(dashboard_permission_attributes) }
    ADMINISTERED.product(ADMINISTRATOR_PERMISSIONS).each do |model, permission|
      group.permissions.find_or_create_by!(name: permission, item_type: model, item_id: nil) do |made|
        made.permissible_self = true
        made.permissible_descendants = true
        made.description = "Seeded: every #{model.downcase} and what is below it"
      end
    end
    group
  end

  def to_label = name

  def self.vs_config
    {
      menu: { name: 'vpn.teams', parent: 'vpn', label: 'Teams', icon: 'fa-sitemap', order: 5 },
      list: { columns: %i[name enabled description team_servers access_routes access_paths] },
      create: { columns: %i[name description enabled] },
      columns: {
        team_servers: { label: 'Servers', description: 'Its servers: a route to the team reaches each' },
        access_routes: { label: 'Access routes' },
        access_paths: { label: 'Reached by', description: 'The ways users reach its servers now (VPN › User access): each user and server, through each group; the count opens them' }
      },
      # (its context menu: a grant of the whole team; a group to read it)
      actions: AddsAccessRoutes::ACTION.merge(
        # (no confirm: its panel shows the group's name, which a confirm
        # text can't: it's the same for every row)
        create_group: { type: :member, label: 'Create security group', icon: 'fa-users' }
      )
    }
  end

  # "VPN Team: <name>", under VPN: Administrators, with read on the team,
  # itself and below it (its servers and their access routes), and an access
  # route to it: its members see the team (and Home) and reach its servers. Made as
  # the user, by the gem's rules: a group under VPN: Administrators (its
  # group admins, site admins), a permission no wider than that group holds,
  # a route they may create. (the group; an error message when refused)
  def create_group!(user)
    group = VueScaffold::Group.new(security_group_attributes)
    return "The group \"#{group.name}\" already exists" if VueScaffold::Group.unscoped.exists?(name: group.name)
    return 'Not allowed to create a group under VPN: Administrators' unless group.authorized_for?(user, 'create')

    refused = nil
    transaction do
      group.save!
      # (checked once the group exists: the gem's rule is about the group it's in)
      permission = group.permissions.build(security_permission_attributes)
      unless permission.authorized_for?(user, 'create')
        refused = 'Not allowed to grant read on this team'
        raise ActiveRecord::Rollback
      end
      permission.save!
      dashboard = group.permissions.build(self.class.dashboard_permission_attributes)
      unless dashboard.authorized_for?(user, 'create')
        refused = 'Not allowed to grant the dashboard'
        raise ActiveRecord::Rollback
      end
      dashboard.save!
      route = access_routes.build(group:, enabled: true)
      unless route.authorized_for?(user, 'create')
        refused = 'Not allowed to add an access route to this team'
        raise ActiveRecord::Rollback
      end
      route.save!
    end
    refused || group
  rescue ActiveRecord::RecordInvalid => e
    e.record.errors.full_messages.to_sentence
  end

  # its security group, as Create security group and the Pritunl import make
  # it (with the permission below and an access route to the team)
  def security_group_name = "#{GROUP_PREFIX}#{name}"

  def security_group_attributes
    { name: security_group_name, parent_id: self.class.administrators_group!.id,
      description: "Reaches the servers of the team #{name}, and sees the team, its servers and their access routes" }
  end

  # read on the team, itself and below it (its servers and their access routes)
  def security_permission_attributes
    { name: 'read', item_type: self.class.name, item_id: id, permissible_self: true, permissible_descendants: true,
      description: "Read on the team #{name}, its servers and their access routes" }
  end

  # the site-wide dashboard (Home: their access and tunnels), which every
  # group that reaches servers holds: a user in no such group has no Home
  def self.dashboard_permission_attributes
    { name: 'dashboard', item_type: nil, item_id: nil, permissible_self: true, description: 'Home: the dashboard' }
  end

  # (offered on the teams the user reads, to whoever may make a group under
  # VPN: Administrators)
  def self.create_group_authorized_for?(user, record = nil, options = {})
    admins = VueScaffold::Group.find_by(name: ADMINISTRATORS) or return false
    return false unless VueScaffold::Group.new(parent_id: admins.id).authorized_for?(user, 'create')

    record ? record.authorized_for?(user, 'read') : authorized_for?(user, 'read')
  end

  module ScaffoldActions
    include AddsAccessRoutes::Actions

    # GET: a panel naming the group, to confirm; POST: the group made
    def action_create_group
      return unauthorized unless @model.create_group_authorized_for?(@user, @record)
      return create_group_panel unless @verb == 'POST'

      # (there already: not a failure; the panel closes and says so)
      name = @record.security_group_name
      if VueScaffold::Group.unscoped.exists?(name:)
        @status = "The group \"#{name}\" already exists"
        @json['_message_'] = { label: 'Create security group', text: ERB::Util.html_escape(@status), css_class: 'is-info' }
        return respond(@json, :ok)
      end

      made = @record.create_group!(@user)
      if made.is_a?(VueScaffold::Group)
        @status = "The group \"#{made.name}\" has been created"
        @json['_message_'] = { label: 'Create security group', text: ERB::Util.html_escape(@status), css_class: 'is-success' }
        respond(@json, :created)
      else
        # (not allowed, or made meanwhile on another node: the panel shows
        # a refused submit's errors only, base's in a dialog of their own)
        @json['errors'] = { 'base' => [ made ] }
        respond(@json, :not_acceptable)
      end
    end

    private

    def create_group_panel
      path = @model.vs_member_path('create_group', id: @record.id)
      field = ->(column, label, value) do
        { 'batched' => nil, 'column' => column, 'label' => label, 'value' => value, 'ui' => 'string',
          'options' => { 'description' => nil, 'required' => false, 'error' => nil, 'input' => false, 'column' => column, 'readonly' => true }, 'validated' => true }
      end
      @json['_panel_'] = {
        id: @record.id, model: @model.name, path:, refresh_params: {},
        buttons: [ { label: I18n.t('scaffold.buttons.create'), method: 'POST', url: path, primary: true }, { label: I18n.t('scaffold.buttons.cancel'), cancel: true } ],
        components: [ field.('name', 'Group', @record.security_group_name),
                      field.('parent', 'Under', Team::ADMINISTRATORS),
                      field.('permission', 'Permission', "Read on the team #{@record.name}, its servers and their access routes"),
                      field.('dashboard', 'Dashboard', 'Home: its members\' access and tunnels'),
                      field.('access_route', 'Access route', "To the team #{@record.name}: its members reach every server in it") ],
        label: "New security group for #{@record.to_label}", groups: []
      }
      respond(@json, :ok)
    end
  end
end
