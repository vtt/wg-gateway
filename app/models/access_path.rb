# One way a user reaches a server: through one group's access route to one
# team the server is in (the access_paths view: the rules the exit nodes
# apply). Its status says what stops it, if anything: the user, their
# membership, the group or the route disabled, the route not started or
# expired, the team or the server disabled; else active.
#
# On screen, VPN › User access (read only, for access reviews; Download CSV): who reaches what,
# searched by user, server, team or group, opened on the active ones; a
# server's, a team's, a group's own from their rows (Reached by). Site admins
# see every path; anyone else those of the teams and the users they may read
# (VPN: Administrators: every team; a team's security group: its own team's,
# of the users the gem lets them see).
class AccessPath < ApplicationRecord
  scaffold :private

  self.primary_key = 'id'

  STATUSES = [ 'active', 'not started', 'expired', 'user disabled', 'membership disabled', 'group disabled',
               'route disabled', 'team disabled', 'server disabled' ].freeze

  belongs_to :user, class_name: 'VueScaffold::User'
  belongs_to :server
  belongs_to :team
  belongs_to :group, class_name: 'VueScaffold::Group'
  belongs_to :access_route

  def readonly? = true

  def self.vs_config
    {
      label: 'User access',
      menu: { name: 'vpn.access', parent: 'vpn', label: 'User access', icon: 'fa-clipboard-check', order: 25 },
      list: { columns: %i[user server team group status starts_at expires_at devices last_connected], csv: true }, # (Download CSV: for access reviews)
      show: { columns: %i[user server team group access_route status starts_at expires_at devices last_connected] },
      columns: {
        user: { label: 'User', search_sql: "(SELECT u.name || ' ' || coalesce(u.email, '') FROM #{VueScaffold::User.quoted_table_name} u WHERE u.id = access_paths.user_id)",
                sort_sql: "(SELECT u.name FROM #{VueScaffold::User.quoted_table_name} u WHERE u.id = access_paths.user_id)" },
        server: { label: 'Server', search_sql: '(SELECT s.name FROM servers s WHERE s.id = access_paths.server_id)',
                  sort_sql: '(SELECT s.name FROM servers s WHERE s.id = access_paths.server_id)' },
        team: { label: 'Team', search_sql: '(SELECT t.name FROM teams t WHERE t.id = access_paths.team_id)',
                sort_sql: '(SELECT t.name FROM teams t WHERE t.id = access_paths.team_id)' },
        group: { label: 'Group', search_sql: "(SELECT g.name FROM #{VueScaffold::Group.quoted_table_name} g WHERE g.id = access_paths.group_id)",
                 sort_sql: "(SELECT g.name FROM #{VueScaffold::Group.quoted_table_name} g WHERE g.id = access_paths.group_id)" },
        access_route: { label: 'Access route' },
        status: { label: 'Status', search_ui: :select, options: { select: STATUSES.map { [ it.capitalize, it ] } },
                  description: 'What stops it, if anything: the user, the membership, the group or the route disabled, the route not started or expired, the team or the server disabled' },
        starts_at: { label: 'Route starts' },
        expires_at: { label: 'Route expires' },
        devices: { label: 'Devices', description: 'The user\'s devices (enabled ones)' },
        last_connected: { label: 'Last connected', description: 'The user\'s latest handshake on any device and exit node: access no longer used shows here' }
      },
      includes: %i[user server team group],
      # (the text box searches the free text: users' names and emails,
      # servers, teams and groups; status, an enumeration, and the dates in
      # the advanced search, which opens from it)
      search: { columns: %i[user server team group status starts_at expires_at], text: %i[user server team group],
                defaults: { status: { operator: 'eq', value1: 'active' } } },
      sorting: { user: :asc, server: :asc },
      actions: { create: false, update: false, delete: false }
    }
  end

  # site admins: every path; anyone else those of the teams and the users
  # they may read (a user they may not see: never named here either)
  def self.authorized_query(user, permission = 'read', options = {})
    return none unless WireguardConfig.signed_in?(user) && permission.to_s == 'read'
    return unscoped if WireguardConfig.acting(user).admin?

    teams = Team.authorized_query(user, 'read')
    users = VueScaffold::User.respond_to?(:authorized_query) ? VueScaffold::User.authorized_query(user, 'read') : VueScaffold::User.none
    return none if VueScaffold.denied_query?(teams) || VueScaffold.denied_query?(users)

    unscoped.where(team_id: teams.unscope(:order).select(:id), user_id: users.unscope(:order).select(:id))
  end

  def self.authorized_for?(user, permission = 'read', options = {})
    WireguardConfig.signed_in?(user) && permission.to_s == 'read' && authorized_query(user).exists?
  end

  def authorized_for?(user, permission = 'read', options = {}) = self.class.authorized_query(user, permission).exists?(id)

  def to_label = "#{user&.to_label} → #{server&.to_label} (#{team&.to_label}, #{group&.to_label})"

  # the page's users' devices and latest handshakes, once each
  module ScaffoldColumns
    def access_path_devices_column(record, _config)
      @access_devices ||= WireguardConfig.unscoped.devices.enabled.where(configurable_id: access_page_users(record)).group(:configurable_id).count
      count = @access_devices[record.user_id].to_i
      { value: count, sort_value: count }
    end

    def access_path_last_connected_column(record, _config)
      @access_seen ||= WireguardPeer.joins(:wireguard_config).merge(WireguardConfig.devices.where(configurable_id: access_page_users(record)))
                                    .group('wireguard_configs.configurable_id').maximum(:last_handshake_at)
      seen = @access_seen[record.user_id]
      { value: seen ? "#{ActionController::Base.helpers.time_ago_in_words(seen)} ago" : 'never', sort_value: seen.to_i }
    end

    def access_page_users(record) = @access_page_users ||= (Array(@records).map(&:user_id) | [ record.user_id ])
  end
end
