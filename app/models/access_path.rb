# One way a user reaches a server: through one group's access grant on the
# server (VPNPermission: the access_paths view, the rules the exit nodes
# apply). Its status says what stops it, if anything: the user, their
# membership, the group, the grant or the server disabled; else active.
#
# On screen, VPN › User access (read only, for access reviews; Download CSV): who reaches what,
# searched by user, server or group, opened on the active ones; a server's
# and a group's own from their rows (Reached by). Site admins see every
# path; anyone else those of the servers and the users they may read.
class AccessPath < ApplicationRecord
  scaffold :private

  self.primary_key = 'id'

  STATUSES = [ 'active', 'user disabled', 'membership disabled', 'group disabled', 'access disabled', 'server disabled' ].freeze

  belongs_to :user, class_name: 'VueScaffold::User'
  belongs_to :server
  belongs_to :group, class_name: 'VueScaffold::Group'
  belongs_to :permission, class_name: 'VueScaffold::Permission'

  def readonly? = true

  def self.vs_config
    {
      label: 'User access',
      menu: { name: 'vpn.access', parent: 'vpn', label: 'User access', icon: 'fa-clipboard-check', order: 25 },
      list: { columns: %i[user server group status devices last_connected], csv: true }, # (Download CSV: for access reviews)
      show: { columns: %i[user server group permission status devices last_connected] },
      columns: {
        user: { label: 'User', search_sql: "(SELECT u.name || ' ' || coalesce(u.email, '') FROM #{VueScaffold::User.quoted_table_name} u WHERE u.id = access_paths.user_id)",
                sort_sql: "(SELECT u.name FROM #{VueScaffold::User.quoted_table_name} u WHERE u.id = access_paths.user_id)" },
        server: { label: 'Server', search_sql: '(SELECT s.name FROM servers s WHERE s.id = access_paths.server_id)',
                  sort_sql: '(SELECT s.name FROM servers s WHERE s.id = access_paths.server_id)' },
        group: { label: 'Group', search_sql: "(SELECT g.name FROM #{VueScaffold::Group.quoted_table_name} g WHERE g.id = access_paths.group_id)",
                 sort_sql: "(SELECT g.name FROM #{VueScaffold::Group.quoted_table_name} g WHERE g.id = access_paths.group_id)" },
        permission: { label: 'Access grant' },
        status: { label: 'Status', search_ui: :select, options: { select: STATUSES.to_h { [ it, it.capitalize ] } }, # (value => label)
                  description: 'What stops it, if anything: the user, the membership, the group, the access grant or the server disabled' },
        devices: { label: 'Devices', description: 'The user\'s devices (enabled ones)' },
        last_connected: { label: 'Last connected', description: 'The user\'s latest handshake on any device and exit node: access no longer used shows here' }
      },
      includes: %i[user server group],
      # (the text box searches the free text: users' names and emails,
      # servers and groups; status, an enumeration, in the advanced search,
      # which opens from it)
      search: { columns: %i[user server group status], text: %i[user server group],
                defaults: { status: { operator: 'equals', value1: 'active' } } }, # (equals: a select's operator, the one its search form shows)
      sorting: { user: :asc, server: :asc },
      actions: { create: false, update: false, delete: false }
    }
  end

  # site admins: every path; anyone else those of the servers and the users
  # they may read (a user they may not see: never named here either)
  def self.authorized_query(user, permission = 'read', options = {})
    return none unless WireguardConfig.signed_in?(user) && permission.to_s == 'read'
    return unscoped if WireguardConfig.acting(user).admin?

    servers = Server.authorized_query(user, 'read')
    users = VueScaffold::User.respond_to?(:authorized_query) ? VueScaffold::User.authorized_query(user, 'read') : VueScaffold::User.none
    return none if VueScaffold.denied_query?(servers) || VueScaffold.denied_query?(users)

    unscoped.where(server_id: servers.unscope(:order).select(:id), user_id: users.unscope(:order).select(:id))
  end

  def self.authorized_for?(user, permission = 'read', options = {})
    WireguardConfig.signed_in?(user) && permission.to_s == 'read' && authorized_query(user).exists?
  end

  def authorized_for?(user, permission = 'read', options = {}) = self.class.authorized_query(user, permission).exists?(id)

  def to_label = "#{user&.to_label} → #{server&.to_label} (#{group&.to_label})"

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
