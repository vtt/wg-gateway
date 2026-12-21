# The VPN's side of vue_scaffold's users (config/initializers/vpn.rb).
module VPNUser
  extend ActiveSupport::Concern

  included do
    has_many :wireguard_configs, as: :configurable, dependent: :destroy # their devices
    has_many :access_routes, as: :grantee, inverse_of: :grantee, dependent: :destroy

    # every user joins "VPN: Users" (its dashboard: Home), the system's write
    after_create :join_vpn_users
  end

  USERS_GROUP = 'VPN: Users'

  # "VPN: Users": the site-wide dashboard permission, nothing else (made once;
  # the permission added again if missing). Give nobody the manager or admin
  # role in it: those manage every user's memberships and accounts.
  def self.users_group!
    group = VueScaffold::Group.find_or_create_by!(name: USERS_GROUP) do |made|
      made.description = 'Every user, joined when created: the dashboard (Home)'
    end
    group.permissions.find_or_create_by!(name: 'dashboard', item_type: nil, item_id: nil) do |made|
      made.permissible_self = true
      made.description = 'Seeded: Home, the dashboard'
    end
    group
  end

  # the servers they may reach now (their own grants and their groups')
  def accessible_servers = Server.accessible_by(self)

  def join_vpn_users
    group = VPNUser.users_group!
    VueScaffold::Membership.find_or_create_by!(group: group, user: self) unless immutable
  end
end
