# The VPN's side of vue_scaffold's permissions (config/initializers/vpn.rb):
# Server's own `access` permission is who reaches which servers.
#
# A user reaches a server only as an enabled, direct member of an enabled
# group holding an enabled `access` on that one server (item_id set,
# permissible_self): the access_paths view, Server.accessible_by and the exit
# nodes' rules (Node#group_access) all read these grants alone. Never through
# a child group, a grant on every server (VPN: Administrators': for its
# group admins to delegate), or `read` (administration: who sees a server).
#
# Granted with "Add to security group" on Servers, taken back with "Remove
# from security group"; the gem's Permissions screen works as well, and
# refuses an `access` on one server that would grant nothing (not
# permissible_self). A group given access gets the site-wide dashboard
# (Home: what its members reach and their tunnels) if it lacks it; one an
# administrator disabled stays disabled. A deleted server takes its grants
# (Server: dependent: :destroy), and its recovery brings them back.
module VPNPermission
  extend ActiveSupport::Concern

  ACCESS = 'access'

  included do
    validate :access_grants_something, if: :access_on_server?
    after_save :grant_group_dashboard, if: -> { access_on_server? && enabled }
  end

  class_methods do
    # the grants that let a group's members reach a server: access on one server
    def access_grants = unscoped.where(name: ACCESS, item_type: 'Server', permissible_self: true).where.not(item_id: nil)

    # the grants in force: enabled, of an enabled group
    def active_access_grants = access_grants.where(enabled: true).where(group_id: VueScaffold::Group.unscoped.where(enabled: true).select(:id))

    # those of the enabled groups the user is an enabled, direct member of
    def access_granted_to(user)
      active_access_grants.where(group_id: VueScaffold::Membership.unscoped.where(user_id: user.id, enabled: true).select(:group_id))
    end
  end

  # the site-wide dashboard (Home), which every group that reaches servers
  # holds: a user in no such group has no Home
  def self.dashboard_attributes
    { name: 'dashboard', item_type: nil, item_id: nil, permissible_self: true, description: 'Home: the dashboard' }
  end

  # (found or made; held but disabled: left as an administrator set it)
  def self.grant_dashboard(group)
    group.permissions.find_or_create_by!(dashboard_attributes.slice(:name, :item_type, :item_id)) { it.assign_attributes(dashboard_attributes) }
  end

  # { server id => [ the names of the user's groups granting it ] }: what
  # My access and the access email show beside each server
  def self.group_names_by_server(user, server_ids = nil)
    grants = VueScaffold::Permission.access_granted_to(user)
    grants = grants.where(item_id: server_ids) if server_ids
    grants.joins(:group).order('groups.name').pluck(:item_id, 'groups.name').group_by(&:first).transform_values { |rows| rows.map(&:last).uniq }
  end

  def access_on_server? = name == ACCESS && item_type == 'Server' && item_id.present?

  private

  def access_grants_something
    errors.add(:permissible_self, 'must be on: access to a server is granted to the server itself (off, it grants nothing)') unless permissible_self
  end

  # (no check of who granted it, nor the delegation cap: the dashboard
  # comes with reaching servers, the app's own write)
  def grant_group_dashboard
    VueScaffold.trusted_write { VPNPermission.grant_dashboard(group) } if group
  end
end
