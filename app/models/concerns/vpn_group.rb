# The VPN's side of vue_scaffold's groups (config/initializers/vpn.rb).
#
# A group reaches servers through its `access` grants (VPNPermission): its
# enabled, direct members do. "Add to security group" on Servers grants it.
#
# "VPN: Administrators" (seeded, made when first needed too) holds every
# permission on every server, `access` included: its members manage the
# servers, and the groups under it are its group admins' to manage
# (delegation: what it grants them is within what it holds). Its own
# `access` is on every server, not on one, so it reaches nothing itself.
module VPNGroup
  extend ActiveSupport::Concern

  ADMINISTRATORS = 'VPN: Administrators'
  # every permission a server takes (the site-wide ones aren't), its own access too
  ADMINISTRATOR_PERMISSIONS = (VueScaffold::Permission::NAMES - VueScaffold::Permission::SITE_WIDE + [ VPNPermission::ACCESS ]).freeze

  included do
    has_many :access_paths, -> { where(status: 'active') }, inverse_of: :group # (its members' ways to the servers now: a view)
  end

  class_methods do
    # The Groups list shows every group the person may read, those under
    # another too (the gem lists only the top level, the rest under
    # Children): the VPN has few parents, its security groups under
    # VPN: Administrators. Children stays, for the groups that have them.
    def vs_list_scope(nesting:, params:, user: nil) = nil
  end

  # "VPN: Administrators", with every permission on every server, and the
  # dashboard (Home: theirs, and what the groups under it are given)
  # (made once; a permission missing, added again)
  def self.administrators!
    group = VueScaffold::Group.find_or_create_by!(name: ADMINISTRATORS) do |made|
      made.description = 'Manage every server and who reaches it'
    end
    VPNPermission.grant_dashboard(group)
    ADMINISTRATOR_PERMISSIONS.each do |permission|
      group.permissions.find_or_create_by!(name: permission, item_type: 'Server', item_id: nil) do |made|
        made.permissible_self = true
        made.permissible_descendants = permission != VPNPermission::ACCESS # (access: on the servers themselves only)
        made.description = permission == VPNPermission::ACCESS ? 'Seeded: lets its group admins grant access (on every server: reaches none itself)' : 'Seeded: every server'
      end
    end
    group
  end
end
