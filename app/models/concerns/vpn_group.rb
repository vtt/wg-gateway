# The VPN's side of vue_scaffold's groups (config/initializers/vpn.rb).
module VPNGroup
  extend ActiveSupport::Concern

  included do
    has_many :access_routes, inverse_of: :group, dependent: :destroy # (what its members reach)
    has_many :access_paths, -> { where(status: 'active') }, inverse_of: :group # (its members' ways to the servers now: a view)
  end
end
