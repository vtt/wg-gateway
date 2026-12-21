# The VPN's side of vue_scaffold's groups (config/initializers/vpn.rb).
module VPNGroup
  extend ActiveSupport::Concern

  included do
    has_many :access_routes, as: :grantee, inverse_of: :grantee, dependent: :destroy
  end
end
