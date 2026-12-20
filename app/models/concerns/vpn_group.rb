# The VPN's side of vue_scaffold's groups (config/initializers/vpn.rb).
module VPNGroup
  extend ActiveSupport::Concern

  included do
    has_many :server_accesses, foreign_key: :group_id, inverse_of: :group, dependent: :destroy
  end
end
