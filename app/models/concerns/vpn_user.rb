# The VPN's side of vue_scaffold's users (config/initializers/vpn.rb).
module VPNUser
  extend ActiveSupport::Concern

  included do
    has_many :wireguard_configs, as: :configurable, dependent: :destroy # their devices
    has_many :server_accesses, foreign_key: :user_id, inverse_of: :user, dependent: :destroy
  end

  # the servers they may reach now (their own grants and their groups')
  def accessible_servers = Server.accessible_by(self)
end
