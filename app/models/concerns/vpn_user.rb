# The VPN's side of vue_scaffold's users (config/initializers/vpn.rb).
module VPNUser
  extend ActiveSupport::Concern

  included do
    has_many :wireguard_configs, as: :configurable, dependent: :destroy # their devices
  end

  # the servers they may reach now (through their groups' access routes)
  def accessible_servers = Server.accessible_by(self)
end
