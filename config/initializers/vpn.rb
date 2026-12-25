# The exit node's WireGuard interface (at most 15 characters; not the
# replication mesh's) and the directory its config and rules are written to,
# readable by the app's user only (they hold private keys).
Rails.application.config.x.vpn.interface = ENV.fetch('VPN_INTERFACE', 'wg-vpn')
Rails.application.config.x.vpn.dir = Pathname(ENV.fetch('VPN_DIR', Rails.root.join('storage/wireguard').to_s))
# the zone the exit nodes' resolver answers for: each server's name in it
# (alex-home.vpn), for the devices that look names up through it
# (VPN names). Not .local (mDNS: devices don't ask DNS for it). The deploy
# sets the same in the resolver's unit (set :vpn_dns_zone)
Rails.application.config.x.vpn.dns_zone = ENV.fetch('VPN_DNS_ZONE', 'vpn')
# the most devices a user may have
Rails.application.config.x.vpn.max_devices = ENV.fetch('VPN_MAX_DEVICES', 10).to_i

# The VPN's associations on vue_scaffold's platform models; their changes
# (a user or group disabled, a membership) resync this node's rules.
Rails.application.config.to_prepare do
  VueScaffold::User.include(VPNUser, NodeSyncTrigger)
  VueScaffold::Group.include(VPNGroup, NodeSyncTrigger)
  VueScaffold::Membership.include(NodeSyncTrigger)
end

# Device housekeeping (DeviceHousekeeping): a device idle this many days (no
# handshake on any exit node, nor made or enabled again since) is stale, its
# owner emailed; disabled after the second (0: never disabled)
Rails.application.config.x.vpn.stale_after = ENV.fetch('VPN_STALE_DAYS', 90).to_i.days
Rails.application.config.x.vpn.stale_disable_after = ENV.fetch('VPN_STALE_DISABLE_DAYS', 180).to_i.days
# the connection history (WireguardSession): kept this many days after they ended
Rails.application.config.x.vpn.connection_history = ENV.fetch('VPN_CONNECTION_DAYS', 90).to_i.days
# users emailed what they reach, once their access hasn't changed for this
# many minutes (AccessNotice; 0: never emailed)
Rails.application.config.x.vpn.access_notice_after = ENV.fetch('VPN_ACCESS_NOTICE_MINUTES', 60).to_i.minutes
