# The app's own alerts (the gem's config.alerts, config/initializers/
# vue_scaffold.rb: Maintenance > Alerts, emailed to the site_email setting
# after their kind's delay): two checks the replicator runs every minute, so
# kept to a few queries and one systemctl call.
#
# - nat_tunnel_down:<server id>: a server behind NAT whose tunnel has had no
#   handshake on an exit node for Server::TUNNEL_DOWN_AFTER, having
#   connected through it before (never: still being set up). From the
#   handshakes the nodes record, which replicate: the tunnels check, the
#   cluster's (run on the primary).
# - service_down:<node>:<what>: this node's own: its WireGuard interface
#   missing, or its VPN names resolver (the vpn-dns unit, where it's
#   installed) not running. With sync_failed, the services check, each
#   node's own (run on every node).
# - sync_failed:<node>: this node's sync failing (its Sync error) for
#   SYNC_FAILING_FOR: its peers and firewall no longer follow the access.
module VPNAlerts
  module_function

  SYNC_FAILING_FOR = 10.minutes

  def tunnels(now)
    Server.enabled.joins(:wireguard_config).merge(WireguardConfig.enabled)
          .includes(wireguard_config: { wireguard_peers: :node }).order(:name).each_with_object({}) do |server, alerts|
      down = Array(server.tunnel_states(now)).select { |_, state| state == :down }.map(&:first)
      next if down.empty?

      where = down.map { |peer| "#{peer.node.name} (no handshake for #{duration(now - peer.last_handshake_at)})" }.join(', ')
      alerts["nat_tunnel_down:#{server.id}"] = "Server #{server.name} (behind NAT): its tunnel is down on #{where}. " \
                                               'Users connected through those exit nodes can\'t reach it: check the server is on, ' \
                                               'its WireGuard tunnels up (wg show) and its internet connection'
    end
  end

  def own_node(now)
    node = Node.local or return {}
    return {} unless node.enabled

    alerts = {}
    interface = Rails.application.config.x.vpn.interface
    unless NodeSync::Shell.new.interface?(interface)
      alerts["service_down:#{node.name}:wireguard"] = "Exit node #{node.name}: its WireGuard interface #{interface} is missing: no device connects through it"
    end
    unit = "vpn-dns-#{Rails.env}"
    state = unit_state(unit)
    if state && state != 'active'
      alerts["service_down:#{node.name}:vpn-dns"] = "Exit node #{node.name}: its VPN names resolver (#{unit}) is #{state}: " \
                                                    'devices with VPN names resolve nothing while connected through it'
    end
    if node.sync_error.present? && node.synced_at.to_i < (now - SYNC_FAILING_FOR).to_i
      since = node.synced_at ? "last synced #{duration(now - node.synced_at)} ago" : 'never synced'
      alerts["sync_failed:#{node.name}"] = "Exit node #{node.name} can't sync (#{since}): #{node.sync_error.truncate(300)}. " \
                                           'Its tunnels and firewall no longer follow changes to access'
    end
    alerts
  end

  # a systemd unit's ActiveState; nil where it isn't installed (development)
  def unit_state(unit)
    out = IO.popen([ 'systemctl', 'show', '-p', 'LoadState', '-p', 'ActiveState', "#{unit}.service" ], err: File::NULL, &:read)
    values = out.lines.to_h { it.chomp.split('=', 2) }
    values['LoadState'] == 'loaded' ? values['ActiveState'] : nil
  rescue SystemCallError
    nil
  end

  def duration(seconds)
    minutes = (seconds / 60).to_i
    return "#{minutes} min" if minutes < 120

    hours = minutes / 60
    hours < 48 ? "#{hours} h" : "#{hours / 24} days"
  end
end
