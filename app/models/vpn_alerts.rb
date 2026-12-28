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
# - server_unreachable:<server id>:<node>: a server with a Monitor (ping, or
#   a TCP port) not answering this node MISSES checks in a row (one lost
#   isn't down): the reachability check, each node's own, so one node's
#   path (its firewall, its routes) shows apart from the server being down
#   (every node's alert). ServerProbe does the probing, all at once.
module VPNAlerts
  module_function

  SYNC_FAILING_FOR = 10.minutes
  MISSES = 2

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

  # The probes run in a thread of their own: the replicator runs the checks
  # in its main loop, and a server not answering held it for the probe's
  # seconds. Each check starts a run (unless one still runs) and takes the
  # last one finished: a minute later, as the next check (MISSES of them
  # make an alert anyway). Its sockets only: no database in the thread.
  class BackgroundProbe
    attr_accessor :alerts # (the last reachability found: kept until a run finishes)

    def initialize
      @mutex = Mutex.new
      @thread = nil
      @finished = nil
      @alerts = {}
    end

    # a run of these probes begun (one at a time); the last one finished since
    # the previous call: [ its probes, the answered Set or what it raised ], or nil
    def take(probes)
      finished = @mutex.synchronize { @finished.tap { @finished = nil } }
      unless @thread&.alive?
        @thread = Thread.new(probes) do |list|
          result = begin
            ServerProbe.answered(list)
          rescue StandardError => e
            e
          end
          @mutex.synchronize { @finished = [ list, result ] }
        end
        @thread.report_on_exception = false
      end
      finished
    end

    def wait = @thread&.join # (tests: the run begun, finished)
  end

  def background_probe = @background_probe ||= BackgroundProbe.new

  # the servers this node monitors that didn't answer it MISSES times in a
  # row (counted in this process: the replicator's, which runs the checks);
  # its ICMP sockets refused: the one alert saying so. background: probed in
  # its thread (the replicator's check), the last finished run judged, and
  # a server probed in it alone; without, here and now.
  def reachability(now, misses: @misses ||= Hash.new(0), background: nil)
    node = Node.local or return {}
    return {} unless node.enabled

    servers = Server.enabled.where.not(monitor: nil).with_destinations.order(:name).to_h { [ it, it.monitor_probes(node) ] }.reject { |_, probes| probes.empty? }
    probed = nil
    if background
      finished = background.take(servers.values.flatten(1).uniq)
      return background.alerts unless finished # (none finished yet: as last found)

      probed, answered = finished
      raise answered if answered.is_a?(Exception)

      probed = probed.to_set
    else
      answered = servers.empty? ? Set.new : ServerProbe.answered(servers.values.flatten(1))
    end
    misses.slice!(*servers.keys.map(&:id))
    found = servers.each_with_object({}) do |(server, probes), alerts|
      next alerts.merge!(background.alerts.slice("server_unreachable:#{server.id}:#{node.name}")) if probed && probes.none? { probed.include?(it) } # (added since that run: as it was)
      next misses.delete(server.id) if probes.any? { answered.include?(it) }
      next if (misses[server.id] += 1) < MISSES

      how = server.via_server ? "that #{server.via_server.name} forwards to it (Masquerade on its tunnel) and its firewall lets #{server.via_server.name} through" :
                                "that its firewall allows #{[ node.ipv4, node.ipv6 ].compact.join(' and ')} (#{node.name}'s address)"
      alerts["server_unreachable:#{server.id}:#{node.name}"] =
        "Server #{server.name} (#{probes.map(&:first).join(', ')}#{", through #{server.via_server.name}'s tunnel" if server.via_server}) " \
        "doesn't answer #{server.monitor_tcp? ? "on TCP port #{server.monitor_port}" : 'ping'} " \
        "from exit node #{node.name}: users connected through it can't reach it. Check the server is on, and #{how}"
    end
    background ? (background.alerts = found) : found
  rescue ServerProbe::NotPermitted => e
    found = { "service_down:#{node.name}:ping" => "Exit node #{node.name} can't ping (#{e.message}): its servers' Monitor checks don't run. " \
                                                'Deploying sets it (vpn:ping: net.ipv4.ping_group_range in /etc/sysctl.d)' }
    background ? (background.alerts = found) : found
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
