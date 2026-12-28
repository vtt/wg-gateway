# Whether a user reaches a server through the VPN, and if not, why: the
# Access check on a server's menu (pick the user) and on a device's (pick
# the server). Step by step, as the Tunnel check:
# [ [ :ok, :fail, :warn or :info, the step, a hint (HTML) or nil ] ].
#
# - The user enabled; the server enabled and in a team.
# - Their ways to it (AccessPath, the rules the exit nodes apply): the active
#   ones named; none, each blocked one with what stops it; no route at all,
#   the server's teams and the groups that reach them.
# - Where it's routed: behind NAT its tunnel (down: the Tunnel check), or the
#   tunnel it's reached through; its Monitor, failing from an exit node.
# - Each device of theirs (or the one picked): enabled, not expired; its
#   copy, for each exit node, holding the route to it (download again); when
#   it last connected; its VPN name looked up or not.
# - An exit node not syncing: what it applies is unknown.
#
# Grants are worked out as the exit nodes apply them (Server.accessible_by,
# WireguardConfig.active, the user enabled), whoever runs the check: the
# actions decide who may check whom.
class AccessCheck
  include ActionView::Helpers::DateHelper

  attr_reader :user, :server, :device, :now

  def initialize(user:, server:, device: nil, now: Time.current)
    @user = user
    @server = server
    @device = device
    @now = now
  end

  # granted and routed now (whether a device of theirs has it apart)
  def reached? = (grant_steps + routing_steps).none? { it.first == :fail }

  # the devices on with a copy routing to it (of theirs, or the one picked)
  def ready_devices
    device_steps
    @ready_devices
  end

  def steps
    @steps ||= [ *grant_steps, *routing_steps, *device_steps, *node_steps ]
  end

  private

  def h(text) = ERB::Util.h(text)
  def ago(time) = "#{time_ago_in_words(time, from_time: now)} ago"
  def nodes = @nodes ||= Node.where(enabled: true).order(:name).to_a

  # ---- the grant: the user, the server, their ways to it ----

  def grant_steps
    @grant_steps ||= grant_steps!
  end

  def grant_steps!
    steps = []
    steps << (user.enabled ? [ :ok, "#{user.to_label} enabled", nil ]
                           : [ :fail, "#{user.to_label} is disabled", 'A disabled user reaches nothing: <strong>Security › Users</strong>, tick <strong>Enabled</strong>.' ])
    steps << (server.enabled ? [ :ok, "#{server.name} enabled", nil ]
                             : [ :fail, "#{server.name} is disabled", 'Nobody reaches it: <strong>Edit</strong> it and tick <strong>Enabled</strong>.' ])
    teams = server.teams.order(:name).to_a
    if teams.empty?
      return steps << [ :fail, "#{server.name} is in no team: nobody reaches it", 'Choose <strong>Add to team</strong> on its menu.' ]
    end

    paths = AccessPath.unscoped.where(user_id: user.id, server_id: server.id).includes(:team, :group, :access_route).to_a
    active = paths.select { it.status == 'active' }
    if active.any?
      ways = active.map { "#{it.team.name} (group #{it.group.name})" }.uniq.sort
      steps << [ :ok, "Granted through #{ways.join(', ')}", nil ]
    elsif paths.any?
      paths.sort_by { [ it.team.name, it.group.name ] }.each { steps << blocked_step(it) }
    else
      reaching = AccessRoute.where(team_id: teams.map(&:id)).includes(:group, :team).sort_by { [ it.team.name, it.group.name ] }
      groups = reaching.map { "#{it.group.name} (to #{it.team.name})" }.uniq
      steps << [ :fail, "No group of theirs has an access route to #{teams.map(&:name).to_sentence} (#{server.name}'s #{teams.size == 1 ? 'team' : 'teams'})",
                 groups.any? ? "Add them to one of the groups reaching it: #{h(groups.join(', '))} (<strong>Security › Groups</strong>, the group's <strong>Members</strong>); or <strong>Add access route</strong> on the team for a group of theirs."
                             : 'No group reaches it yet: <strong>Create security group</strong> or <strong>Add access route</strong> on the team.' ]
    end
    steps
  end

  # one way to it, and what stops it (AccessPath::STATUSES)
  def blocked_step(path)
    route = path.access_route
    way = "#{path.team.name} (group #{path.group.name})"
    case path.status
    when 'not started' then [ :fail, "Through #{way}: the access route starts #{route.starts_at.to_fs(:long)}", 'It reaches nothing before then: <strong>VPN › Access routes</strong>, an earlier <strong>Starts at</strong>, or none.' ]
    when 'expired' then [ :fail, "Through #{way}: the access route expired #{ago(route.expires_at)}", '<strong>VPN › Access routes</strong>: a later <strong>Expires at</strong>, or none.' ]
    when 'membership disabled' then [ :fail, "Through #{way}: their membership of #{path.group.name} is disabled", '<strong>Security › Groups</strong>, the group\'s <strong>Members</strong>: enable it.' ]
    when 'group disabled' then [ :fail, "Through #{way}: the group #{path.group.name} is disabled", '<strong>Security › Groups</strong>: enable it.' ]
    when 'route disabled' then [ :fail, "Through #{way}: the access route is disabled", '<strong>VPN › Access routes</strong>: tick <strong>Enabled</strong>.' ]
    when 'team disabled' then [ :fail, "Through #{way}: the team #{path.team.name} is disabled", '<strong>VPN › Teams</strong>: enable it.' ]
    else [ :fail, "Through #{way}: #{path.status}", nil ] # (the user or the server: named above)
    end
  end

  # ---- where the exit nodes route it ----

  def routing_steps
    @routing_steps ||= routing_steps!
  end

  def routing_steps!
    return [] unless server.enabled

    steps = []
    if (via = server.via_server)
      tunnel = via.wireguard_config
      steps << if !via.enabled then [ :fail, "Reached through #{via.name}, which is disabled", "Enable #{h(via.name)}: the exit nodes route #{h(server.name)} through its tunnel." ]
               elsif !tunnel&.active? then [ :fail, "Reached through #{via.name}, whose tunnel is disabled or expired", "<strong>Edit tunnel (behind NAT)</strong> on #{h(via.name)}." ]
               else tunnel_state(via, "Reached through #{via.name}'s tunnel")
               end
    elsif server.wireguard_config
      steps << if server.wireguard_config.active? then tunnel_state(server, 'Behind NAT: its tunnel')
               else [ :fail, 'Behind NAT: its tunnel is disabled or expired', '<strong>Edit tunnel (behind NAT)</strong> on its menu.' ]
               end
    end
    unless server.dns_name.blank?
      steps << [ :info, "VPN name #{server.dns_name}.#{Rails.application.config.x.vpn.dns_zone}", nil ]
    end
    steps.concat(monitor_steps)
  end

  # a tunnel's handshakes on the enabled exit nodes: up on all, some, none
  def tunnel_state(holder, label)
    peers = holder.wireguard_config.wireguard_peers.select { |peer| nodes.any? { it.id == peer.node_id } }
    up = peers.select { it.last_handshake_at && it.last_handshake_at > now - Server::TUNNEL_DOWN_AFTER }
    down = nodes.reject { |node| up.any? { it.node_id == node.id } }.map(&:name)
    hint = "<strong>Tunnel check</strong> on #{h(holder.name)}'s menu says what it lacks."
    if down.empty? then [ :ok, "#{label} is up", nil ]
    elsif up.empty? then [ :fail, "#{label} is down on every exit node", hint ]
    else [ :warn, "#{label} is down on #{down.join(', ')}: a device connected there doesn't reach it", hint ]
    end
  end

  # its Monitor's alerts on: not answering from an exit node
  def monitor_steps
    return [] unless server.monitor

    failing = VueScaffold::Alert.open.where('key LIKE ?', "server_unreachable:#{server.id}:%").pluck(:key).map { it.split(':').last }.sort
    if failing.empty? then [ [ :ok, "Answering its Monitor (#{server.monitor_label})", nil ] ]
    else [ [ :warn, "Not answering its Monitor from #{failing.join(', ')}", 'The exit node reaches it no more: is it on, and does its firewall let the exit node in? (<strong>Maintenance › Alerts</strong>)' ] ]
    end
  end

  # ---- their devices ----

  def device_steps
    @device_steps ||= device_steps!
  end

  def device_steps!
    @ready_devices = []
    devices = device ? [ device ] : user.wireguard_configs.devices.order(:name).to_a
    if devices.empty?
      return [ [ :fail, "#{user.to_label} has no devices", 'Add one on <strong>Devices</strong> and download its config (or scan its QR codes).' ] ]
    end

    loaded = Server.with_destinations.find(server.id) # (its tunnels and the one it's reached through)
    destinations = nodes.to_h { [ it.id, loaded.destinations_on(it) ] }
    devices.flat_map { device_step(it, destinations) }
  end

  # one device: on or not; its copy for each exit node holding the route; last connected
  def device_step(config, destinations)
    name = "Device #{config.name}"
    return [ [ :fail, "#{name} is disabled", config.stale_disabled_at ? "It was idle too long and was disabled #{ago(config.stale_disabled_at)}: <strong>Edit</strong> it and tick <strong>Enabled</strong>." : '<strong>Edit</strong> it and tick <strong>Enabled</strong>.' ] ] unless config.enabled
    return [ [ :fail, "#{name} expired #{ago(config.expires_at)}", '<strong>Edit</strong> it: a later <strong>Expires at</strong>, or none.' ] ] if config.expires_at && config.expires_at <= now

    peers = config.wireguard_peers.includes(:node).select { |peer| nodes.any? { it.id == peer.node_id } }.sort_by { it.node.name }
    download = 'Choose <strong>Download all</strong> on its menu (or <strong>QR codes</strong> for a phone) and replace its tunnels.'
    lacking = peers.select do |peer|
      wanted = destinations[peer.node_id].map(&:to_s)
      wanted.any? && (peer.downloaded_at.nil? || peer.downloaded_digest != peer.settings_digest || (wanted - peer.downloaded_routes.to_a).any?)
    end
    seen = peers.filter_map(&:last_handshake_at).max
    connected = seen ? "last connected #{ago(seen)}" : 'never connected'
    steps = []
    steps << if peers.none?(&:downloaded_at) then [ :fail, "#{name}: no config downloaded from here (#{connected})", download ]
             elsif lacking.size == peers.size then [ :fail, "#{name}: its config lacks the route to #{server.name}, or is out of date (#{connected})", download ]
             elsif lacking.any? then [ :warn, "#{name}: its config for #{lacking.map { it.node.name }.join(', ')} lacks the route to #{server.name}, or is out of date (#{connected})", download ]
             else
               @ready_devices << config.name
               [ :ok, "#{name}: its config routes to #{server.name} (#{connected})", nil ]
             end
    if server.dns_name.present? && !config.vpn_dns
      steps << [ :info, "#{name} doesn't look names up through the VPN: use #{server.name}'s address, not #{server.dns_name}.#{Rails.application.config.x.vpn.dns_zone}",
                 'Or <strong>Edit</strong> it: tick <strong>VPN names</strong>, then download its config again.' ]
    end
    steps
  end

  # ---- the exit nodes ----

  def node_steps
    nodes.filter_map do |node|
      next if node.synced_at && node.synced_at > now - Server::NODE_STALE_AFTER && node.sync_error.blank?

      [ :warn, "#{node.name}: exit node not syncing (#{node.sync_error.presence || (node.synced_at ? "last synced #{ago(node.synced_at)}" : 'never synced')})",
        'It may not apply the latest access: <strong>Exit nodes</strong> shows why.' ]
    end
  end
end
