# Applies a node's WireGuard peers and iptables rules on the machine this app
# instance runs on, and records what WireGuard reports back. Every exit node
# runs the app (its database replicated by vue_scaffold); each instance syncs
# only its own node (Node.local), from NodeSyncJob.
#
# What it sets up:
#
# - the WireGuard interface (ip link / ip address, no wg-quick: its PostUp
#   lines would run as root whatever the app wrote into them), and its key
#   and peers with `wg syncconf` from a wg(8) file, which holds only keys and
#   peers. A peer disabled, expired, or whose user or server is disabled is
#   left out, so syncconf removes it;
# - the access list, an nftables table of its own (inet <if>: wg-vpn0 is
#   vpn_wg_vpn0), replaced whole and atomically by `nft -f`: for each group
#   granted access, a set of its members' devices' addresses and one of its
#   destinations (Node#group_access), and a rule each way: a device's packet
#   to a destination of a group that holds both, and the replies (no blanket
#   "established" rule: a grant taken away cuts its open connections too).
#   It runs before iptables' FORWARD (priority filter - 10), drops
#   everything else to or from the interface, and marks what it lets through
#   (FORWARD_MARK). It grows as devices + servers per group, not as their
#   product: one iptables rule per (device, destination) outgrew the netlink
#   message an unprivileged container may send (sendmsg: Message too long);
# - iptables (and ip6tables), in chains of its own, replaced whole and
#   atomically by `iptables-restore --noflush`, named after the interface
#   (wg-vpn0: WG-VPN0-FORWARD, ...):
#     <IF>-FORWARD     accepts what the access list marked (past ufw's own
#                      FORWARD policy), drops the rest: without the nft table,
#                      nothing passes
#     <IF>-INPUT       the node itself: ping, and DNS (its resolver, below),
#                      at its own tunnel address; nothing else (the
#                      replication mesh, PostgreSQL) from the tunnels
#     <IF>-POSTROUTING the tunnels' traffic leaves from the node's public
#                      address, the one the servers allow (MASQUERADE)
#   with one jump into each from FORWARD, INPUT and POSTROUTING, added once.
#   The access list and rules are applied before the peers, so a new peer is
#   never let through unfiltered;
# - routes into the interface for the networks behind servers (their
#   allowed_ips: WireGuard picks the peer, but the kernel must send the
#   traffic to the interface first; wg-quick would add them, `wg` doesn't).
#   Tagged with a protocol of their own (ROUTE_PROTO), so only the app's
#   are changed: the ones missing added, the stale ones removed, through
#   ROUTE_HELPER (lib/sbin/vpn-routes, installed root-owned: it takes only
#   add/del <network> on stdin, never `ip -batch`, whose netns exec runs any
#   program); nothing run when they're as they should be.
#
# - the servers' names for the node's resolver (VPN names: dnsmasq, the
#   deploy's vpn-dns unit, listening on the interface only), a hosts file
#   in dns/ that it watches and reads again by itself (nothing run, no
#   sudo): each enabled server's DNS name in the zone (its dns_name), at its
#   tunnel addresses on this node when it's behind NAT, else at its own
#   address (a single host; a network has no name). Every device that asks
#   gets every name: what it may reach is still the access list's.
#
# It applies only when something changed (a digest of what it would write)
# or the interface is missing (a reboot), and in full every hour anyway (a
# flushed firewall comes back). WireGuard's handshakes and traffic are
# written back every STATS_EVERY, only when they changed; a device that has
# just connected (connected now, not at the minute before: the state file
# keeps which were) is written at once, every minute, and its owner reminded
# if its config lacks something (ConfigReminder). A device staying connected
# writes nothing in between: its traffic changes all the time, and every
# write is replicated to every node. Each minute too, its peers' connections
# (WireguardSession): one opened when a peer connects, closed when it hasn't
# had a handshake for Node::CONNECTED_WITHIN. And its usage (NodeUsage):
# the traffic since the last stats and the devices and servers connected
# each minute, added up in the state file and written once the hour is over
# (one write an hour).
#
# Commands that need root run with `sudo -n`, each exactly as
# #privileged_commands lists them: `bin/rails vpn:sudoers` writes the sudo
# rules for this node from it (sudo-rs refuses wildcards).
class NodeSync
  DEFAULT_MTU = 1420
  FULL_APPLY_EVERY = 1.hour
  STATS_EVERY = 5.minutes
  # the routing protocol number the app's routes carry (ip route ... proto 233),
  # telling them from every other route on the interface
  ROUTE_PROTO = 233
  # the root-owned helper that changes them (lib/sbin/vpn-routes; cap vpn:sudoers installs it)
  ROUTE_HELPER = '/usr/local/sbin/vpn-routes'
  # the packet mark the access list sets on what it lets through, which the
  # iptables FORWARD chain accepts (bits of its own: others' marks kept)
  FORWARD_MARK = 0x5650_0000

  Error = Class.new(StandardError)

  # The machine: root commands through sudo, and what any user may read.
  class Shell
    # runs command as root; its output, or Error (allow_failure: whether it worked)
    def run(*command, allow_failure: false, stdin: '')
      out, err, status = Open3.capture3('sudo', '-n', *command, stdin_data: stdin)
      return status.success? if allow_failure
      return out if status.success?

      hint = ' (no sudo rule for it? see bin/rails vpn:sudoers)' if err.include?('password')
      raise Error, "#{command.join(' ')}: #{err.strip.presence || "exit #{status.exitstatus}"}#{hint}"
    end

    # whether this network namespace has the interface: its sysfs entry, no
    # command run (a command could be killed under it: a service stopping
    # signals its every process, and a killed `ip link show` read as missing
    # raised a false alert on a deploy). A name that couldn't be one: no.
    def interface?(name, sysfs: '/sys/class/net')
      name.to_s.match?(/\A[\w.-]{1,15}\z/) && !name.to_s.start_with?('.') && File.exist?(File.join(sysfs, name.to_s))
    end

    # its addresses, as CIDRs (10.100.0.1/16), link-local ones left out
    def addresses(name)
      IO.popen([ 'ip', '-o', 'address', 'show', 'dev', name, 'scope', 'global' ], err: File::NULL, &:read)
        .scan(%r{\binet6?\s+(\S+/\d+)}).flatten
    end

    # its routes tagged proto, as CIDRs (a host route: /32, /128)
    def routes(name, proto)
      %w[-4 -6].flat_map do |family|
        IO.popen([ 'ip', family, '-o', 'route', 'show', 'dev', name, 'proto', proto.to_s ], err: File::NULL, &:read).lines.filter_map do |line|
          destination = line.split.first or next
          destination.include?('/') ? destination : "#{destination}/#{family == '-4' ? 32 : 128}"
        end
      end
    end

    def forwarding?(family)
      File.read(family == 4 ? '/proc/sys/net/ipv4/ip_forward' : '/proc/sys/net/ipv6/conf/all/forwarding').strip == '1'
    rescue SystemCallError
      false
    end
  end

  attr_reader :node, :interface, :dir, :shell

  def self.settings = Rails.application.config.x.vpn

  def initialize(node, interface: self.class.settings.interface, dir: self.class.settings.dir, shell: Shell.new)
    @node = node
    @interface = interface
    @dir = Pathname(dir)
    @shell = shell
  end

  # applies what's due; false when it failed (the error is on the node:
  # sync_error), the job runs again at the next minute anyway
  def run!(now: Time.current)
    apply!(now) if apply_due?(now)
    if stats_due?(now)
      record_stats!(now)
    elsif shell.interface?(interface)
      record_connections!(now)
    end
    true
  rescue Error, SystemCallError => e
    Rails.logger.error("[NodeSync] #{node.name}: #{e.message}")
    message = e.message.truncate(2000)
    node.update_columns(sync_error: message) unless node.sync_error == message
    false
  end

  def apply!(now = Time.current)
    families.each { raise Error, "IPv#{it} forwarding is off (sysctl #{it == 4 ? 'net.ipv4.ip_forward' : 'net.ipv6.conf.all.forwarding'}=1)" unless shell.forwarding?(it) }
    write_files
    shell.run('nft', '-f', nft_path.to_s) # the access list and rules first: no peer unfiltered
    families.each { shell.run(restore_command(it), '--noflush', rules_path(it).to_s) }
    ensure_jumps
    ensure_interface
    shell.run('wg', 'syncconf', interface, wg_path.to_s)
    sync_routes
    save_state(digest: digest, applied_at: now.to_i)
    node.update_columns(synced_at: now, sync_error: nil)
  end

  # handshakes and traffic from `wg show dump`, written where they changed
  # (update_columns: no audit entry, no lock_version bump; still replicated)
  def record_stats!(now = Time.current)
    peers = node.wireguard_peers.includes(:node, wireguard_config: :configurable).index_by { it.wireguard_config.public_key }
    entries = dump_entries
    in_use = []
    traffic = [ 0, 0 ]
    entries.each do |key, handshake, rx, tx|
      peer = peers[key] or next
      traffic[0] += self.class.since(peer.rx_bytes, rx)
      traffic[1] += self.class.since(peer.tx_bytes, tx)
      values = { last_handshake_at: handshake, rx_bytes: rx, tx_bytes: tx }
      in_use << peer if handshake && handshake != peer.last_handshake_at # (a new handshake: in use)
      peer.update_columns(values) if values.any? { |column, value| peer[column] != value }
    end
    save_state(stats_at: now.to_i, connected: connected_keys(entries, now))
    track_sessions(entries, now)
    track_usage(entries, now, traffic:)
    remind(in_use) # (the ones connected a while too: access granted while they were)
  end

  # every minute between them: the devices that have just connected (now,
  # not at the last check), their handshake written and their owners
  # reminded; nothing written for the others
  def record_connections!(now = Time.current)
    entries = dump_entries
    connected = connected_keys(entries, now)
    new_keys = connected - Array(state['connected'])
    if new_keys.any?
      handshakes = entries.to_h { |key, handshake, _rx, _tx| [ key, handshake ] }
      peers = node.wireguard_peers.joins(:wireguard_config).where(wireguard_configs: { public_key: new_keys })
                  .includes(:node, wireguard_config: :configurable).to_a
      peers.each { it.update_columns(last_handshake_at: handshakes[it.wireguard_config.public_key]) }
      remind(peers)
    end
    save_state(connected:)
    track_sessions(entries, now)
    track_usage(entries, now)
  end

  # bytes since the last count: a counter gone back (the interface made
  # again, the peer new) counts from zero
  def self.since(before, now) = now.to_i >= before.to_i ? now.to_i - before.to_i : now.to_i

  # the hour's usage, added up in the state file: its traffic, the most
  # devices and servers connected at once; the hours before written once
  # they're over (NodeUsage). One that can't be written yet (the database,
  # replication refusing it) waits in the state file, tried again each
  # minute (the latest USAGE_UNWRITTEN kept), while the hour goes on
  # counting; never failing the sync for it
  USAGE_UNWRITTEN = 48

  def track_usage(entries, now, traffic: [ 0, 0 ])
    usage = state['usage'].is_a?(Hash) ? state['usage'] : {}
    unwritten = Array(state['usage_unwritten'])
    hour = now.beginning_of_hour.to_i
    if usage['hour'] && usage['hour'] != hour
      unwritten << usage
      usage = {}
    end
    unwritten = unwritten.last(USAGE_UNWRITTEN).reject { write_usage(it) }
    kinds = kinds_of(connected_keys(entries, now))
    usage = usage.merge('hour' => hour, 'rx' => usage['rx'].to_i + traffic[0], 'tx' => usage['tx'].to_i + traffic[1],
                        'devices' => [ usage['devices'].to_i, kinds[:devices] ].max, 'servers' => [ usage['servers'].to_i, kinds[:servers] ].max)
    save_state(usage:, usage_unwritten: unwritten)
  rescue StandardError => e
    Rails.logger.error("[NodeSync] #{node.name}: usage: #{e.class}: #{e.message}")
  end

  # true once written
  def write_usage(usage)
    NodeUsage.record!(node, usage)
    true
  rescue StandardError => e
    Rails.logger.error("[NodeSync] #{node.name}: usage of #{Time.zone.at(usage['hour'].to_i)}: #{e.class}: #{e.message} (tried again next minute)")
    false
  end

  # its peers' connections: one opened for each peer connected now without
  # one, closed for those open no longer connected (or whose peer is gone);
  # never failing the sync for it
  def track_sessions(entries, now)
    live = entries.to_h { |key, handshake, rx, tx, endpoint| [ key, { handshake:, rx:, tx:, endpoint: } ] }
    connected = connected_keys(entries, now)
    open = WireguardSession.open.where(node_id: node.id).includes(wireguard_peer: :wireguard_config).to_a
    kept = {}
    open.each do |session|
      key = session.wireguard_peer&.wireguard_config&.public_key
      if key && connected.include?(key) && !kept.key?(key)
        kept[key] = session
      else
        values = live[key] || {}
        session.close!(handshake: values[:handshake], rx: values[:rx], tx: values[:tx], now:)
      end
    end
    fresh = connected - kept.keys
    return if fresh.empty?

    node.wireguard_peers.joins(:wireguard_config).where(wireguard_configs: { public_key: fresh }).includes(wireguard_config: :configurable).each do |peer|
      WireguardSession.open!(peer, **live[peer.wireguard_config.public_key].slice(:handshake, :endpoint, :rx, :tx), now:)
    end
  rescue StandardError => e
    Rails.logger.error("[NodeSync] #{node.name}: connections: #{e.class}: #{e.message}")
  end
  # the owners of tunnels in use whose copy lacks something (ConfigReminder):
  # never failing the sync for it
  def remind(peers)
    peers.each do |peer|
      ConfigReminder.connected(peer)
    rescue StandardError => e
      Rails.logger.error("[NodeSync] #{node.name}: reminder for #{peer.to_label}: #{e.class}: #{e.message}")
    end
  end

  # devices connected now, from WireGuard itself (a handshake within
  # Node::CONNECTED_WITHIN): one `wg show dump`, nothing written
  def connected_count(now = Time.current) = connected_by_kind(now).values.sum

  # those, as { devices: n, servers: n }: each key's config a user's device or
  # a server behind NAT (Node::CONNECTED_KINDS)
  def connected_by_kind(now = Time.current) = kinds_of(connected_keys(dump_entries, now))

  def kinds_of(keys)
    types = keys.empty? ? [] : WireguardConfig.unscoped.where(public_key: keys).pluck(:configurable_type)
    counts = { devices: 0, servers: 0 }
    types.each { |type| (kind = Node::CONNECTED_KINDS[type]) && counts[kind] += 1 }
    counts
  end

  # WireGuard's peers now: [ public key, last handshake (nil: never), bytes
  # received, bytes sent, endpoint ("(none)" before it ever connected) ]
  def dump_entries
    shell.run('wg', 'show', interface, 'dump').lines.drop(1).map do |line| # (the first line is the interface)
      key, _psk, endpoint, _allowed_ips, handshake, rx, tx = line.chomp.split("\t")
      [ key, handshake.to_i.zero? ? nil : Time.zone.at(handshake.to_i), rx.to_i, tx.to_i, endpoint ]
    end
  end

  # the public keys of those connected (a handshake within Node::CONNECTED_WITHIN)
  def connected_keys(entries, now) = entries.select { |_, handshake| handshake && handshake >= now - Node::CONNECTED_WITHIN }.map(&:first).sort

  # the peers on this node now: their config active, their user or server enabled
  def peers
    @peers ||= node.wireguard_peers.includes(wireguard_config: :configurable).sort_by(&:id)
                   .select { it.wireguard_config.active? && it.wireguard_config.configurable&.enabled? }
  end

  # the networks behind this node's servers, routed into the interface
  def routes
    @routes ||= peers.select { it.wireguard_config.server? }
                     .flat_map { |peer| peer.wireguard_config.allowed_ips.map { ApplicationRecord.cidr(it) } }.uniq.sort
  end

  # what makes the interface's routes these (ROUTE_HELPER's lines; none: as they are)
  def route_changes(current) = (current - routes).map { "del #{it}" } + (routes - current).map { "add #{it}" }

  # the resolver's names (dns_path): the servers' DNS names, in the zone, at
  # the addresses this node reaches them at (one reached through another's
  # tunnel: its own address, while that tunnel is on this node)
  def dns_hosts
    zone = self.class.settings.dns_zone
    tunnels = peers.select { it.wireguard_config.server? }.index_by { it.wireguard_config.configurable_id }
    single = ->(ip) { ip && ip.prefix == (ip.ipv4? ? 32 : 128) }
    named = {}
    Server.enabled.where.not(dns_name: nil).order(:dns_name).each do |server|
      next if server.via_server_id && !tunnels.key?(server.via_server_id) # (reached through a tunnel not on this node: not reached here)

      peer = (tunnels[server.id] unless server.via_server_id)
      addresses = (peer ? [ peer.ipv4, peer.ipv6 ] : [ server.ipv4, server.ipv6 ]).select(&single)
      named[server.dns_name] = addresses.map(&:to_s) if addresses.any?
    end
    lines = named.sort.flat_map { |name, addresses| addresses.map { "#{it} #{name}.#{zone}" } }
    "# the servers' names on #{node.name} (NodeSync: VPN names)\n#{lines.map { "#{it}\n" }.join}"
  end

  # the interface's config, in wg(8)'s format (for wg syncconf)
  def wg_conf
    lines = [ '[Interface]', "PrivateKey = #{node.wireguard_config.private_key}", "ListenPort = #{node.listen_port}" ]
    peers.each do |peer|
      config = peer.wireguard_config
      allowed = [ peer.ipv4, peer.ipv6 ].compact.map { ApplicationRecord.cidr(it) } + config.allowed_ips.map { ApplicationRecord.cidr(it) }
      lines.push('', "# #{config.to_label}", '[Peer]', "PublicKey = #{config.public_key}", "PresharedKey = #{peer.preshared_key}",
                 "AllowedIPs = #{allowed.join(', ')}")
    end
    "#{lines.join("\n")}\n"
  end

  # the rules for one family, for iptables-restore --noflush: declaring a
  # chain empties it, so each apply replaces them whole
  def rules(family)
    own = ApplicationRecord.cidr(family == 4 ? node.address_ipv4 : node.address_ipv6)
    subnet = ApplicationRecord.cidr(family == 4 ? node.tunnel_ipv4 : node.tunnel_ipv6)
    icmp = family == 4 ? '-p icmp --icmp-type echo-request' : '-p ipv6-icmp --icmpv6-type echo-request'
    established = '-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
    lines = [ '*filter', ":#{input_chain} - [0:0]", ":#{forward_chain} - [0:0]",
              "-A #{input_chain} #{established}", "-A #{input_chain} -d #{own} #{icmp} -j ACCEPT" ]
    lines.push("-A #{input_chain} -d #{own} -p udp --dport 53 -j ACCEPT", "-A #{input_chain} -d #{own} -p tcp --dport 53 -j ACCEPT") # (its resolver: VPN names)
    # the node itself and forwarding: what the access list (nft_rules) marked, nothing else
    mark = format('0x%08x', FORWARD_MARK)
    lines.push("-A #{input_chain} -m mark --mark #{mark}/#{mark} -j ACCEPT", "-A #{input_chain} -j DROP", "-A #{forward_chain} -m mark --mark #{mark}/#{mark} -j ACCEPT")
    lines.push("-A #{forward_chain} -j DROP", 'COMMIT', '*nat', ":#{nat_chain} - [0:0]",
               "-A #{nat_chain} -s #{subnet} ! -o #{interface} -j MASQUERADE", 'COMMIT')
    "#{lines.join("\n")}\n"
  end

  # The access list, for nft -f: the table made if missing, then deleted and
  # made again, in one transaction (its sets and chain replaced whole). Two
  # sets per group and family, the group's devices (their addresses here) and
  # its destinations, and a rule each way: a device in a group's set may reach
  # a destination in that group's (Node#group_access). No blanket "established"
  # rule: each group lets its own connections through, both ways, so a grant
  # taken away cuts the ones still open at the next sync (their next packet
  # is dropped), not only new ones. ICMP errors about a connection (RELATED:
  # from a router on the way, e.g. a path MTU's) carry no data and come back
  # to any peer.
  #
  # The node itself (input) is not on that way: iptables' input chain drops
  # what comes from the devices (rules). A group reaches it only at an address
  # one of its servers has on its own (a third set: the node's LAN address for
  # SSH, say), never through a network it routes: a 10.0.0.0/16 or a
  # 0.0.0.0/0 opens the servers behind the node, not the node's own services
  # (PostgreSQL on the mesh, the nginx fallback). Its replies go out unchecked
  # (output); what comes back of them is ESTABLISHED to iptables.
  def nft_rules
    mark = format('0x%08x', FORWARD_MARK)
    accept = "meta mark set meta mark or #{mark} accept"
    sets = []
    input = [ 'type filter hook input priority filter - 10; policy accept;' ]
    chain = [ "type filter hook forward priority filter - 10; policy accept;",
              %(oifname "#{interface}" meta l4proto { icmp, ipv6-icmp } ct state related #{accept}) ]
    families.each do |family|
      ip, type = family == 4 ? %w[ip ipv4_addr] : %w[ip6 ipv6_addr]
      group_access.each_with_index do |access, index|
        sources = access.sources.select { family == 4 ? it.ipv4? : it.ipv6? }.map(&:to_s).sort
        destinations = widest(access.destinations, family)
        next if sources.empty? || destinations.empty?

        devices, reached = "g#{index}_devices#{family}", "g#{index}_reached#{family}"
        sets << nft_set(devices, type, sources)
        sets << nft_set(reached, type, destinations, interval: true)
        comment = %(comment "#{access.group.name.gsub(/[^\w .:@-]/, '_')[0, 100]}")
        chain << %(iifname "#{interface}" #{ip} saddr @#{devices} #{ip} daddr @#{reached} #{accept} #{comment}) # the device's way: it starts them
        chain << %(oifname "#{interface}" ct state established,related #{ip} daddr @#{devices} #{ip} saddr @#{reached} #{accept} #{comment}) # the replies
        own = hosts(access.destinations, family)
        next if own.empty?

        sets << nft_set("g#{index}_hosts#{family}", type, own)
        input << %(iifname "#{interface}" #{ip} saddr @#{devices} #{ip} daddr @g#{index}_hosts#{family} #{accept} #{comment}) # the node itself, at a server's own address
      end
    end
    chain.push(%(iifname "#{interface}" drop), %(oifname "#{interface}" drop))
    <<~NFT
      table inet #{nft_table} {}
      delete table inet #{nft_table}
      table inet #{nft_table} {
      #{sets.join("\n")}
        chain input {
          #{input.join("\n    ")}
        }
        chain forward {
          #{chain.join("\n    ")}
        }
      }
    NFT
  end

  # every command it runs through sudo, as it runs it: the sudo rules
  def privileged_commands
    [ [ 'nft', '-f', nft_path.to_s ] ] + families.flat_map do |family|
      bin = family == 4 ? 'iptables' : 'ip6tables'
      [ [ restore_command(family), '--noflush', rules_path(family).to_s ] ] +
        jumps.flat_map { |table, chain, rule| [ [ bin, '-t', table, '-C', chain, *rule ], [ bin, '-t', table, '-I', chain, '1', *rule ] ] }
    end + interface_commands + [ flush_command, [ 'wg', 'syncconf', interface, wg_path.to_s ], [ ROUTE_HELPER, interface ], [ 'wg', 'show', interface, 'dump' ] ]
  end

  # the app's own chains, named after the interface (WG-VPN0-FORWARD), so
  # nodes of other interfaces on one machine keep theirs (15 + 12 characters:
  # within iptables' 28)
  def input_chain = "#{interface.upcase}-INPUT"
  def forward_chain = "#{interface.upcase}-FORWARD"
  def nat_chain = "#{interface.upcase}-POSTROUTING"
  # the access list's nftables table (inet), named after the interface too
  def nft_table = "vpn_#{interface.tr('^a-zA-Z0-9_', '_')}"

  def families = [ (4 if node.tunnel_ipv4), (6 if node.tunnel_ipv6) ].compact

  def wg_path = dir.join("#{interface}.conf")
  def rules_path(family) = dir.join("rules.v#{family}")
  def nft_path = dir.join("#{interface}.nft")
  # the resolver reads every file in dns/ (the deploy's vpn-dns unit: --hostsdir)
  def dns_path = dir.join('dns', 'hosts')

  private

  def group_access = @group_access ||= node.group_access

  def nft_set(name, type, elements, interval: false)
    flags = ' flags interval;' if interval
    "  set #{name} {\n    type #{type};#{flags}\n    elements = {\n      #{elements.join(",\n      ")}\n    }\n  }"
  end

  # one family's single addresses (a /32 or /128: a server's own), sorted
  def hosts(cidrs, family)
    full = family == 4 ? 32 : 128
    cidrs.map { IPAddr.new(it) }.select { (family == 4 ? it.ipv4? : it.ipv6?) && it.prefix == full }.uniq.sort.map(&:to_s)
  end

  # one family's CIDRs, sorted, those inside another left out: the wider one
  # holds them, and an interval set refuses overlapping elements. CIDRs are
  # nested or apart, so after sorting by start (the wider first) one inside
  # a kept one starts before it ends.
  def widest(cidrs, family)
    networks = cidrs.map { IPAddr.new(it) }.select { family == 4 ? it.ipv4? : it.ipv6? }
                    .sort_by { [ it.to_i, it.prefix ] }
    last = -1
    networks.filter_map do |network|
      next if network.to_i <= last

      last = network.to_range.last.to_i
      "#{network}/#{network.prefix}"
    end
  end

  def restore_command(family) = family == 4 ? 'iptables-restore' : 'ip6tables-restore'

  def jumps
    [ [ 'filter', 'INPUT', [ '-i', interface, '-j', input_chain ] ],
      [ 'filter', 'FORWARD', [ '-i', interface, '-j', forward_chain ] ],
      [ 'filter', 'FORWARD', [ '-o', interface, '-j', forward_chain ] ],
      [ 'nat', 'POSTROUTING', [ '-j', nat_chain ] ] ]
  end

  def ensure_jumps
    families.each do |family|
      bin = family == 4 ? 'iptables' : 'ip6tables'
      jumps.each do |table, chain, rule|
        shell.run(bin, '-t', table, '-I', chain, '1', *rule) unless shell.run(bin, '-t', table, '-C', chain, *rule, allow_failure: true)
      end
    end
  end

  # the interface, its addresses (the first host of each subnet) and MTU:
  # the same commands every time (each one harmless when already done)
  def interface_commands
    addresses = [ ([ node.address_ipv4, node.tunnel_ipv4 ] if node.tunnel_ipv4), ([ node.address_ipv6, node.tunnel_ipv6 ] if node.tunnel_ipv6) ].compact
    [ [ 'ip', 'link', 'add', interface, 'type', 'wireguard' ] ] +
      addresses.map { |address, subnet| [ 'ip', 'address', 'replace', "#{address}/#{subnet.prefix}", 'dev', interface ] } +
      [ [ 'ip', 'link', 'set', interface, 'mtu', (node.mtu || DEFAULT_MTU).to_s, 'up' ] ]
  end

  def ensure_interface
    commands = interface_commands
    if shell.interface?(interface)
      commands = commands.drop(1)
      # an address not its own (its subnet changed: ip address replace adds
      # the new prefix beside the old): all taken off, its own set again
      shell.run(*flush_command) if (shell.addresses(interface) - own_addresses).any?
    end
    commands.each { shell.run(*it) }
  end

  def own_addresses
    [ ("#{node.address_ipv4}/#{node.tunnel_ipv4.prefix}" if node.tunnel_ipv4), ("#{node.address_ipv6}/#{node.tunnel_ipv6.prefix}" if node.tunnel_ipv6) ].compact
  end

  def flush_command = [ 'ip', 'address', 'flush', 'dev', interface, 'scope', 'global' ]

  # the app's routes made what they should be (a batch only when they differ)
  def sync_routes
    changes = route_changes(shell.routes(interface, ROUTE_PROTO))
    shell.run(ROUTE_HELPER, interface, stdin: "#{changes.join("\n")}\n") if changes.any?
  end

  # the files root reads (the private keys in them: the app's alone)
  def write_files
    FileUtils.mkdir_p(dir, mode: 0o700)
    write(wg_path, wg_conf)
    write(nft_path, nft_rules)
    families.each { write(rules_path(it), rules(it)) }
    write_dns
  end

  # only when it changed (the resolver reads it again at each change), whole:
  # written beside it under a name the resolver skips (a dot), then renamed
  def write_dns
    FileUtils.mkdir_p(dns_path.dirname, mode: 0o700)
    content = dns_hosts
    return if (File.read(dns_path) rescue nil) == content

    temporary = dns_path.dirname.join(".#{dns_path.basename}.tmp")
    write(temporary, content)
    File.rename(temporary, dns_path)
  end

  def write(path, content)
    File.open(path, File::WRONLY | File::CREAT | File::TRUNC, 0o600) { it.write(content) }
    File.chmod(0o600, path)
  end

  def digest
    @digest ||= Digest::SHA256.hexdigest([ wg_conf, nft_rules, *families.map { rules(it) }, interface_commands.inspect, routes.inspect, dns_hosts ].join("\0"))
  end

  def apply_due?(now)
    state['digest'] != digest || state['applied_at'].to_i < (now - FULL_APPLY_EVERY).to_i || !shell.interface?(interface)
  end

  def stats_due?(now) = shell.interface?(interface) && state['stats_at'].to_i <= (now - STATS_EVERY).to_i

  def state_path = dir.join('state.json')

  def state
    @state ||= JSON.parse(File.read(state_path))
  rescue SystemCallError, JSON::ParserError
    @state = {}
  end

  def save_state(**values)
    FileUtils.mkdir_p(dir, mode: 0o700)
    @state = state.merge(values.stringify_keys)
    File.write(state_path, JSON.generate(@state))
  end
end
