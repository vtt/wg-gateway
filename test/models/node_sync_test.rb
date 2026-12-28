require 'test_helper'

class NodeSyncTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  # The machine, faked: records the root commands, answers `wg show dump`.
  class FakeShell
    attr_accessor :interface_up, :dump, :fail_on, :addresses_up, :routes_up
    attr_reader :commands, :stdin

    def initialize
      @commands = []
      @stdin = {}
      @interface_up = false
      @dump = ''
      @addresses_up = []
      @routes_up = []
    end

    def run(*command, allow_failure: false, stdin: '')
      @commands << command
      @stdin[command] = stdin
      raise NodeSync::Error, "#{command.join(' ')}: refused" if fail_on && command.join(' ').include?(fail_on)
      return false if allow_failure # (iptables -C: no jump yet)

      @interface_up = true if command.first(3) == %w[ip link add]
      command.first(2) == %w[wg show] ? dump : ''
    end

    def interface?(_name) = interface_up
    def addresses(_name) = addresses_up
    def routes(_name, _proto) = routes_up
    def forwarding?(_family) = true
  end

  setup do
    @dir = Pathname(Dir.mktmpdir('node_sync'))
    @shell = FakeShell.new
    @hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org',
                        tunnel_ipv4: '10.10.0.0/24', tunnel_ipv6: 'fd10:10::/64', dns: [ '10.10.0.1' ])
    @alice = user('alice')
    @bob = user('bob')
    @carol = user('carol')
    ops = VueScaffold::Group.create!(name: 'ops')
    VueScaffold::Membership.create!(group: ops, user: @bob)
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5', ipv6: '2001:db8::5')
    @nas = Server.create!(name: 'nas')
    @nas.create_wireguard_config!(allowed_ips: [ '192.168.50.0/24' ])
    Server.create!(name: 'secret', ipv4: '203.0.113.9')
    @web_team = Team.create!(name: 'web', servers: [ @web ])
    @alices = group_of(@alice)
    AccessRoute.create!(team: @web_team, group: @alices)
    AccessRoute.create!(team: Team.create!(name: 'nas', servers: [ @nas ]), group: ops)
    AccessRoute.create!(team: @web_team, group: group_of(@carol))
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @phone = @bob.wireguard_configs.create!(name: 'phone')
    @carol.wireguard_configs.create!(name: 'pc')
    @carol.update!(enabled: false)
    @bob.wireguard_configs.create!(name: 'old', enabled: false)
  end

  teardown { FileUtils.rm_rf(@dir) }

  test 'the wg config holds the active peers only, with their keys and addresses' do
    conf = sync.wg_conf
    assert_includes conf, "PrivateKey = #{@hub.wireguard_config.private_key}"
    assert_includes conf, 'ListenPort = 51821'
    assert_includes conf, "PublicKey = #{@laptop.public_key}"
    assert_includes conf, "AllowedIPs = #{peer(@laptop).ipv4}/32, #{peer(@laptop).ipv6}/128"
    assert_includes conf, "AllowedIPs = #{peer(@nas.wireguard_config).ipv4}/32, #{peer(@nas.wireguard_config).ipv6}/128, 192.168.50.0/24"
    assert_equal 3, conf.scan('[Peer]').size, 'carol is disabled, bob\'s old device too'
    refute_includes conf, '# Carol: pc'
  end

  test 'the team sets grant exactly what each user reaches, pair for pair' do
    assert_equal pairs_by_user, pairs_by_team
    assert_includes pairs_by_team, [ peer(@laptop).ipv4.to_s, '203.0.113.5/32' ]
    assert_includes pairs_by_team, [ peer(@phone).ipv4.to_s, '192.168.50.0/24' ], 'the network behind a server'
    assert_includes pairs_by_team, [ peer(@phone).ipv4.to_s, "#{peer(@nas.wireguard_config).ipv4}/32" ], 'its tunnel address here'
    assert_includes pairs_by_team, [ peer(@laptop).ipv6.to_s, '2001:db8::5/128' ]
    assert_not pairs_by_team.any? { |_, destination| destination == '203.0.113.9/32' }, 'granted to no one'

    # and still after grants change: one taken away, one given, a device off, a server in two teams
    AccessRoute.where(group: @alices).destroy_all
    AccessRoute.create!(team: @web_team, group: group_of(@bob))
    @laptop.update!(enabled: false)
    Team.create!(name: 'also web', servers: [ @web ]).then { AccessRoute.create!(team: it, group: group_of(@alice)) }
    assert_equal pairs_by_user, pairs_by_team
    assert_not pairs_by_team.any? { |source, _| source == peer(@laptop).ipv4.to_s }
  end

  test 'the access list: two sets per team, a rule each way, and the rest dropped' do
    nft = sync.nft_rules
    web = nft.lines.index { it.include?('comment "web"') && it.include?('iifname') && it.include?('_reached') }
    assert web, 'a rule for the team web'
    set_of = ->(name) { nft[/set #{name} \{.*?\n  \}/m] }
    devices, reached = nft.lines[web][/saddr @(\S+) ip daddr @(\S+)/, 1], nft.lines[web][/daddr @(\S+) meta/, 1]
    assert_includes set_of.(devices), peer(@laptop).ipv4.to_s
    assert_includes set_of.(reached), '203.0.113.5/32'
    assert_includes set_of.(reached), 'flags interval'
    # the replies: the team's sets the other way round, no blanket "established" rule
    assert_includes nft, %(oifname "wg-vpn" ct state established,related ip daddr @#{devices} ip saddr @#{reached} meta mark set meta mark or 0x56500000 accept comment "web")
    refute_match(/^\s*ct state established/, nft)
    assert nft.index('iifname "wg-vpn" drop') > nft.rindex(' accept')
    assert_match(/\Atable inet vpn_wg_vpn \{\}\ndelete table inet vpn_wg_vpn\n/, nft, 'replaced whole')
    assert_match(/ip6 saddr @t\d+_devices6 ip6 daddr @t\d+_reached6/, nft)

    # iptables: what the access list marked, nothing else
    v4 = sync.rules(4)
    assert_equal [ '-A WG-VPN-FORWARD -m mark --mark 0x56500000/0x56500000 -j ACCEPT', '-A WG-VPN-FORWARD -j DROP' ], v4.lines.map(&:chomp).grep(/-A WG-VPN-FORWARD/)
    assert_includes v4, '-A WG-VPN-INPUT -d 10.10.0.1/32 -p udp --dport 53 -j ACCEPT' # (its resolver: VPN names)
    assert_includes v4, '-A WG-VPN-POSTROUTING -s 10.10.0.0/24 ! -o wg-vpn -j MASQUERADE'
    assert_includes sync.rules(6), '-A WG-VPN-INPUT -d fd10:10::1/128 -p tcp --dport 53 -j ACCEPT'
  end

  test 'VPN names: each enabled server with a DNS name, behind NAT at its tunnel addresses here; written only when changed' do
    Server.create!(name: 'Alex\'s network attached storage', ipv4: '203.0.113.20', dns_name: 'alex-nas')
    Server.create!(name: 'office', ipv4: '10.0.2.0/24', dns_name: 'office') # (a network: no address to name)
    Server.create!(name: 'off', ipv4: '203.0.113.30', enabled: false, dns_name: 'off')
    @nas.update!(dns_name: 'nas.home')
    @web.update!(dns_name: 'web')                                               # (secret has none: not named)
    nas = peer(@nas.wireguard_config)
    assert_equal [ "# the servers' names on hub1 (NodeSync: VPN names)",
                   '203.0.113.20 alex-nas.vpn',
                   "#{nas.ipv4} nas.home.vpn", "#{nas.ipv6} nas.home.vpn",
                   '203.0.113.5 web.vpn', '2001:db8::5 web.vpn' ], sync.dns_hosts.lines.map(&:chomp)

    sync.apply!
    path = @dir.join('dns', 'hosts')
    assert_equal sync.dns_hosts, File.read(path)
    assert_equal [ 'hosts' ], Dir.children(@dir.join('dns')), 'nothing left beside it for the resolver to read'
    File.utime(Time.at(0), Time.at(0), path)
    sync.apply!
    assert_equal Time.at(0), File.mtime(path), 'unchanged: not written (the resolver reads it at each write)'
    @web.update!(dns_name: 'www')
    sync.apply!
    assert_includes File.read(path), '203.0.113.5 www.vpn'
  end

  test 'a server\'s DNS name: DNS labels, lowercased, blank for none, one server each' do
    assert_equal 'alex-home', Server.create!(name: 'Alex\'s home server', dns_name: ' Alex-Home ').dns_name
    assert_nil Server.create!(name: 'unnamed', dns_name: '  ').dns_name
    [ '-alex', 'alex-', 'alex_home', 'alex home', 'a..b', "#{'a' * 64}" ].each do |bad|
      assert_not Server.new(name: "bad #{bad}", dns_name: bad).valid?, bad.inspect
    end
    assert Server.new(name: 'two parts', dns_name: 'nas.home').valid?
    assert_not Server.new(name: 'again', dns_name: 'alex-home').valid?, 'taken'
    assert_raises(ActiveRecord::StatementInvalid) { Server.transaction(requires_new: true) { Server.where(name: 'unnamed').update_all(dns_name: 'Bad_Name') } } # (the database's rule too)
  end

  test 'VPN names on a device: its DNS the node\'s own addresses and the zone; others keep the node\'s DNS' do
    assert_match(/^DNS = 10\.10\.0\.1$/, peer(@laptop).to_conf, 'without VPN names: the node\'s DNS, no zone')
    @laptop.update!(vpn_dns: true)
    conf = peer(@laptop.reload).to_conf
    assert_match(/^DNS = 10\.10\.0\.1, fd10:10::1, vpn$/, conf)
    assert_match %r{^AllowedIPs = .*10\.10\.0\.1/32, fd10:10::1/128$}, conf, 'the node itself routed into the tunnel: its lookups reach it'
    assert_not @nas.wireguard_config.update(vpn_dns: true), 'a device\'s only'
  end

  test 'the node itself: a team reaches it only at a server\'s own address, never through a network' do
    nft = sync.nft_rules
    input = nft[/chain input \{.*?\n  \}/m]
    web = input.lines.find { it.include?('comment "web"') }
    assert web, 'the team web: its server\'s address'
    devices, hosts = web[/saddr @(\S+)/, 1], web[/daddr @(\S+)/, 1]
    set_of = ->(name) { nft[/set #{name} \{.*?\n  \}/m] }
    assert_includes set_of.(devices), peer(@laptop).ipv4.to_s
    assert_includes set_of.(hosts), '203.0.113.5'
    refute_includes set_of.(hosts), 'flags interval'
    assert_includes nft, %(iifname "wg-vpn" ip6 saddr @#{devices.sub('4', '6')} ip6 daddr @#{hosts.sub('4', '6')} meta mark set meta mark or 0x56500000 accept comment "web")
    # a network a team routes opens what is behind the node, not the node
    nft.scan(/set t\d+_hosts\d \{.*?\n  \}/m).each { refute_includes it, '192.168.50' }
    refute_match(/^\s*(iifname "wg-vpn" )?drop/, input, 'iptables drops the rest')

    # iptables: the node's input, what the access list marked, then the rest dropped
    assert_equal [ '-A WG-VPN-INPUT -m mark --mark 0x56500000/0x56500000 -j ACCEPT', '-A WG-VPN-INPUT -j DROP' ],
                 sync.rules(4).lines.map(&:chomp).grep(/-A WG-VPN-INPUT/).last(2)
  end

  test 'a destination inside another of the team\'s is left out: the set refuses overlaps' do
    @web_team.servers << Server.create!(name: 'lan', ipv4: '203.0.113.0/24')
    @web_team.servers << Server.create!(name: 'beside', ipv4: '203.0.114.7')
    assert_equal %w[203.0.113.0/24 203.0.114.7/32], sync.send(:widest, %w[203.0.113.5/32 203.0.113.0/24 203.0.114.7/32 203.0.113.128/25], 4)
    reached = sync.nft_rules[/set (t\d+_reached4) \{(?:(?!\n  \}).)*203\.0\.113\.0\/24.*?\n  \}/m]
    assert reached
    refute_includes reached, '203.0.113.5/32'
  end

  test 'a team no device reaches here, or that reaches nothing, has no sets' do
    Team.create!(name: 'empty', servers: [])
    Team.create!(name: 'nobody', servers: [ Server.create!(name: 'lonely', ipv4: '198.51.100.77') ])
    nft = sync.nft_rules
    refute_includes nft, 'comment "empty"'
    refute_includes nft, 'comment "nobody"'
    refute_includes nft, '198.51.100.77'
  end

  test "a user's routes worked out once for all their tunnels are each tunnel's own" do
    hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.11.0.0/24')
    peers = @phone.wireguard_peers.reload.includes(:node).to_a
    assert_equal 2, peers.size
    shared = WireguardPeer.device_routes(@bob, peers.map(&:node))
    peers.each { assert_equal it.routes, shared[it.node_id] }
    assert_includes shared[hub2.id], "#{@nas.wireguard_config.wireguard_peers.find_by!(node: hub2).ipv4}/32", 'its address behind NAT on that node'
  end

  test 'a grant taken away takes the device out of the team\'s set: its open connections are cut too' do
    AccessRoute.where(group: @alices).destroy_all
    refute_includes sync.nft_rules, peer(@laptop).ipv4.to_s
  end

  test 'apply sets the rules before the peers, and runs only commands the sudo rules list' do
    assert sync.run!
    commands = @shell.commands
    access = commands.index([ 'nft', '-f', @dir.join('wg-vpn.nft').to_s ])
    restore = commands.index { it.first == 'iptables-restore' }
    syncconf = commands.index { it.first(2) == %w[wg syncconf] }
    assert access < restore && restore < syncconf, 'no peer before its access list and rules'
    assert_includes commands, %w[ip link add wg-vpn type wireguard]
    assert_includes commands, [ 'ip', 'address', 'replace', '10.10.0.1/24', 'dev', 'wg-vpn' ]
    assert_includes commands, [ 'iptables', '-t', 'filter', '-I', 'FORWARD', '1', '-i', 'wg-vpn', '-j', 'WG-VPN-FORWARD' ]
    allowed = sync.privileged_commands
    commands.each { assert_includes allowed, it, "#{it.join(' ')} has no sudo rule" }

    @hub.reload
    assert @hub.synced_at
    assert_nil @hub.sync_error
    assert_equal 0o600, @dir.join('wg-vpn.conf').stat.mode & 0o777
    assert_equal 0o600, @dir.join('wg-vpn.nft').stat.mode & 0o777
  end

  test 'nothing is applied again until something changes' do
    assert sync.run!
    @shell.commands.clear
    assert sync.run!
    assert_empty @shell.commands.reject { it.first(2) == %w[wg show] }

    AccessRoute.create!(team: @web_team, group: group_of(@bob))
    assert sync.run!
    assert_includes @shell.commands, [ 'nft', '-f', @dir.join('wg-vpn.nft').to_s ]
    assert_equal pairs_by_user, pairs_by_team
    assert_includes pairs_by_team, [ peer(@phone).ipv4.to_s, '203.0.113.5/32' ]
  end

  test 'a stale address (the subnet changed) is flushed before its own is set; never otherwise' do
    @shell.interface_up = true
    @shell.addresses_up = [ '10.10.0.1/24', 'fd10:10::1/64' ]
    assert sync.run!
    refute_includes @shell.commands, %w[ip address flush dev wg-vpn scope global], 'only its own'

    @shell.commands.clear # (a fresh directory: no digest, so it applies again)
    @shell.addresses_up = [ '10.10.0.1/16', '10.10.0.1/24', 'fd10:10::1/64' ]
    fresh = NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: Pathname(Dir.mktmpdir('node_sync')), shell: @shell)
    assert fresh.run!
    flush = @shell.commands.index(%w[ip address flush dev wg-vpn scope global])
    assert flush, 'the stale /16 taken off'
    assert flush < @shell.commands.index([ 'ip', 'address', 'replace', '10.10.0.1/24', 'dev', 'wg-vpn' ])
    assert_includes fresh.privileged_commands, %w[ip address flush dev wg-vpn scope global], 'a sudo rule of its own'
  end

  test 'the networks behind a server are routed into the interface, through the route helper: the missing added, the stale removed, nothing run when as they should be' do
    helper = -> { @shell.commands.find { it.first == NodeSync::ROUTE_HELPER } }
    assert sync.run!
    assert_equal [ NodeSync::ROUTE_HELPER, 'wg-vpn' ], helper.call, 'nas\'s network'
    assert_equal "add 192.168.50.0/24\n", @shell.stdin[helper.call]
    assert_includes sync.privileged_commands, helper.call, 'a sudo rule of its own'
    assert_not sync.privileged_commands.any? { it.include?('-batch') }, 'never ip -batch'

    fresh = -> { NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: Pathname(Dir.mktmpdir('node_sync')), shell: @shell) }
    @shell.commands.clear
    @shell.routes_up = [ '192.168.50.0/24' ]
    assert fresh.call.run!
    assert_nil helper.call, 'as they should be'

    @nas.wireguard_config.update!(allowed_ips: [ '192.168.60.0/24' ])
    @shell.commands.clear
    assert fresh.call.run!
    assert_equal "del 192.168.50.0/24\nadd 192.168.60.0/24\n", @shell.stdin[helper.call]

    @nas.wireguard_config.update!(enabled: false)
    assert_empty fresh.call.routes, 'a disabled tunnel: no routes'
  end

  test 'the route helper takes only add/del of a network, every line checked before any is applied' do
    script = Rails.root.join('lib/sbin/vpn-routes').to_s
    run = ->(input, interface = 'wg-vpn0') { Open3.capture3(script, '-n', interface, stdin_data: input) }
    out, _err, status = run.call("add 192.168.201.1/32\ndel 10.9.0.0/16\nadd fd00:1::/64\n")
    assert status.success?
    assert_equal [ 'ip route replace 192.168.201.1/32 dev wg-vpn0 proto 233', 'ip route del 10.9.0.0/16 dev wg-vpn0 proto 233',
                   'ip route replace fd00:1::/64 dev wg-vpn0 proto 233' ], out.lines.map(&:chomp)
    [ "add 0.0.0.0/0\n", "add ::/0\n", "add default\n", "add 1.2.3.0/24 via 1.1.1.1\n", "netns exec x sh\n", "add 999.1.1.1/32\n", "add *\n",
      "add 10.0.0.0/8\nnetns exec x sh\n" ].each do |input|
      out, _err, status = run.call(input)
      assert_equal 2, status.exitstatus, input
      assert_empty out, "nothing applied: #{input}"
    end
    assert_equal 2, run.call('', 'wg;rm').last.exitstatus
  end

  test 'a missing interface (a reboot) is set up again' do
    assert sync.run!
    @shell.interface_up = false
    @shell.commands.clear
    assert sync.run!
    assert_includes @shell.commands, %w[ip link add wg-vpn type wireguard]
  end

  test 'handshakes and traffic are written back' do
    sync.run!
    at = 1.minute.ago.change(usec: 0)
    @shell.dump = "priv\tpub\t51821\toff\n#{@laptop.public_key}\tpsk\t198.51.100.1:4000\t10.10.0.3/32\t#{at.to_i}\t1500\t2600\t0\n"
    sync.record_stats!
    peer = peer(@laptop).reload
    assert_equal at, peer.last_handshake_at
    assert_equal [ 1500, 2600 ], [ peer.rx_bytes, peer.tx_bytes ]
    assert_equal 0, peer.lock_version, 'stats don\'t bump lock_version (no stale edits for admins)'
  end

  test 'a device that has just connected: written within the minute; one staying connected: only with the stats' do
    now = Time.current.change(usec: 0)
    phone = "#{@phone.public_key}\tpsk\t198.51.100.2:4000\t10.10.0.4/32"
    laptop = "#{@laptop.public_key}\tpsk\t198.51.100.1:4000\t10.10.0.3/32"
    @shell.dump = "priv\tpub\t51821\toff\n#{laptop}\t#{(now - 60).to_i}\t100\t200\t0\n#{phone}\t0\t0\t0\t0\n"
    sync.run!(now:) # (stats: the laptop's handshake and traffic, it connected)
    assert_equal now - 60, peer(@laptop).reload.last_handshake_at

    # a minute on: the phone connects; the laptop's new handshake and traffic wait for the stats
    @shell.dump = "priv\tpub\t51821\toff\n#{laptop}\t#{(now + 50).to_i}\t900\t900\t0\n#{phone}\t#{(now + 55).to_i}\t10\t20\t0\n"
    sync.run!(now: now + 60)
    assert_equal now + 55, peer(@phone).reload.last_handshake_at, 'just connected: written'
    assert_equal [ 0, 0 ], [ peer(@phone).rx_bytes, peer(@phone).tx_bytes ], '(its traffic with the stats)'
    assert_equal [ now - 60, 100 ], [ peer(@laptop).reload.last_handshake_at, peer(@laptop).rx_bytes ], 'staying connected: nothing written'

    # another minute: the phone stays connected, nothing new
    @shell.dump = "priv\tpub\t51821\toff\n#{laptop}\t#{(now + 50).to_i}\t900\t900\t0\n#{phone}\t#{(now + 115).to_i}\t30\t40\t0\n"
    sync.run!(now: now + 120)
    assert_equal now + 55, peer(@phone).reload.last_handshake_at

    sync.run!(now: now + NodeSync::STATS_EVERY) # (the stats: everything)
    assert_equal [ now + 115, 30 ], [ peer(@phone).reload.last_handshake_at, peer(@phone).rx_bytes ]
    assert_equal [ now + 50, 900 ], [ peer(@laptop).reload.last_handshake_at, peer(@laptop).rx_bytes ]
  end

  test 'connections: opened when a peer connects (from where, its counters), kept while it stays, closed at its last handshake with its traffic' do
    now = Time.current.change(usec: 0)
    laptop = ->(handshake, rx, tx, endpoint = '198.51.100.1:4000') { "#{@laptop.public_key}\tpsk\t#{endpoint}\t10.10.0.3/32\t#{handshake}\t#{rx}\t#{tx}\t0" }
    phone = ->(handshake) { "#{@phone.public_key}\tpsk\t[2001:db8::7]:4000\t10.10.0.4/32\t#{handshake}\t5\t6\t0" }
    dump = ->(*lines) { @shell.dump = (["priv\tpub\t51821\toff"] + lines).join("\n") + "\n" }

    dump.(laptop.((now - 30).to_i, 100, 200), "#{@phone.public_key}\tpsk\t(none)\t10.10.0.4/32\t0\t0\t0\t0")
    sync.run!(now:)
    session = WireguardSession.sole
    assert_equal [ peer(@laptop), @hub.id, 'Alice: laptop', '198.51.100.1', now - 30, nil, 100, 200 ],
                 [ session.wireguard_peer, session.node_id, session.label, session.endpoint.to_s, session.started_at, session.ended_at, session.rx_start, session.tx_start ]

    dump.(laptop.((now + 90).to_i, 900, 700), phone.((now + 100).to_i)) # (a minute on: the laptop stays, the phone connects)
    sync.run!(now: now + 120)
    assert_equal 2, WireguardSession.count, 'the laptop\'s kept; the phone\'s opened'
    assert_equal '2001:db8::7', WireguardSession.find_by!(wireguard_peer: peer(@phone)).endpoint.to_s

    dump.(laptop.((now + 90).to_i, 1000, 900), phone.((now + 220).to_i)) # (the laptop's last handshake 4 minutes ago: gone)
    sync.run!(now: now + 330)
    session.reload
    assert_equal [ now + 90, 900, 700 ], [ session.ended_at, session.rx_bytes, session.tx_bytes ], 'closed at its last handshake, its traffic since it connected'
    assert_nil WireguardSession.find_by!(wireguard_peer: peer(@phone)).ended_at

    dump.(laptop.((now + 400).to_i, 50, 60), phone.((now + 400).to_i)) # (back, the interface made again: counters from 0)
    sync.run!(now: now + 420)
    assert_equal 2, WireguardSession.where(wireguard_peer: peer(@laptop)).count, 'a new connection'
    assert_equal 1, WireguardSession.open.where(wireguard_peer: peer(@laptop)).count

    @laptop.destroy! # (deleted: its history kept, apart from it)
    dump.(phone.((now + 470).to_i))
    sync.run!(now: now + 480)
    assert_equal [ nil ], WireguardSession.where(label: 'Alice: laptop').pluck(:wireguard_peer_id).uniq
    assert_equal 2, WireguardSession.where(label: 'Alice: laptop').count
    assert WireguardSession.where(label: 'Alice: laptop').all?(&:ended_at), 'its open one closed'
  end

  test 'usage: the hour\'s traffic and most devices at once added up in the state file, written once the hour is over' do
    hour = Time.current.beginning_of_hour - 3.hours
    laptop = ->(handshake, rx, tx) { "#{@laptop.public_key}\tpsk\t198.51.100.1:4000\t10.10.0.3/32\t#{handshake.to_i}\t#{rx}\t#{tx}\t0" }
    phone = ->(handshake, rx, tx) { "#{@phone.public_key}\tpsk\t198.51.100.2:4000\t10.10.0.4/32\t#{handshake.to_i}\t#{rx}\t#{tx}\t0" }
    dump = ->(*lines) { @shell.dump = ([ "priv\tpub\t51821\toff" ] + lines).join("\n") + "\n" }

    dump.(laptop.(hour + 9.minutes, 100, 200), phone.(0, 0, 0))
    sync.run!(now: hour + 10.minutes) # (stats: the laptop's 100 and 200 since nothing)
    dump.(laptop.(hour + 11.minutes, 100, 200), phone.(hour + 11.minutes, 5, 6))
    sync.run!(now: hour + 12.minutes) # (a minute's check: two devices at once)
    dump.(laptop.(hour + 15.minutes, 1000, 900), phone.(hour + 11.minutes, 5, 6))
    sync.run!(now: hour + 16.minutes) # (stats: +900 +700, the phone's +5 +6)
    assert_empty NodeUsage.all, 'nothing written while the hour lasts'
    assert_equal [ 1005, 906, 2 ], sync.send(:state)['usage'].values_at('rx', 'tx', 'devices')

    dump.(laptop.(hour + 61.minutes, 50, 60), phone.(hour + 11.minutes, 5, 6)) # (the next hour; the interface made again: from 0)
    sync.run!(now: hour + 62.minutes)
    usage = NodeUsage.sole
    assert_equal [ @hub.id, hour, 1005, 906, 2, 0 ], [ usage.node_id, usage.hour, usage.rx_bytes, usage.tx_bytes, usage.devices_peak, usage.servers_peak ]

    dump.(laptop.(hour + 125.minutes, 80, 70), phone.(hour + 11.minutes, 5, 6))
    sync.run!(now: hour + 126.minutes)
    assert_equal [ [ hour, 1005, 906, 2 ], [ hour + 1.hour, 50, 60, 1 ] ], NodeUsage.order(:hour).pluck(:hour, :rx_bytes, :tx_bytes, :devices_peak), 'counted from 0 after the reset'
    assert_equal [ 30, 10 ], sync.send(:state)['usage'].values_at('rx', 'tx'), 'the hour after: in the state file'

    failing = ->(*) { raise ActiveRecord::StatementInvalid, 'refused' } # (an hour that can't be written: it waits, the next counts on)
    NodeUsage.singleton_class.alias_method :record_for_real!, :record!
    NodeUsage.define_singleton_method(:record!, &failing)
    dump.(laptop.(hour + 185.minutes, 100, 90), phone.(hour + 11.minutes, 5, 6))
    sync.run!(now: hour + 186.minutes)
    assert_equal 2, NodeUsage.count
    assert_equal [ [ (hour + 2.hours).to_i, 30, 10 ] ], sync.send(:state)['usage_unwritten'].map { it.values_at('hour', 'rx', 'tx') }
    assert_equal [ 20, 20 ], sync.send(:state)['usage'].values_at('rx', 'tx'), 'the new hour counting meanwhile'
  ensure
    if NodeUsage.singleton_class.method_defined?(:record_for_real!)
      NodeUsage.singleton_class.alias_method :record!, :record_for_real!
      NodeUsage.singleton_class.remove_method :record_for_real!
    end
  end

  test 'usage: an hour that couldn\'t be written is written at the next minute' do
    hour = Time.current.beginning_of_hour - 2.hours
    File.write(sync.send(:state_path).tap { FileUtils.mkdir_p(it.dirname) }, JSON.generate('usage_unwritten' => [ { 'hour' => hour.to_i, 'rx' => 7, 'tx' => 8, 'devices' => 1, 'servers' => 0 } ]))
    @shell.dump = "priv\tpub\t51821\toff\n"
    sync.run!(now: hour + 2.hours + 5.minutes)
    assert_equal [ [ hour, 7, 8 ] ], NodeUsage.pluck(:hour, :rx_bytes, :tx_bytes)
    assert_empty sync.send(:state)['usage_unwritten']
  end

  test 'a failure is recorded on the node, and the next success clears it' do
    @shell.fail_on = 'iptables-restore'
    refute sync.run!
    assert_match(/iptables-restore .*refused/, @hub.reload.sync_error)

    @shell.fail_on = nil
    assert sync.run!
    assert_nil @hub.reload.sync_error
  end

  test 'the job syncs the node this instance runs on, and requests one after a change' do
    with_env('VPN_NODE' => 'hub1') do
      assert_equal @hub, Node.local
      assert_enqueued_with(job: NodeSyncJob) { @alice.wireguard_configs.create!(name: 'tablet') }
    end
    with_env('VPN_NODE' => nil) do
      assert_nil Node.local
      assert_no_enqueued_jobs { @alice.wireguard_configs.create!(name: 'watch') }
    end
  end

  test 'a machine finds its node by its own key, so the node may be renamed' do
    with_env('VPN_NODE' => 'hub1') do
      assert_nil @hub.instance
      assert_equal @hub, Node.local # (not claimed yet: by its name)

      @hub.claim!
      assert_equal 'hub1', @hub.reload.instance
      VueScaffold.trusted_write { @hub.update!(name: 'helsinki') }
      assert_equal @hub, Node.local # (renamed: still this machine's)
    end
    with_env('VPN_NODE' => 'node1') do
      assert_nil Node.local # (another machine: not this node, by name or key)
    end
    # a node claimed by one machine isn't found by its name from another
    with_env('VPN_NODE' => 'helsinki') { assert_nil Node.local }
  end

  test "the job claims the node it found by its name" do
    with_env('VPN_NODE' => 'hub1') do
      original = NodeSync.method(:new)
      NodeSync.define_singleton_method(:new) { |*| Struct.new(:run!).new(true) } # (no WireGuard here)
      begin
        NodeSyncJob.perform_now
      ensure
        NodeSync.singleton_class.send(:remove_method, :new)
      end
      assert_equal original, NodeSync.method(:new)
      assert_equal 'hub1', @hub.reload.instance
    end
  end

  test "the shell's interface check: the namespace's sysfs entry, no command run; a name that couldn't be one is no interface" do
    shell = NodeSync::Shell.new
    assert shell.interface?('lo'), 'every namespace has lo'
    assert_not shell.interface?('wg-none-here')
    Dir.mktmpdir do |sysfs|
      FileUtils.touch(File.join(sysfs, 'wg-vpn'))
      assert shell.interface?('wg-vpn', sysfs:)
      assert_not shell.interface?('wg-other', sysfs:)
      assert_not shell.interface?('../wg-vpn', sysfs:)
      assert_not shell.interface?('..', sysfs:)
      assert_not shell.interface?('', sysfs:)
      assert_not shell.interface?('a-name-longer-than-15', sysfs:)
    end
  end

  private

  def sync = NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: @dir, shell: @shell)

  def peer(config) = config.wireguard_peers.find_by!(node: @hub)

  # [device address, destination] each way of working it out: per user (the
  # reference) and per team (what the node applies)
  def pairs_by_user
    @hub.reload.access_rules.flat_map { |peer, destinations| [ peer.ipv4, peer.ipv6 ].compact.flat_map { |a| destinations.map { [ a.to_s, it ] } } }.to_set
  end

  def pairs_by_team
    @hub.reload.team_access.flat_map { |access| access.sources.flat_map { |a| access.destinations.map { [ a.to_s, it ] } } }.to_set
  end

  def user(login) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid")

  def with_env(values)
    old = values.keys.to_h { [ it, ENV[it] ] }
    values.each { |k, v| ENV[k] = v }
    yield
  ensure
    old.each { |k, v| ENV[k] = v }
  end

  test 'connected now: its own node live from WireGuard, the others from their recorded handshakes' do
    other = Node.create!(name: 'hub9', endpoint: 'hub9.example.org', tunnel_ipv4: '10.90.0.0/24')
    sync = NodeSync.new(@hub, interface: "wg-test", dir: @dir, shell: @shell)
    now = Time.current.to_i
    nas = @nas.wireguard_config.public_key
    @shell.dump = ["priv\tpub\t51820\toff", "#{@laptop.public_key}\tpsk\t1.2.3.4:5\t10.1.0.2/32\t#{now - 30}\t1\t2\toff",
                   "#{@phone.public_key}\tpsk\t(none)\t10.1.0.3/32\t#{now - 600}\t1\t2\toff", "k3\tpsk\t(none)\t10.1.0.4/32\t0\t0\t0\toff",
                   "#{nas}\tpsk\t1.2.3.5:6\t10.1.0.5/32\t#{now - 20}\t1\t2\toff", "gone\tpsk\t(none)\t10.1.0.6/32\t#{now - 10}\t1\t2\toff"].join("\n")
    assert_equal({ devices: 1, servers: 1 }, sync.connected_by_kind, 'a handshake 30 s ago; 10 min ago and never: not connected; a key of no config: not counted')
    assert_equal 2, sync.connected_count

    @laptop.wireguard_peers.find_or_create_by!(node: other).update_columns(last_handshake_at: 6.minutes.ago) # (recorded 5 minutes apart: still connected)
    @laptop.wireguard_peers.find_by!(node: @hub).update_columns(last_handshake_at: 1.minute.ago) # (its own: WireGuard's word, not this)
    @nas.wireguard_config.wireguard_peers.find_by!(node: other).update_columns(last_handshake_at: 1.minute.ago)
    assert_equal({ @hub.id => 2, other.id => 2 }, Node.connected_counts(sync:))
    assert_equal({ @hub.id => { devices: 1, servers: 1 }, other.id => { devices: 1, servers: 1 } }, Node.connected_by_kind(sync:))
    @shell.fail_on = 'wg show'
    assert_equal({ @hub.id => { devices: 1, servers: 0 }, other.id => { devices: 1, servers: 1 } }, Node.connected_by_kind(sync:), 'WireGuard unreadable: its own from the database (its handshake recorded a minute ago)')
  end
end
