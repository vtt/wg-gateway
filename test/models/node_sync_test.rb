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

  test 'the access list lets each user reach only what was granted, both ways, and drops the rest' do
    nft = sync.nft_rules
    laptop4, phone4 = peer(@laptop).ipv4, peer(@phone).ipv4
    assert_includes nft, "#{laptop4} . 203.0.113.5/32"
    assert_includes nft, "#{phone4} . #{peer(@nas.wireguard_config).ipv4}/32"
    assert_includes nft, "#{phone4} . 192.168.50.0/24"
    refute_includes nft, '203.0.113.9', 'granted to no one'
    assert_equal 3, nft[/set allowed4 \{.*?\n  \}/m].scan(/^ +[\d.]+ \. /).size
    assert_includes nft, "#{peer(@laptop).ipv6} . 2001:db8::5/128"
    # the peer's way, and each grant's replies (the pairs reversed), those alone: no blanket "established" rule
    assert_includes nft, 'iifname "wg-vpn" ip saddr . ip daddr @allowed4 meta mark set meta mark or 0x56500000 accept'
    assert_includes nft, 'oifname "wg-vpn" ct state established,related ip daddr . ip saddr @allowed4 meta mark set meta mark or 0x56500000 accept'
    assert_includes nft, 'oifname "wg-vpn" ct state established,related ip6 daddr . ip6 saddr @allowed6'
    refute_match(/^\s*ct state established/, nft)
    assert nft.index('iifname "wg-vpn" drop') > nft.rindex(' accept')
    assert_match(/\Atable inet vpn_wg_vpn \{\}\ndelete table inet vpn_wg_vpn\n/, nft, 'replaced whole')

    # iptables: what the access list marked, nothing else
    v4 = sync.rules(4)
    assert_equal [ '-A WG-VPN-FORWARD -m mark --mark 0x56500000/0x56500000 -j ACCEPT', '-A WG-VPN-FORWARD -j DROP' ], v4.lines.map(&:chomp).grep(/-A WG-VPN-FORWARD/)
    assert_includes v4, '-A WG-VPN-INPUT -d 10.10.0.1/32 -p udp --dport 53 -j ACCEPT' # (its own address is a DNS server)
    assert_includes v4, '-A WG-VPN-POSTROUTING -s 10.10.0.0/24 ! -o wg-vpn -j MASQUERADE'
    refute_includes sync.rules(6), '--dport 53', 'its IPv6 address isn\'t in its dns list'
  end

  test 'a destination inside another of the same peer\'s is left out: the set refuses overlaps' do
    @web_team.servers << Server.create!(name: 'lan', ipv4: '203.0.113.0/24')
    nft = sync.nft_rules
    assert_includes nft, "#{peer(@laptop).ipv4} . 203.0.113.0/24"
    refute_includes nft, "#{peer(@laptop).ipv4} . 203.0.113.5/32"
  end

  test 'a grant taken away takes its pairs: its open connections are cut too' do
    AccessRoute.where(group: @alices).destroy_all
    refute_includes sync.nft_rules, "#{peer(@laptop).ipv4} . "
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
    assert_includes @dir.join('wg-vpn.nft').read, "#{peer(@phone).ipv4} . 203.0.113.5/32"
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

  private

  def sync = NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: @dir, shell: @shell)

  def peer(config) = config.wireguard_peers.find_by!(node: @hub)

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
    @shell.dump = ["priv\tpub\t51820\toff", "k1\tpsk\t1.2.3.4:5\t10.1.0.2/32\t#{now - 30}\t1\t2\toff",
                   "k2\tpsk\t(none)\t10.1.0.3/32\t#{now - 600}\t1\t2\toff", "k3\tpsk\t(none)\t10.1.0.4/32\t0\t0\t0\toff"].join("\n")
    assert_equal 1, sync.connected_count, 'a handshake 30 s ago; 10 min ago and never: not connected'

    @laptop.wireguard_peers.find_or_create_by!(node: other).update_columns(last_handshake_at: 6.minutes.ago) # (recorded 5 minutes apart: still connected)
    @laptop.wireguard_peers.find_by!(node: @hub).update_columns(last_handshake_at: 1.minute.ago) # (its own: WireGuard's word, not this)
    assert_equal({ @hub.id => 1, other.id => 1 }, Node.connected_counts(sync:))
    @shell.fail_on = 'wg show'
    assert_equal({ @hub.id => 1, other.id => 1 }, Node.connected_counts(sync:), 'WireGuard unreadable: its own from the database (its handshake recorded a minute ago)')
  end
end
