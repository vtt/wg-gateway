require 'test_helper'

# The app's own alerts (VPNAlerts, the gem's config.alerts) and the Servers
# list's Tunnel up column: a server behind NAT's tunnel on each exit node.
class VPNAlertsTest < ActiveSupport::TestCase
  setup do
    @now = Time.current.change(usec: 0)
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', synced_at: @now)
    @hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24', synced_at: @now)
    @home = Server.create!(name: 'home')
    @home.create_wireguard_config!
  end

  test 'a tunnel up on every node: no alert; down on one it connected through: the alert, naming it' do
    handshake(@hub1, 1.minute)
    handshake(@hub2, 2.minutes)
    assert_equal [ [ 'hub1', :up ], [ 'hub2', :up ] ], states
    assert_empty VPNAlerts.tunnels(@now)

    handshake(@hub2, 22.minutes)
    assert_equal [ [ 'hub1', :up ], [ 'hub2', :down ] ], states
    alerts = VPNAlerts.tunnels(@now)
    assert_equal [ "nat_tunnel_down:#{@home.id}" ], alerts.keys
    assert_match(/\AServer home \(behind NAT\): its tunnel is down on hub2 \(no handshake for 22 min\)\./, alerts.values.first)
  end

  test 'never connected: being set up, no alert; a node not syncing, a disabled tunnel or server: not judged' do
    assert_equal [ [ 'hub1', :never ], [ 'hub2', :never ] ], states
    assert_empty VPNAlerts.tunnels(@now)

    handshake(@hub1, 1.hour)
    handshake(@hub2, 1.hour)
    @hub2.update_columns(synced_at: @now - 59.minutes)
    assert_equal [ [ 'hub1', :down ], [ 'hub2', :down ] ], states, 'synced within the hour (its full apply): judged'
    @hub2.update_columns(synced_at: @now - 2.hours) # (hub2 down itself: replication tells)
    assert_equal [ [ 'hub1', :down ] ], states
    assert_match(/down on hub1 \(no handshake for 60 min\)/, VPNAlerts.tunnels(@now).values.first)

    @home.wireguard_config.update!(enabled: false)
    assert_nil @home.reload.tunnel_states(@now)
    assert_empty VPNAlerts.tunnels(@now)
    @home.wireguard_config.update!(enabled: true)
    @home.update!(enabled: false)
    assert_empty VPNAlerts.tunnels(@now)
  end

  test 'this node: its interface missing, its resolver stopped, its sync failing a while; nothing on a machine that is no node' do
    assert_empty VPNAlerts.own_node(@now), 'no VPN_NODE: no node of its own'
    with_node('hub1', interface: false, unit: 'failed') do
      alerts = VPNAlerts.own_node(@now)
      assert_equal %w[service_down:hub1:wireguard service_down:hub1:vpn-dns], alerts.keys
      assert_match(/resolver \(vpn-dns-test\) is failed/, alerts['service_down:hub1:vpn-dns'])
    end
    with_node('hub1', interface: true, unit: nil) do
      assert_empty VPNAlerts.own_node(@now), 'up, and no resolver installed (development)'
      @hub1.update_columns(sync_error: 'wg syncconf: boom', synced_at: @now - 3.minutes)
      assert_empty VPNAlerts.own_node(@now), 'a blip'
      @hub1.update_columns(synced_at: @now - 25.minutes)
      assert_match(/\AExit node hub1 can't sync \(last synced 25 min ago\): wg syncconf: boom\./, VPNAlerts.own_node(@now)['sync_failed:hub1'])
    end
  end

  test 'the Tunnel up column: up, down naming the node, never connected; blank without a tunnel' do
    handler = Object.new.extend(Server::ScaffoldColumns)
    assert_equal '', handler.server_tunnel_status_column(Server.create!(name: 'web', ipv4: '203.0.113.5'), {})[:value]
    assert_equal 'never connected', handler.server_tunnel_status_column(@home, {})[:value]
    handshake(@hub1, 1.minute)
    handshake(@hub2, 30.minutes)
    cell = handler.server_tunnel_status_column(@home.reload, {})
    assert_equal 'down: hub2 (30 minutes ago)', cell[:value]
    assert_includes cell[:html], 'has-text-danger'
    handshake(@hub2, 1.minute)
    assert_equal 'up (2/2)', handler.server_tunnel_status_column(@home.reload, {})[:value]
  end

  test 'a Monitor: ping or a TCP port, on a server with an address of its own (one host); the port only for TCP' do
    web = Server.new(name: 'web', ipv4: '203.0.113.5', monitor: 'tcp')
    assert_not web.valid?
    assert_equal [ 'Monitor port is needed to check a TCP port' ], web.errors.full_messages
    web.monitor_port = 70_000
    assert_not web.valid?
    web.monitor_port = 22
    assert web.save
    web.update!(monitor: 'ping')
    assert_nil web.monitor_port
    web.update!(monitor: '')
    assert_nil web.reload.monitor

    @home.monitor = 'ping'
    assert_not @home.valid?
    assert_match(/needs an address of its own/, @home.errors.full_messages.first)
    lan = Server.new(name: 'lan', ipv4: '10.9.0.0/24', monitor: 'ping')
    assert_not lan.valid?
    assert_match(/a single address, not a network/, lan.errors.full_messages.first)
  end

  test "reachability: a monitored server not answering this node twice in a row, the alert naming it; ICMP refused: the one alert" do
    web = Server.create!(name: 'web', ipv4: '203.0.113.5', ipv6: '2001:db8::5', monitor: 'ping')
    ssh = Server.create!(name: 'ssh', ipv4: '203.0.113.6', monitor: 'tcp', monitor_port: 22)
    Server.create!(name: 'quiet', ipv4: '203.0.113.7') # (no Monitor: not probed)
    @hub1.update!(ipv4: '198.51.100.1')
    misses = Hash.new(0)
    answers = [ [ '203.0.113.5', nil ] ]
    probed = []
    with_node('hub1', interface: true, unit: nil) do
      with_probe(->(probes) { probed << probes.sort; Set.new(answers) }) do
        assert_empty VPNAlerts.reachability(@now, misses:)
        assert_equal [ [ [ '203.0.113.5', nil ], [ '203.0.113.6', 22 ] ] ], probed, 'IPv4 alone: hub1 has no IPv6'
        alerts = VPNAlerts.reachability(@now, misses:)
        assert_equal [ "server_unreachable:#{ssh.id}:hub1" ], alerts.keys
        assert_equal "Server ssh (203.0.113.6) doesn't answer on TCP port 22 from exit node hub1: users connected through it can't reach it. " \
                     "Check the server is on, and that its firewall allows 198.51.100.1 (hub1's address)", alerts.values.first

        answers = [ [ '203.0.113.6', 22 ] ]
        assert_empty VPNAlerts.reachability(@now, misses:), 'ssh answers again; web missed once'
        assert_equal [ "server_unreachable:#{web.id}:hub1" ], VPNAlerts.reachability(@now, misses:).keys
        assert_match(/\AServer web \(203.0.113.5\) doesn't answer ping from exit node hub1/, VPNAlerts.reachability(@now, misses:).values.first)
      end
      with_probe(->(_) { raise ServerProbe::NotPermitted, 'no' }) do
        assert_equal [ 'service_down:hub1:ping' ], VPNAlerts.reachability(@now, misses:).keys
      end
    end
  end

  test 'reachability in the background: the probes in a thread, the last finished run judged; none finished yet, as last found' do
    web = Server.create!(name: 'web', ipv4: '203.0.113.5', monitor: 'ping')
    @hub1.update!(ipv4: '198.51.100.1')
    background = VPNAlerts::BackgroundProbe.new
    misses = Hash.new(0)
    threads = []
    with_node('hub1', interface: true, unit: nil) do
      with_probe(->(_) { threads << Thread.current; Set.new }) do
        assert_empty VPNAlerts.reachability(@now, misses:, background:), 'a run begun, none finished'
        background.wait
        assert_not_equal Thread.current, threads.last, 'probed in a thread of its own'
        assert_empty VPNAlerts.reachability(@now, misses:, background:), 'one miss'
        background.wait
        alerts = VPNAlerts.reachability(@now, misses:, background:)
        assert_equal [ "server_unreachable:#{web.id}:hub1" ], alerts.keys, 'two in a row'
        assert_equal alerts, VPNAlerts.reachability(@now, misses:, background:), 'the next run not finished yet: as last found'

        ssh = Server.create!(name: 'ssh', ipv4: '203.0.113.6', monitor: 'tcp', monitor_port: 22)
        background.wait
        assert_equal [ "server_unreachable:#{web.id}:hub1" ], VPNAlerts.reachability(@now, misses:, background:).keys, 'ssh: not in that run, judged by the next'
        assert_equal 0, misses[ssh.id]
      end
      background.wait
      with_probe(->(_) { raise ServerProbe::NotPermitted, 'no' }) do
        VPNAlerts.reachability(@now, misses:, background:)
        background.wait
        assert_equal [ 'service_down:hub1:ping' ], VPNAlerts.reachability(@now, misses:, background:).keys, 'raised in the thread: the one alert'
      end
    end
  end

  test "registered with the gem: the tunnels check the cluster's, the services and reachability checks each node's; every kind critical" do
    alerts = VueScaffold.config.alerts
    assert_equal({ 'tunnels' => 'cluster', 'services' => 'node', 'reachability' => 'node' }, alerts.checks.transform_values(&:scope))
    assert_equal [ 60, 60, 60 ], alerts.checks.values.map(&:every)
    assert_empty alerts.checks['tunnels'].block.call(@now)
    handshake(@hub1, 1.minute)
    handshake(@hub2, 30.minutes)
    assert_equal [ "nat_tunnel_down:#{@home.id}" ], alerts.checks['tunnels'].block.call(@now).keys
    assert_empty alerts.checks['services'].block.call(@now), 'no VPN_NODE'
    assert_empty alerts.checks['reachability'].block.call(@now), 'no VPN_NODE'

    kinds = %w[nat_tunnel_down service_down sync_failed server_unreachable].map { alerts.kind_for(it) }
    assert_equal %w[critical critical critical critical], kinds.map(&:level)
    assert_equal %w[cluster node node node], kinds.map(&:scope)
    assert_equal 600, kinds.last.delay.to_i
    assert_nil alerts.to, 'emailed to the site_email setting'
  end

  private

  def handshake(node, ago) = @home.wireguard_config.wireguard_peers.find_by!(node:).update_columns(last_handshake_at: @now - ago)

  def states = Array(@home.reload.tunnel_states(@now)).map { |peer, state| [ peer.node.name, state ] }

  def with_probe(probe)
    real = ServerProbe.method(:answered)
    ServerProbe.define_singleton_method(:answered) { |probes, **| probe.call(probes) }
    yield
  ensure
    ServerProbe.define_singleton_method(:answered, real)
  end

  def with_node(name, interface:, unit:)
    old = ENV['VPN_NODE']
    real_interface = NodeSync::Shell.instance_method(:interface?)
    real_unit = VPNAlerts.method(:unit_state)
    ENV['VPN_NODE'] = name
    NodeSync::Shell.define_method(:interface?) { |_| interface }
    VPNAlerts.define_singleton_method(:unit_state) { |_| unit }
    yield
  ensure
    ENV['VPN_NODE'] = old
    NodeSync::Shell.define_method(:interface?, real_interface)
    VPNAlerts.define_singleton_method(:unit_state, real_unit)
  end
end
