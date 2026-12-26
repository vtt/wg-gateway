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

  test "registered with the gem: the tunnels check the cluster's, the services check each node's; every kind critical" do
    alerts = VueScaffold.config.alerts
    assert_equal({ 'tunnels' => 'cluster', 'services' => 'node' }, alerts.checks.transform_values(&:scope))
    assert_equal [ 60, 60 ], alerts.checks.values.map(&:every)
    assert_empty alerts.checks['tunnels'].block.call(@now)
    handshake(@hub1, 1.minute)
    handshake(@hub2, 30.minutes)
    assert_equal [ "nat_tunnel_down:#{@home.id}" ], alerts.checks['tunnels'].block.call(@now).keys
    assert_empty alerts.checks['services'].block.call(@now), 'no VPN_NODE'

    kinds = %w[nat_tunnel_down service_down sync_failed].map { alerts.kind_for(it) }
    assert_equal %w[critical critical critical], kinds.map(&:level)
    assert_equal %w[cluster node node], kinds.map(&:scope)
    assert_nil alerts.to, 'emailed to the site_email setting'
  end

  private

  def handshake(node, ago) = @home.wireguard_config.wireguard_peers.find_by!(node:).update_columns(last_handshake_at: @now - ago)

  def states = Array(@home.reload.tunnel_states(@now)).map { |peer, state| [ peer.node.name, state ] }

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
