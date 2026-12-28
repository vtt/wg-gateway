require 'test_helper'

# A server reached through another's tunnel (Server#via_server): a host on
# the network behind a server behind NAT, a server of its own (its name,
# teams and Monitor), reached at its own address while that tunnel is on.
class ServerViaTest < ActiveSupport::TestCase
  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', synced_at: Time.current)
    @hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24', synced_at: Time.current)
    @home = Server.create!(name: 'home', dns_name: 'home')
    @tunnel = @home.create_wireguard_config!(allowed_ips: [ '192.168.203.0/24' ], masquerade: true)
    @dev = Server.create!(name: 'dev', ipv4: '192.168.203.10', via_server: @home, dns_name: 'dev')
  end

  test 'reached at its own address on every node the tunnel is on; nowhere while the tunnel or its server is off' do
    assert_equal [ '192.168.203.10/32' ], @dev.destinations_on(@hub1)
    assert_equal [ '192.168.203.10/32' ], @dev.destinations_on(@hub2)
    @tunnel.update!(enabled: false)
    assert_empty @dev.reload.destinations_on(@hub1)
    @tunnel.update!(enabled: true)
    @home.update!(enabled: false)
    assert_empty @dev.reload.destinations_on(@hub1)
  end

  test 'its own teams: a group given dev alone reaches its address, not the rest of the network; the tunnel\'s own teams still reach it all' do
    alice = user('alice')
    bob = user('bob')
    AccessRoute.create!(team: Team.create!(name: 'dev', servers: [ @dev ]), group: group_of(alice))
    AccessRoute.create!(team: Team.create!(name: 'home', servers: [ @home ]), group: group_of(bob))
    laptop = alice.wireguard_configs.create!(name: 'laptop')
    pc = bob.wireguard_configs.create!(name: 'pc')
    home_peer = @tunnel.wireguard_peers.find_by!(node: @hub1)

    rules = @hub1.reload.access_rules
    assert_equal [ '192.168.203.10/32' ], rules[laptop.wireguard_peers.find_by!(node: @hub1)]
    assert_equal [ "#{home_peer.ipv4}/32", '192.168.203.0/24' ].sort, rules[pc.wireguard_peers.find_by!(node: @hub1)].sort
    by_team = @hub1.team_access.to_h { [ it.team.name, it.destinations ] }
    assert_equal [ '192.168.203.10/32' ], by_team['dev'], 'the node applies the same'
    assert_equal [ '192.168.203.10/32' ], WireguardPeer.device_routes(alice, [ @hub1 ])[@hub1.id], 'the route in her download'
  end

  test "VPN names: its own address, on the nodes its tunnel is on; the tunnel's server at its tunnel address" do
    home_peer = @tunnel.wireguard_peers.find_by!(node: @hub1)
    hosts = NodeSync.new(@hub1.reload).dns_hosts.lines.map(&:chomp).drop(1)
    assert_equal [ '192.168.203.10 dev.vpn', "#{home_peer.ipv4} home.vpn" ], hosts
    @tunnel.update!(enabled: false)
    assert_empty NodeSync.new(@hub1.reload).dns_hosts.lines.drop(1)
  end

  test 'its address must be in the tunnel\'s networks; the tunnel\'s server behind NAT, one level, no tunnel of its own' do
    outside = Server.new(name: 'outside', ipv4: '192.168.204.10', via_server: @home)
    assert_not outside.valid?
    assert_equal [ "Reached through home's tunnel doesn't hold 192.168.204.10/32: add it to its Allowed IPs (Edit tunnel) first" ], outside.errors.full_messages

    direct = Server.create!(name: 'web', ipv4: '203.0.113.5')
    assert_not Server.new(name: 'x', ipv4: '192.168.203.11', via_server: direct).valid?
    assert_match(/Reached through web has no tunnel \(behind NAT\): add one first/, Server.new(name: 'x', ipv4: '192.168.203.11', via_server: direct).tap(&:valid?).errors.full_messages.join)
    chained = Server.new(name: 'x', ipv4: '192.168.203.11', via_server: @dev)
    assert_not chained.valid?
    assert_match(/dev has no tunnel|one level only/, chained.errors.full_messages.join)
    assert_match(/needs its address/, Server.new(name: 'x', via_server: @home).tap(&:valid?).errors.full_messages.join)

    nas = Server.create!(name: 'nas')
    nas.create_wireguard_config!(allowed_ips: [ '192.168.50.0/24' ])
    nas.via_server = @home
    assert_match(/without a tunnel of its own/, nas.tap(&:valid?).errors.full_messages.join)
    @home.via_server = nas.reload
    assert_match(/no other server is reached through/, @home.tap(&:valid?).errors.full_messages.join)

    assert_match(/inside the networks behind server home/, Server.new(name: 'x', ipv4: '192.168.203.12').tap(&:valid?).errors.full_messages.join,
                 'not reached through it: refused, as before')
  end

  test 'the tunnel keeps it: its networks still holding its address, the tunnel and its server not deleted while it is there' do
    assert @tunnel.reload.update(allowed_ips: [ '192.168.203.0/24', '192.168.210.0/24' ]), 'its address held: no "holds server dev" refusal'
    assert_not @tunnel.update(allowed_ips: [ '192.168.210.0/24' ])
    assert_equal [ 'Allowed ips must still hold 192.168.203.10/32: server dev is reached through this tunnel' ], @tunnel.errors.full_messages

    assert_not @tunnel.reload.destroy
    assert_match(/dev is reached through this tunnel/, @tunnel.errors.full_messages.join)
    assert_not @home.reload.destroy
    assert Server.exists?(@home.id)

    @dev.update!(via_server: nil, ipv4: '203.0.113.10')
    assert @home.reload.destroy, 'nothing reached through it any more'
  end

  test 'Tunnel up: its tunnel\'s state, through it; Monitor: probed through the tunnel while it is on' do
    handler = Object.new.extend(Server::ScaffoldColumns)
    assert_equal 'through home: never connected', handler.server_tunnel_status_column(@dev, {})[:value]
    @tunnel.wireguard_peers.update_all(last_handshake_at: 1.minute.ago)
    cell = handler.server_tunnel_status_column(@dev.reload, {})
    assert_equal 'through home: up (2/2)', cell[:value]
    assert_match(/title="hub1: /, cell[:html])

    @dev.update!(monitor: 'ping')
    assert_equal [ [ '192.168.203.10', nil ] ], @dev.monitor_probes(@hub1), 'whatever the node\'s own families (hub1 has no public address here)'
    @tunnel.update!(enabled: false)
    assert_empty @dev.reload.monitor_probes(@hub1)
  end

  test 'its Monitor alert names the tunnel, and what to check on the machine it goes through' do
    @dev.update!(monitor: 'tcp', monitor_port: 22)
    old = ENV['VPN_NODE']
    ENV['VPN_NODE'] = 'hub1'
    real = ServerProbe.method(:answered)
    ServerProbe.define_singleton_method(:answered) { |*, **| Set.new }
    misses = Hash.new(0)
    VPNAlerts.reachability(Time.current, misses:)
    alerts = VPNAlerts.reachability(Time.current, misses:)
    assert_equal [ "server_unreachable:#{@dev.id}:hub1" ], alerts.keys
    assert_equal "Server dev (192.168.203.10, through home's tunnel) doesn't answer on TCP port 22 from exit node hub1: users connected through it can't reach it. " \
                 'Check the server is on, and that home forwards to it (Masquerade on its tunnel) and its firewall lets home through', alerts.values.first
  ensure
    ENV['VPN_NODE'] = old
    ServerProbe.define_singleton_method(:answered, real)
  end

  private

  def user(login) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid")
end
