require 'test_helper'

# Each exit node's tunnel subnet is its own: no other node's, no server's
# address or networks behind it, not the replication mesh. And a network
# behind a server is its own: no other server's network or address.
class NodeSubnetsTest < ActiveSupport::TestCase
  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.100.0.0/16', tunnel_ipv6: 'fd10:100::/64')
  end

  test 'a node\'s name: at most 15 of a-z, 0-9, _ (its devices\' tunnel file, wg-quick\'s interface name), in the model and the database' do
    node = ->(name) { Node.new(name:, endpoint: 'n.example.org', tunnel_ipv4: '10.200.0.0/16') }
    assert node.call('helsinki_backup').valid?, '15'
    [ 'helsinki_backup1', 'Helsinki', 'hel-sinki', 'hel.sinki', '', 'con', 'nul', 'aux', 'prn', 'com1', 'lpt9' ].each { assert_not node.call(it).valid?, it.inspect }
    assert node.call('com10').valid?, 'only com1-9, lpt1-9'
    assert node.call('console').valid?, 'the names alone'
    assert_raises(ActiveRecord::StatementInvalid) { Node.insert({ name: 'com1', endpoint: 'n.example.org', tunnel_ipv4: '10.200.0.0/16', listen_port: 51_821 }) }
    assert_raises(ActiveRecord::StatementInvalid) { Node.insert({ name: 'helsinki_backup1', endpoint: 'n.example.org', tunnel_ipv4: '10.200.0.0/16', listen_port: 51_821 }) }
  end

  test 'nodes side by side, one /16 each' do
    assert Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.101.0.0/16')
    assert Node.create!(name: 'hub3', endpoint: 'hub3.example.org', tunnel_ipv4: '10.102.0.0/16')
  end

  test 'a subnet overlapping another node\'s is refused, either way round' do
    inside = Node.new(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.100.4.0/24')
    assert_not inside.valid?
    assert_match(/overlaps exit node hub1's 10\.100\.0\.0\/16/, inside.errors[:tunnel_ipv4].join)

    around = Node.new(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.0.0.0/8')
    assert_not around.valid?, 'holding hub1\'s'

    ipv6 = Node.new(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.101.0.0/16', tunnel_ipv6: 'fd10:100::/48')
    assert_not ipv6.valid?
    assert_empty ipv6.errors[:tunnel_ipv4]
    assert_not_empty ipv6.errors[:tunnel_ipv6]
  end

  test 'a node keeps its own subnet when saved again' do
    assert @hub1.update(endpoint: 'hub1.example.net')
  end

  test 'a node\'s subnet and a server\'s address: refused whichever comes second' do
    Server.create!(name: 'db1', ipv4: '10.0.1.5')
    node = Node.new(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.0.0.0/16')
    assert_not node.valid?
    assert_match(/holds server db1's address/, node.errors[:tunnel_ipv4].join)

    server = Server.new(name: 'db2', ipv4: '10.100.3.4')
    assert_not server.valid?
    assert_match(/inside exit node hub1's tunnel subnet/, server.errors[:ipv4].join)
    assert Server.new(name: 'db3', ipv4: '10.99.0.1').valid?
  end

  test 'the networks behind a server: refused whichever comes second' do
    nas = Server.create!(name: 'nas')
    nas.create_wireguard_config!(allowed_ips: [ '192.168.50.0/24' ])
    node = Node.new(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '192.168.0.0/16')
    assert_not node.valid?
    assert_match(/networks behind server nas/, node.errors[:tunnel_ipv4].join)

    other = Server.create!(name: 'router')
    config = other.build_wireguard_config(allowed_ips: [ '10.100.200.0/24' ])
    assert_not config.valid?
    assert_match(/overlaps exit node hub1's tunnel subnet/, config.errors[:allowed_ips].join)
  end

  test 'networks behind servers: none overlapping another\'s, whatever their teams; refused whichever comes second' do
    home = Server.create!(name: 'home', teams: [ Team.create!(name: 'mine') ])
    home.create_wireguard_config!(allowed_ips: [ '192.168.50.0/24' ])
    office = Server.create!(name: 'office', teams: [ Team.create!(name: 'theirs') ])
    config = office.build_wireguard_config(allowed_ips: [ '192.168.0.0/16' ])
    assert_not config.valid?, 'holding home\'s, in another team'
    assert_match(/overlaps the networks behind server home/, config.errors[:allowed_ips].join)
    assert office.build_wireguard_config(allowed_ips: [ '192.168.51.0/24' ]).valid?, 'beside it'

    assert home.wireguard_config.valid?, 'its own networks: no clash with itself'
  end

  test 'a server network and another server\'s address: refused whichever comes second' do
    Server.create!(name: 'db1', ipv4: '10.0.1.5')
    gateway = Server.create!(name: 'gateway')
    config = gateway.build_wireguard_config(allowed_ips: [ '10.0.0.0/16' ])
    assert_not config.valid?
    assert_match(/holds server db1's address/, config.errors[:allowed_ips].join)

    gateway.create_wireguard_config!(allowed_ips: [ '10.9.0.0/16' ])
    server = Server.new(name: 'db2', ipv4: '10.9.3.4')
    assert_not server.valid?
    assert_match(/inside the networks behind server gateway/, server.errors[:ipv4].join)

    assert Server.new(name: 'db3', ipv4: '10.0.1.6').valid?, 'servers reached directly may share a range'
  end

  test 'a subnet holding the replication mesh\'s addresses is refused' do
    Node.singleton_class.alias_method(:original_mesh_addresses, :mesh_addresses)
    Node.define_singleton_method(:mesh_addresses) { [ IPAddr.new('10.77.0.1'), IPAddr.new('10.77.0.2') ] }
    node = Node.new(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.77.0.0/16')
    assert_not node.valid?
    assert_equal 2, node.errors[:tunnel_ipv4].grep(/replication mesh/).size
  ensure
    Node.singleton_class.alias_method(:mesh_addresses, :original_mesh_addresses)
  end
end
