require 'test_helper'

# The Servers screen's Monitor (a select: Ping, TCP port; and its port) and
# Reached through (a server behind NAT whose tunnel reaches it), on the
# form; saved through the screen as the model allows.
class ServerMonitorTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    @admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
  end

  test 'the form: Monitor a select of Ping and TCP port, then its port; a TCP check without a port refused, the port dropped for a ping' do
    sign_in(@admin, PASSWORD)
    config = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'config')
    assert_equal({ 'ping' => 'Ping', 'tcp' => 'TCP port' }, config.dig('columns', 'monitor', 'options', 'select'))

    refused = scaffold(:put, "/en/servers/#{@web.id}", { name: 'web', monitor: 'tcp', lock_version: @web.lock_version })
    assert_equal 406, refused.status
    assert_equal({ 'monitor_port' => [ 'is needed to check a TCP port' ] }, refused.body['errors'])
    assert_nil @web.reload.monitor
    assert_equal 200, scaffold(:put, "/en/servers/#{@web.id}", { name: 'web', monitor: 'tcp', monitor_port: 22, lock_version: @web.lock_version }).status
    assert_equal [ 'tcp', 22 ], [ @web.reload.monitor, @web.monitor_port ]
    assert_equal 200, scaffold(:put, "/en/servers/#{@web.id}", { name: 'web', monitor: 'ping', monitor_port: 22, lock_version: @web.lock_version }).status
    assert_equal [ 'ping', nil ], [ @web.reload.monitor, @web.monitor_port ], 'the port for TCP only'
  end
  test 'Reached through: a select of the servers; saved through the screen, refused outside the tunnel; listed with its tunnel state' do
    home = Server.create!(name: 'home')
    home.create_wireguard_config!(allowed_ips: [ '192.168.203.0/24' ])
    sign_in(@admin, PASSWORD)
    created = scaffold(:post, '/en/servers', { name: 'dev', ipv4: '192.168.204.10', via_server_id: home.id })
    assert_equal 406, created.status
    assert_equal [ "home's tunnel doesn't hold 192.168.204.10/32: add it to its Allowed IPs (Edit tunnel) first" ], created.body.dig('errors', 'via_server')
    assert_equal 201, scaffold(:post, '/en/servers', { name: 'dev', ipv4: '192.168.203.10', via_server_id: home.id, dns_name: 'dev' }).status
    dev = Server.find_by!(name: 'dev')
    assert_equal home, dev.via_server

    list = scaffold(:get, '/en/servers').body['_scaffold_']
    assert_equal 'Reached through', list.dig('config', 'columns', 'via_server', 'label')
    row = list['items'].find { it['id'] == dev.id }
    assert_equal 'through home: no exit node', row.dig('tunnel_status', 'value') # (none here)
  end
end
