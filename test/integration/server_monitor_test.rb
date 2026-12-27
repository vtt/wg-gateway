require 'test_helper'

# The Servers screen's Monitor: a select (Ping, TCP port) and its port, on
# the form; saved through the screen as the model allows.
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
end
