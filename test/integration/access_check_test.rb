require 'test_helper'

# "Access check" on a server's menu (pick the user: whether they reach it)
# and on a device's (pick the server: whether this device reaches it): a
# form with one select, then AccessCheck's steps in a message.
class AccessCheckActionsTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', synced_at: Time.current)
    @admin = user('root', admin: true)
    @alice = user('alice')
    @bob = user('bob')
    @team = Team.create!(name: 'web')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5', teams: [ @team ])
    @db = Server.create!(name: 'db', ipv4: '203.0.113.6')
    Team.administrators_group!
    @team.create_group!(@admin)
    VueScaffold::Group.find_by!(name: 'VPN Team: web').memberships.create!(user: @alice)
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @phone = @bob.wireguard_configs.create!(name: 'phone')
  end

  test "a server's menu: the form picks a user; its button checks them" do
    sign_in(@admin, PASSWORD)
    row = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == @web.id }
    assert row['_actions_']['access_check']

    form = scaffold(:get, Server.vs_member_path('access_check', id: @web.id))
    assert_equal 200, form.status
    panel = form.body['_panel_']
    assert_equal 'Access check: who reaches web?', panel['label']
    assert_equal %w[user], panel['components'].map { it['column'] }
    assert_includes panel['components'].first['options']['select'].map(&:first), @alice.id
    check = panel['buttons'].find { it['method'] == 'POST' }

    result = scaffold(:post, check['url'], { user_id: @alice.id })
    assert_equal 200, result.status
    message = result.body['_message_']
    assert_equal 'Access check: web', message['label']
    assert_includes message['text'], 'Alice is granted web, but no device of theirs is ready'
    assert_includes message['text'], 'Granted through web (group VPN Team: web)'
    assert_includes message['text'], 'Device laptop: no config downloaded from here'

    assert_includes scaffold(:post, check['url'], { user_id: @bob.id }).body.dig('_message_', 'text'), "Bob can&#39;t reach web"
    assert_equal 406, scaffold(:post, check['url'], {}).status, 'no user picked'
  end

  test "a device's menu: the form picks a server; its owner checks their own device" do
    @laptop.wireguard_peers.each { it.record_download!(it.routes) }
    sign_in(@alice, PASSWORD)
    form = scaffold(:get, WireguardConfig.vs_member_path('access_check', id: @laptop.id))
    assert_equal 200, form.status
    panel = form.body['_panel_']
    assert_equal %w[server], panel['components'].map { it['column'] }
    assert_includes panel['components'].first['options']['select'].map(&:first), @web.id
    check = panel['buttons'].find { it['method'] == 'POST' }

    message = scaffold(:post, check['url'], { server_id: @web.id }).body['_message_']
    assert_includes message['text'], 'Alice&#39;s laptop reaches web'
    assert_equal 'is-success', message['css_class']

    assert_includes [ 403, 404 ], scaffold(:get, WireguardConfig.vs_member_path('access_check', id: @phone.id)).status, "another's device"
    refused = scaffold(:post, check['url'], { server_id: @db.id })
    assert_equal 406, refused.status, 'a server they may not see'
  end

  private

  def user(login, admin: false) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: PASSWORD, admin:)
end
