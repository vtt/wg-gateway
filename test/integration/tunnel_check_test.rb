require 'test_helper'

# A server behind NAT's Tunnel check (Server#tunnel_checklist, its menu's
# action): the server, its tunnel, its downloaded copy, each exit node's
# handshake, its teams.
class TunnelCheckTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', synced_at: Time.current)
    @hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24', synced_at: Time.current)
    @bob = user('bob')
    @alice = user('alice')
    @admin = user('root', admin: true)
    @home = Server.create!(name: 'home-server', teams: [ Team.create!(name: 'home') ])
    @tunnel = @home.create_wireguard_config!
    Team.administrators_group!
    @home.teams.first.create_group!(@admin)
    VueScaffold::Group.find_by!(name: 'VPN Team: home').memberships.create!(user: @bob)
  end

  test 'never connected: never downloaded, then each node never connected, with what to run on the server' do
    steps = @home.tunnel_checklist
    assert_equal [ :ok, 'Server enabled' ], steps[0].first(2)
    assert_equal [ :ok, 'Tunnel enabled' ], steps[1].first(2)
    assert_equal [ :fail, 'Its tunnel was never downloaded' ], steps[2].first(2)
    assert_equal [ [ :fail, 'hub1: never connected' ], [ :fail, 'hub2: never connected' ] ], steps[3, 2].map { it.first(2) }
    assert_includes steps[3][2], 'sudo systemctl enable --now wg-quick@hub1'
    assert_includes steps[3][2], "hub1.example.org:#{@hub1.listen_port}"
    assert_equal [ :ok, 'In home' ], steps[5].first(2)

    sign_in(@bob, PASSWORD)
    get WireguardConfig.vs_member_path('download_all', id: @tunnel.id), headers: { 'Accept' => 'text/html' }
    assert_response :success
    assert_equal [ :ok, 'Downloaded less than a minute ago' ], @home.reload.tunnel_checklist[2].first(2), 'recorded for a server too'

    # downloaded before downloads were recorded: its audit, the copy's settings unknown
    @tunnel.wireguard_peers.update_all(downloaded_at: nil, downloaded_digest: nil)
    assert_equal [ :warn, "Downloaded less than a minute ago (whether that copy is up to date wasn't recorded then)" ], @home.reload.tunnel_checklist[2].first(2)
  end

  test 'a node down, one connected; the copy out of date after new keys; a node not syncing, a disabled one; in no team' do
    @tunnel.wireguard_peers.each { it.record_download!(it.routes) }
    @tunnel.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 1.minute.ago)
    @tunnel.wireguard_peers.find_by!(node: @hub2).update_columns(last_handshake_at: 30.minutes.ago)
    steps = @home.tunnel_checklist.to_h { [ it[1], it[0] ] }
    assert_equal :ok, steps['hub1: connected (handshake 1 minute ago)']
    assert_equal :fail, steps['hub2: down (last handshake 30 minutes ago)']

    @tunnel.regenerate_keys!
    assert_equal [ :fail, 'Its copy for hub1, hub2 is out of date: keys or settings changed since it was downloaded' ], @home.reload.tunnel_checklist[2].first(2)

    @hub2.update_columns(sync_error: 'wg: failed')
    Node.create!(name: 'hub3', endpoint: 'hub3.example.org', tunnel_ipv4: '10.30.0.0/24', enabled: false)
    @home.team_servers.destroy_all
    steps = @home.reload.tunnel_checklist.to_h { [ it[1], it[0] ] }
    assert_equal :warn, steps['hub2: exit node not syncing (wg: failed)']
    assert_equal :info, steps['hub3: exit node disabled, left out']
    assert_equal :warn, steps['In no team: connected or not, nobody reaches it']
  end

  test 'a disabled server or tunnel, an expired one' do
    @tunnel.update!(expires_at: 1.day.from_now)
    @tunnel.update_columns(expires_at: 2.hours.ago)
    assert_equal [ :fail, 'Tunnel expired about 2 hours ago' ], @home.tunnel_checklist[1].first(2)
    @tunnel.update_columns(enabled: false)
    @home.update_columns(enabled: false)
    assert_equal [ [ :fail, 'Server disabled' ], [ :fail, 'Tunnel disabled' ] ], @home.reload.tunnel_checklist.first(2).map { it.first(2) }
  end

  test 'on its menu for whoever downloads or changes its tunnel; nobody else, and not on a server without one' do
    plain = Server.create!(name: 'web', ipv4: '203.0.113.5')
    sign_in(@bob, PASSWORD)
    rows = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').index_by { it['id'] }
    assert rows[@home.id]['_actions_']['tunnel_check'], 'its downloader'
    result = scaffold(:get, Server.vs_member_path('tunnel_check', id: @home.id))
    assert_equal 200, result.status
    message = result.body['_message_']
    assert_equal 'Tunnel check: home-server', message['label']
    assert_equal 'is-danger', message['css_class']
    assert_includes message['text'], 'hub1: never connected'
    assert_includes message['text'], '<code>sudo systemctl enable --now wg-quick@hub1</code>'

    sign_in(@admin, PASSWORD)
    rows = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').index_by { it['id'] }
    assert rows[@home.id]['_actions_']['tunnel_check'], 'a site admin'
    assert_not rows[plain.id]['_actions_']['tunnel_check'], 'no tunnel: nothing to check'

    sign_in(@alice, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:get, Server.vs_member_path('tunnel_check', id: @home.id)).status
  end

  private

  def user(login, admin: false) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: PASSWORD, admin:)
end
