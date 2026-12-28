require 'test_helper'

# "Add to security group" and "Remove from security group" on the Servers
# screen (one row or the marked ones): the access grants (VPNPermission),
# made and taken back as the gem's rules allow; its Security groups column;
# VPN: Administrators and delegation; a deleted server's grants back with it.
class SecurityGroupsTest < ScaffoldTestCase
  include ActiveJob::TestHelper

  PASSWORD = 'Secret-pass-123'

  setup do
    @app1 = Server.create!(name: 'app1', ipv4: '203.0.113.11')
    @app2 = Server.create!(name: 'app2', ipv4: '203.0.113.12')
    @admin = user('root', admin: true)
    @alice = user('alice')
    @web = VueScaffold::Group.create!(name: 'web', parent: VPNGroup.administrators!)
    @db = VueScaffold::Group.create!(name: 'db', parent: VPNGroup.administrators!)
    @web.memberships.create!(user: @alice)
    grant_access(@web, @app1)
  end

  test 'one row: the form picks a group, its button grants it access; the column names it' do
    sign_in(@admin, PASSWORD)
    rows = scaffold(:get, '/en/servers').body
    assert rows.dig('_scaffold_', 'config', 'actions', 'add_to_group', 'batch'), 'offered on marked rows too'
    refute_includes rows.dig('_scaffold_', 'items').first.keys, 'permissions', 'no Permissions column: Security groups says who reaches it'
    assert_equal({ 'app1' => 'web', 'app2' => '' }, rows.dig('_scaffold_', 'items').to_h { [ it['name']['value'], it['security_groups']['value'] ] })

    panel = scaffold(:get, Server.vs_member_path('add_to_group', id: @app2.id)).body['_panel_']
    assert_equal @app2.id, panel['id'], 'opened under its row'
    assert_equal %w[group servers], panel['components'].map { it['column'] }
    assert_includes panel['components'].first['options']['select'].map(&:last), 'db'
    refute_includes panel['components'].first['options']['select'].map(&:last), 'Anonymous'
    add = panel['buttons'].find { it['method'] == 'POST' }

    assert_equal 201, scaffold(:post, add['url'], add['params'].merge(group_id: @db.id)).status
    grant = VueScaffold::Permission.access_grants.where(group: @db).sole
    assert_equal [ @app2.id, true, false ], [ grant.item_id, grant.permissible_self, grant.permissible_descendants ]
    assert_equal 'db', scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == @app2.id }['security_groups']['value']
  end

  test 'marked rows: granted together, one granted already skipped; no group picked refused' do
    sign_in(@admin, PASSWORD)
    marks = [ @app1, @app2 ].map { { id: it.id, label: it.name, lock_version: it.lock_version } }
    panel = scaffold(:get, Server.vs_member_path('add_to_group', id: 0), { _batch_: marks }).body['_panel_']
    assert_nil panel['id'], 'the list\'s own panel'
    assert_equal 'app1, app2', panel['components'].last['value']
    add = panel['buttons'].find { it['method'] == 'POST' }
    assert_equal [ @app1.id, @app2.id ].sort, add['params']['server_ids'].sort

    added = scaffold(:post, add['url'], add['params'].merge(group_id: @web.id))
    assert_equal 201, added.status
    assert_match(/1 server \(1 access granted already/, added.body.dig('_message_', 'text'))
    assert_equal [ @app1.id, @app2.id ].sort, VueScaffold::Permission.access_grants.where(group: @web).pluck(:item_id).sort
    assert_equal 406, scaffold(:post, add['url'], add['params'].merge(group_id: nil)).status, 'no group picked'
  end

  test 'remove: the form offers the groups granted access on them; their grants taken back' do
    grant_access(@db, @app1, @app2)
    sign_in(@admin, PASSWORD)
    marks = [ @app1, @app2 ].map { { id: it.id, label: it.name, lock_version: it.lock_version } }
    panel = scaffold(:get, Server.vs_member_path('remove_from_group', id: 0), { _batch_: marks }).body['_panel_']
    assert_equal %w[db web], panel['components'].first['options']['select'].map(&:last).sort
    remove = panel['buttons'].find { it['method'] == 'POST' }

    removed = scaffold(:post, remove['url'], remove['params'].merge(group_id: @web.id))
    assert_equal 201, removed.status
    assert_match(/Removed from web: 1 server \(1 no access granted/, removed.body.dig('_message_', 'text'))
    assert_empty VueScaffold::Permission.access_grants.where(group: @web)
    assert_empty Server.accessible_by(@alice)
    assert_equal 2, VueScaffold::Permission.access_grants.where(group: @db).count, 'another group\'s left'
  end

  test 'not for whoever may not grant: a member reads the servers they reach, nothing more' do
    sign_in(@alice, PASSWORD)
    row = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == @app1.id }
    assert row, 'the server they reach is readable'
    assert_not row['_actions_']['add_to_group']
    assert_includes [ 403, 404 ], scaffold(:post, Server.vs_member_path('add_to_group', id: @app1.id), { group_id: @db.id }).status
    assert_includes [ 403, 404 ], scaffold(:post, Server.vs_member_path('remove_from_group', id: @app1.id), { group_id: @web.id }).status
    assert_equal 1, VueScaffold::Permission.access_grants.where(item_id: @app1.id).count
  end

  test 'VPN: Administrators\' group admins grant the groups under it (its access on every server covers them); plain members may not' do
    admins = VPNGroup.administrators!
    bob = user('bob')
    admins.memberships.create!(user: bob, role: VueScaffold::Membership::ADMIN)
    outside = VueScaffold::Group.create!(name: 'outside')
    sign_in(bob, PASSWORD)
    groups = scaffold(:get, Server.vs_member_path('add_to_group', id: @app2.id)).body['_panel_']['components'].first['options']['select'].map(&:last)
    assert_equal %w[db web], groups.sort, 'the groups under theirs alone'
    assert_equal 201, scaffold(:post, Server.vs_member_path('add_to_group', id: @app2.id), { group_id: @db.id }).status
    assert VueScaffold::Permission.access_grants.exists?(group: @db, item_id: @app2.id, enabled: true)
    assert_equal 406, scaffold(:post, Server.vs_member_path('add_to_group', id: @app2.id), { group_id: outside.id }).status
    assert_empty Server.accessible_by(bob), 'and reaches nothing by it'

    carol = user('carol')
    admins.memberships.create!(user: carol)
    sign_in(carol, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:post, Server.vs_member_path('add_to_group', id: @app2.id), { group_id: @web.id }).status
  end

  test 'VPN: Administrators: every permission on every server, access too; seeding again changes nothing' do
    admins = VPNGroup.administrators!
    assert_equal VPNGroup::ADMINISTRATOR_PERMISSIONS.sort, admins.permissions.where(item_type: 'Server', item_id: nil, permissible_self: true).pluck(:name).sort
    assert_equal [ false ], admins.permissions.where(name: VPNPermission::ACCESS).pluck(:permissible_descendants)
    2.times { load Rails.root.join('db/seeds.rb') }
    assert_equal 1, VueScaffold::Group.where(name: VPNGroup::ADMINISTRATORS).count
    assert_equal VPNGroup::ADMINISTRATOR_PERMISSIONS.size + 1, admins.permissions.count, 'and the dashboard'
  end

  test 'a server deleted takes its grants into the recycle bin; recovered, they come back and the node resyncs' do
    hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    @alice.wireguard_configs.create!(name: 'laptop')
    sign_in(@admin, PASSWORD)
    assert_equal 200, scaffold(:delete, "/en/servers/#{@app1.id}", { lock_version: @app1.reload.lock_version }).status
    assert_empty VueScaffold::Permission.where(item_type: 'Server', item_id: @app1.id)
    assert_empty hub.reload.group_access

    audit = VueScaffold::Audit.unscoped.where("(meta ->> 'recycled') IS NULL").find_by!(item_type: 'Server', item_id: @app1.id, event: 'deleted')
    ENV['VPN_NODE'], old = 'hub1', ENV['VPN_NODE']
    assert_enqueued_with(job: NodeSyncJob) do
      assert_equal 200, scaffold(:post, "/en/servers/#{audit.id}/recycle_recover").status
    end
    assert_equal [ @app1.id ], Server.accessible_by(@alice).pluck(:id), 'its grant back with it'
    assert_equal [ '203.0.113.11/32' ], hub.reload.group_access.sole.destinations
  ensure
    ENV['VPN_NODE'] = old
  end


  test 'the Groups list shows the groups under another too; Children stays for those that have them' do
    sign_in(@admin, PASSWORD)
    body = scaffold(:get, "/en/#{VueScaffold::Group.vs_path}").body
    names = body.dig('_scaffold_', 'items').map { it['name']['value'] }
    assert_includes names, VPNGroup::ADMINISTRATORS
    assert_includes names, 'web', 'a child group, at the top level'
    assert_includes body.dig('_scaffold_', 'items').find { it['name']['value'] == VPNGroup::ADMINISTRATORS }.keys, 'children'
  end


  test 'the Servers list: its columns in order, IPv6 hidden until shown; Tunnel (NAT) a checkbox, searched Yes or No, Yes or No on Show' do
    WireguardConfig.create!(configurable: @app2)
    sign_in(@admin, PASSWORD)
    body = scaffold(:get, '/en/servers').body['_scaffold_']
    assert_equal %w[name description enabled security_groups ipv4 ipv6 dns_name via_server nat_tunnel tunnel_status monitor access_paths audits],
                 body['items'].first.keys.drop(1).first(13)
    assert_equal [ 'Tunnel (NAT)', 'checkbox' ], body['config']['columns']['nat_tunnel'].values_at('label', 'ui')
    assert_equal %w[ipv6], body.dig('preferences', 'hidden_columns'), 'IPv6 hidden by default'
    assert_equal 200, scaffold(:put, "/en/#{Server.vs_path}/preferences", hidden_columns: []).status # (Show all columns)
    assert_empty scaffold(:get, '/en/servers').body.dig('_scaffold_', 'preferences', 'hidden_columns'), 'their choice kept'
    assert_equal({ 'app1' => false, 'app2' => true }, body['items'].to_h { [ it['name']['value'], it['nat_tunnel']['value'] ] })
    assert_includes body['config']['search']['columns'], 'nat_tunnel', 'in the advanced search'
    assert_equal({ 'yes' => 'Yes', 'no' => 'No' }, body['config']['columns']['nat_tunnel']['options']['select'], 'value => label, as the client reads it')
    searched = ->(value, operator = 'equals') { scaffold(:get, '/en/servers', _searching_: { columns: { nat_tunnel: { operator:, value1: value } } }).body.dig('_scaffold_', 'items').map { it['name']['value'] } }
    assert_equal %w[app2], searched.('yes')
    assert_equal %w[app1], searched.('no')
    assert_equal %w[app1], searched.('yes', 'not_equals')
    show = scaffold(:get, "/en/servers/#{@app2.id}").body
    assert_equal 'Yes', (show['_panel_'] || show['_scaffold_'])['components'].find { it['column'] == 'nat_tunnel' }['value']
  end


  test 'the Servers text box searches the addresses too: whole, a part, IPv6, a network' do
    Server.create!(name: 'v6', ipv6: '2001:db8::10')
    Server.create!(name: 'lan', ipv4: '198.51.100.0/24')
    sign_in(@admin, PASSWORD)
    found = ->(text) { scaffold(:get, '/en/servers', _searching_: { columns: {}, text: }).body.dig('_scaffold_', 'items').map { it['name']['value'] }.sort }
    assert_equal %w[app2], found.('203.0.113.12')
    assert_equal %w[app1 app2], found.('203.0.113.1'), 'a part of one'
    assert_equal %w[v6], found.('2001:db8::10')
    assert_equal %w[lan], found.('198.51.100.0/24')
    assert_equal %w[app1], found.('app1'), 'the name still'
  end


  test 'the Servers list colors a monitored server\'s IPv4: green answering, red not (its nodes on the pointer); unmonitored as it is' do
    @app1.update!(monitor: 'ping')
    @app2.update!(monitor: 'ping')
    VueScaffold::Alert.create!(key: "server_unreachable:#{@app2.id}:hub2", kind: 'server_unreachable', node: 'hub2', level: 'critical', message: 'down',
                               opened_at: 5.minutes.ago, raised_at: 5.minutes.ago)
    plain = Server.create!(name: 'plain', ipv4: '203.0.113.13')
    sign_in(@admin, PASSWORD)
    cells = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').to_h { [ it['name']['value'], it['ipv4'] ] }
    assert_match(/class="has-text-success"[^>]*>203\.0\.113\.11</, cells['app1']['html'])
    assert_match(/class="has-text-danger" title="Not answering its Monitor \(ping\) from hub2 \(since 5 minutes ago\)">203\.0\.113\.12</, cells['app2']['html'])
    assert_equal '203.0.113.12', cells['app2']['value'], 'its value still the address (sorted, copied)'
    assert_nil cells['plain']['html'], 'no Monitor: no color'
    assert_equal '203.0.113.13', cells['plain']['value']
    VueScaffold::Alert.update_all(cleared_at: Time.current)
    assert_match(/has-text-success/, scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['name']['value'] == 'app2' }['ipv4']['html'], 'cleared: green again')
  end

  private

  def user(login, admin: false) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: PASSWORD, admin:)
end
