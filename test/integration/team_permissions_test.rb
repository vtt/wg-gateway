require 'test_helper'

# Who sees teams: a group granted read on a team (and below it) reads the
# team and its servers, any number of teams; VPN: Administrators manage them
# all. A team makes no group of its own.
class TeamPermissionsTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @web = Team.create!(name: 'web')
    @app1 = Server.create!(name: 'app1', teams: [ @web ], ipv4: '203.0.113.11')
    @db = Team.create!(name: 'db')
    @pg1 = Server.create!(name: 'pg1', teams: [ @db ], ipv4: '203.0.113.21')
    @cache = Team.create!(name: 'cache')
    @redis1 = Server.create!(name: 'redis1', teams: [ @cache ], ipv4: '203.0.113.31')
    @lone = Server.create!(name: 'lone', ipv4: '203.0.113.30')
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid', password: PASSWORD)
    @ops = VueScaffold::Group.create!(name: 'Ops', parent_id: Team.administrators_group!.id)
  end

  test 'a team makes no group' do
    assert_no_difference(-> { VueScaffold::Group.count }) { Team.create!(name: 'mail') }
  end

  test 'a group granted several teams: its members see those and their servers, nothing else, and change nothing' do
    grant(@ops, @web, @db)
    VueScaffold::Membership.create!(group: @ops, user: @alice)
    sign_in(@alice, PASSWORD)
    assert_equal %w[db web], labels(scaffold(:get, '/en/admin/teams')).sort
    assert_equal %w[app1 pg1], labels(scaffold(:get, '/en/admin/servers')).sort

    update = scaffold(:put, "/en/admin/servers/#{@app1.id}", { name: 'renamed', lock_version: @app1.lock_version })
    assert_includes [ 403, 404 ], update.status
    assert_equal 'app1', @app1.reload.name
  end

  test 'a team granted to several groups: each one\'s members see it' do
    dev = VueScaffold::Group.create!(name: 'Dev', parent_id: Team.administrators_group!.id)
    grant(@ops, @web)
    grant(dev, @web)
    VueScaffold::Membership.create!(group: dev, user: @alice)
    sign_in(@alice, PASSWORD)
    assert_equal %w[web], labels(scaffold(:get, '/en/admin/teams'))
  end

  test 'not a member: none of it' do
    grant(@ops, @web)
    sign_in(@alice, PASSWORD)
    assert_equal 403, scaffold(:get, '/en/admin/servers').status
  end

  test 'a team deleted takes the groups\' permissions on it, never the groups' do
    grant(@ops, @web, @db)
    @db.destroy!
    assert VueScaffold::Group.exists?(@ops.id)
    assert_equal [ @web.id ], @ops.permissions.where(item_type: 'Team').pluck(:item_id)
  end

  test 'VPN: Administrators manage every team, every server and the links' do
    admins = VueScaffold::Group.find_by!(name: 'VPN: Administrators')
    %w[Team Server].each do |model|
      assert_equal Team::ADMINISTRATOR_PERMISSIONS.sort, admins.permissions.where(item_type: model, item_id: nil, permissible_self: true, permissible_descendants: true).pluck(:name).sort
    end

    VueScaffold::Membership.create!(group: admins, user: @alice)
    sign_in(@alice, PASSWORD)
    assert_equal %w[cache db web], labels(scaffold(:get, '/en/admin/teams')).sort
    assert_equal %w[app1 lone pg1 redis1], labels(scaffold(:get, '/en/admin/servers')).sort, 'every server, one in no team too'
    assert_equal 201, scaffold(:post, '/en/admin/servers', { name: 'app2', ipv4: '203.0.113.12' }).status
    app2 = Server.find_by!(name: 'app2')
    link = scaffold(:post, '/en/admin/team_servers', { team_id: @web.id, server_id: app2.id })
    assert_equal 201, link.status, link.body.except('_navbar_', '_i18n_').inspect[0, 400]
    assert_equal %w[app1 app2], @web.servers.order(:name).pluck(:name)
    assert_equal 201, scaffold(:post, Team.vs_member_path('add_access_route', id: @web.id), { group_id: @ops.id, enabled: true }).status
    assert_equal 201, scaffold(:post, '/en/admin/teams', { name: 'mail' }).status
  end

  test 'seeding is idempotent' do
    2.times { load Rails.root.join('db/seeds.rb') }
    assert_equal 1, VueScaffold::Group.where(name: 'VPN: Administrators').count
    assert_equal Team::ADMINISTRATOR_PERMISSIONS.size * Team::ADMINISTERED.size + 1, VueScaffold::Group.find_by!(name: 'VPN: Administrators').permissions.count, 'and the dashboard'
  end

  test 'Create security group: "VPN Team: <name>" under VPN: Administrators, with read on the team; its members see it' do
    admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    sign_in(admin, PASSWORD)
    panel = scaffold(:get, Team.vs_member_path('create_group', id: @web.id))
    assert_equal 200, panel.status
    assert_equal 'VPN Team: web', panel.body.dig('_panel_', 'components').find { it['column'] == 'name' }['value']
    assert_not VueScaffold::Group.exists?(name: 'VPN Team: web'), 'not made until confirmed'

    made = scaffold(:post, Team.vs_member_path('create_group', id: @web.id))
    assert_equal 201, made.status
    assert_equal 'The group &quot;VPN Team: web&quot; has been created', made.body.dig('_message_', 'text')
    group = VueScaffold::Group.find_by!(name: 'VPN Team: web')
    assert_equal Team.administrators_group!.id, group.parent_id
    permission = group.permissions.find_by!(item_type: 'Team')
    assert_equal %w[dashboard read], group.permissions.pluck(:name).sort, 'and Home'
    assert_equal [ 'read', 'Team', @web.id, true, true ],
                 [ permission.name, permission.item_type, permission.item_id, permission.permissible_self, permission.permissible_descendants ]
    assert_equal [ @web ], AccessRoute.where(group:, enabled: true).map(&:team), 'and its access route'

    VueScaffold::Membership.create!(group:, user: @alice)
    assert_equal %w[app1], @alice.accessible_servers.pluck(:name), 'its members reach the team\'s servers'
    sign_in(@alice, PASSWORD)
    assert_equal %w[web], labels(scaffold(:get, '/en/admin/teams'))
    assert_equal %w[app1], labels(scaffold(:get, '/en/admin/servers'))
  end

  test 'Create security group: VPN: Administrators\' group admins may; their plain members and other users may not' do
    admins = Team.administrators_group!
    VueScaffold::Membership.create!(group: admins, user: @alice, role: VueScaffold::Membership::ADMIN)
    sign_in(@alice, PASSWORD)
    made = scaffold(:post, Team.vs_member_path('create_group', id: @db.id))
    assert_equal 201, made.status, made.body['_message_'].inspect
    assert VueScaffold::Group.exists?(name: 'VPN Team: db')
    assert AccessRoute.exists?(team: @db, group: VueScaffold::Group.find_by!(name: 'VPN Team: db')), 'a group admin\'s route too'

    bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid', password: PASSWORD)
    VueScaffold::Membership.create!(group: admins, user: bob)
    sign_in(bob, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:post, Team.vs_member_path('create_group', id: @web.id)).status
    assert_not VueScaffold::Group.exists?(name: 'VPN Team: web')
  end

  test 'Create security group: a name already taken is refused, the group untouched' do
    taken = VueScaffold::Group.create!(name: 'VPN Team: web')
    admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    sign_in(admin, PASSWORD)
    result = scaffold(:post, Team.vs_member_path('create_group', id: @web.id))
    assert_equal 200, result.status, 'not a failure: the panel closes'
    assert_equal 'The group &quot;VPN Team: web&quot; already exists', result.body.dig('_message_', 'text')
    assert_empty taken.permissions
  end

  private

  # read on each team and below it, as a group is granted on the Groups screen
  def grant(group, *teams)
    teams.each { group.permissions.create!(name: 'read', item_type: 'Team', item_id: it.id, permissible_self: true, permissible_descendants: true) }
  end

  def labels(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items').map { it['_label_'] }
  end
end
