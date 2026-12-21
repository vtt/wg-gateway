require 'test_helper'

# A team's group, "Team: <name>": made, renamed and deleted with the team;
# its members read the team and its servers, nothing else, and change nothing.
class TeamGroupTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @web = Team.create!(name: 'web')
    @app1 = Server.create!(name: 'app1', teams: [ @web ], ipv4: '203.0.113.11')
    @db = Team.create!(name: 'db')
    @pg1 = Server.create!(name: 'pg1', teams: [ @db ], ipv4: '203.0.113.21')
    @lone = Server.create!(name: 'lone', ipv4: '203.0.113.30')
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid', password: PASSWORD)
  end

  test 'a new team gets its group, with read on the team and below it' do
    group = @web.group
    assert_equal 'Team: web', group.name
    permission = group.permissions.sole
    assert_equal [ 'read', 'Team', @web.id, true, true ],
                 [ permission.name, permission.item_type, permission.item_id, permission.permissible_self, permission.permissible_descendants ]
  end

  test 'its members see their team and its servers, nothing else, and change nothing' do
    VueScaffold::Membership.create!(group: @web.group, user: @alice)
    sign_in(@alice, PASSWORD)
    assert_equal %w[web], labels(scaffold(:get, '/en/admin/teams'))
    assert_equal %w[app1], labels(scaffold(:get, '/en/admin/servers'))

    update = scaffold(:put, "/en/admin/servers/#{@app1.id}", { name: 'renamed', lock_version: @app1.lock_version })
    assert_includes [ 403, 404 ], update.status
    assert_equal 'app1', @app1.reload.name
  end

  test 'not a member: none of it' do
    sign_in(@alice, PASSWORD)
    assert_equal 403, scaffold(:get, '/en/admin/servers').status
  end

  test 'team groups sit under VPN: Administrators, whose members manage every team and its servers' do
    admins = VueScaffold::Group.find_by!(name: 'VPN: Administrators')
    assert_equal [ admins.id ] * 2, [ @web.group.parent_id, @db.group.parent_id ]
    %w[Team Server].each do |model|
      assert_equal Team::ADMINISTRATOR_PERMISSIONS.sort, admins.permissions.where(item_type: model, item_id: nil, permissible_self: true, permissible_descendants: true).pluck(:name).sort
    end

    VueScaffold::Membership.create!(group: admins, user: @alice)
    sign_in(@alice, PASSWORD)
    assert_equal %w[db web], labels(scaffold(:get, '/en/admin/teams')).sort
    assert_equal %w[app1 lone pg1], labels(scaffold(:get, '/en/admin/servers')).sort, 'every server, one in no team too'
    assert_equal 201, scaffold(:post, '/en/admin/servers', { name: 'app2', ipv4: '203.0.113.12' }).status
    app2 = Server.find_by!(name: 'app2')
    link = scaffold(:post, '/en/admin/team_servers', { team_id: @web.id, server_id: app2.id })
    assert_equal 201, link.status, link.body.except('_navbar_', '_i18n_').inspect[0, 400]
    assert_equal %w[app1 app2], @web.servers.order(:name).pluck(:name)
    assert_equal 201, scaffold(:post, Team.vs_member_path('add_access_route', id: @web.id), { grantee_type: 'VueScaffold::User', grantee_id: @alice.id, enabled: true }).status
    assert_equal 201, scaffold(:post, '/en/admin/teams', { name: 'cache' }).status
    assert_equal admins.id, Team.find_by!(name: 'cache').group.parent_id
  end

  test 'VPN: Administrators add the first access route of all' do
    VueScaffold::Membership.create!(group: VueScaffold::Group.find_by!(name: 'VPN: Administrators'), user: @alice)
    sign_in(@alice, PASSWORD)
    status = scaffold(:post, Team.vs_member_path('add_access_route', id: @web.id), { grantee_type: 'VueScaffold::User', grantee_id: @alice.id, enabled: true }).status
    assert_equal 201, status
  end

  test 'seeding is idempotent and gives earlier teams their group' do
    @web.group.destroy!
    2.times { load Rails.root.join('db/seeds.rb') }
    assert_equal 'Team: web', @web.reload.group.name
    assert_equal 1, VueScaffold::Group.where(name: 'VPN: Administrators').count
    assert_equal Team::ADMINISTRATOR_PERMISSIONS.size * Team::ADMINISTERED.size, VueScaffold::Group.find_by!(name: 'VPN: Administrators').permissions.count
  end

  test 'renamed with the team, deleted with it' do
    @web.update!(name: 'frontend')
    assert_equal 'Team: frontend', @web.group.reload.name

    group = @db.group
    @db.reload.destroy!
    assert_not VueScaffold::Group.exists?(group.id)
    assert_empty VueScaffold::Permission.where(item_type: 'Team', item_id: @db.id)
  end

  test 'a team whose group name is taken by another group isn\'t made' do
    VueScaffold::Group.create!(name: 'Team: ops')
    team = Team.new(name: 'ops')
    assert_not team.save
    assert_includes team.errors[:name].join, 'a group named "Team: ops" already exists'
    assert_not Team.exists?(name: 'ops')
  end

  test 'made by whoever creates the team through the screen, as the system' do
    admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    sign_in(admin, PASSWORD)
    assert_equal 201, scaffold(:post, '/en/admin/teams', { name: 'cache' }).status
    assert_equal 'Team: cache', Team.find_by!(name: 'cache').group.name
  end

  private

  def labels(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items').map { it['_label_'] }
  end
end
