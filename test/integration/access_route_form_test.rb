require 'test_helper'

# The Access route form: a team and a group, nothing else (no user, no
# server). Nested under a team, the team is that one, left out of the list
# and the form. And Add access route, the teams' action (servers have none).
class AccessRouteFormTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'
  NEW = '/en/admin/access_routes/new'
  LIST = '/en/admin/access_routes'

  setup do
    @admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    @web = Team.create!(name: 'web')
    @app1 = Server.create!(name: 'app1', teams: [ @web ], ipv4: '203.0.113.11')
    @ops = VueScaffold::Group.create!(name: 'ops')
    sign_in(@admin, PASSWORD)
  end

  test 'a new route: a team and a group' do
    form = fields(scaffold(:get, NEW))
    assert_equal %w[team group enabled starts_at expires_at description], form.keys
    assert_includes form['team']['options']['select'].map(&:last), 'web'
    assert_includes form['group']['options']['select'].map(&:last), 'ops'
  end

  test 'saved from the form' do
    created = scaffold(:post, LIST, { team_id: @web.id, group_id: @ops.id, enabled: true })
    assert_equal 201, created.status, created.body.except('_navbar_', '_i18n_').inspect[0, 600]
    assert_equal [ @web, @ops ], AccessRoute.sole.then { [ it.team, it.group ] }

    to_server = scaffold(:post, LIST, { team_id: @app1.id, group_id: @ops.id })
    assert_includes [ 403, 406 ], to_server.status, 'a server is no team'
    to_user = scaffold(:post, LIST, { team_id: @web.id, group_id: @admin.id })
    assert_includes [ 403, 406 ], to_user.status, 'a user is no group'
    assert_equal 1, AccessRoute.count
  end

  test 'nested under a team: the list and the form leave out the team, and New makes a route to it' do
    AccessRoute.create!(team: @web, group: @ops)
    nesting = { _nesting_: { parent: 'Team', parent_id: @web.id, association: 'access_routes' } }
    list = scaffold(:get, LIST, nesting).body['_scaffold_']
    assert_equal [ 'ops' ], list['items'].map { it.dig('group', 'value') }

    form = scaffold(:get, NEW, nesting).body['_panel_']
    assert_not_includes form['components'].map { it['column'] }, 'team'
    button = form['buttons'].find { it['method'] == 'POST' }
    dev = VueScaffold::Group.create!(name: 'dev')
    created = scaffold(:post, button['url'], (button['params'] || {}).merge('group_id' => dev.id, 'enabled' => true))
    assert_equal 201, created.status, created.body.except('_navbar_', '_i18n_').inspect[0, 600]
    assert_equal @web, AccessRoute.find_by!(group: dev).team
  end

  test 'Add access route on a team: its row\'s action, a grant of that team to a group; servers have none' do
    row = scaffold(:get, '/en/admin/teams').body.dig('_scaffold_', 'items').find { it['id'] == @web.id }
    assert row['_actions_']['add_access_route']
    server_row = scaffold(:get, '/en/admin/servers').body.dig('_scaffold_', 'items').find { it['id'] == @app1.id }
    assert_not server_row['_actions_'].key?('add_access_route')

    path = Team.vs_member_path('add_access_route', id: @web.id)
    form = scaffold(:get, path).body['_panel_']
    assert_equal 'New access route to web', form['label']
    assert_equal %w[group enabled starts_at expires_at description], form['components'].map { it['column'] }
    assert_includes form['components'].first['options']['select'].map(&:last), 'ops'

    grant = { group_id: @ops.id, enabled: true }
    assert_equal 201, scaffold(:post, path, grant).status
    assert_equal [ @web ], AccessRoute.where(group: @ops).map(&:team)
    assert_equal 406, scaffold(:post, path, grant).status, 'already granted'
    assert_equal 406, scaffold(:post, path, { group_id: @admin.id, enabled: true }).status, 'a user is no group'
  end

  test 'Add access route is refused to whoever may not create access routes' do
    alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid', password: PASSWORD)
    sign_in(alice, PASSWORD)
    status = scaffold(:post, Team.vs_member_path('add_access_route', id: @web.id), { group_id: @ops.id, enabled: true }).status
    assert_includes [ 403, 404 ], status
    assert_empty AccessRoute.all
  end

  private

  def fields(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_panel_', 'components').index_by { it['column'] }
  end
end
