require 'test_helper'

# The Access route form: its target (a team or a server) and its grantee (a
# user or a group), each a polymorphic pair: a type, then a record of it.
# Nested under a team or a server, the target is that one, left out of the
# list and the form. And Add access route, the teams' and servers' action.
class AccessRouteFormTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'
  NEW = '/en/admin/access_routes/new'
  LIST = '/en/admin/access_routes'

  setup do
    @admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    @web = Team.create!(name: 'web')
    @app1 = Server.create!(name: 'app1', teams: [ @web ], ipv4: '203.0.113.11')
    sign_in(@admin, PASSWORD)
  end

  test 'a new route: a target and a grantee, each a type then one of its records' do
    form = fields(scaffold(:get, NEW))
    assert_equal %w[target_type target grantee_type grantee enabled starts_at expires_at description], form.keys
    assert_equal %w[Server Team], form['target_type']['options']['select'].map(&:first).sort, 'the models declaring has_many as: :target'
    assert_equal %w[VueScaffold::Group VueScaffold::User], form['grantee_type']['options']['select'].map(&:first).sort
    assert_equal [ 'target' ], form['target_type']['options']['dependencies']
    assert_empty form['target']['options']['select'], 'no type yet: no records'

    teams = refreshed('target', 'target_type' => 'Team')
    assert_equal [ 'web' ], teams['options']['select'].map(&:last)
    users = refreshed('grantee', 'grantee_type' => 'VueScaffold::User')
    assert_includes users['options']['select'].map(&:last), 'Root'
  end

  test 'saved from the form' do
    created = scaffold(:post, LIST, { target_type: 'Server', target_id: @app1.id, grantee_type: 'VueScaffold::User', grantee_id: @admin.id, enabled: true })
    assert_equal 201, created.status, created.body.except('_navbar_', '_i18n_').inspect[0, 600]
    assert_equal [ @app1, @admin ], AccessRoute.sole.then { [ it.target, it.grantee ] }

    wrong = scaffold(:post, LIST, { target_type: 'VueScaffold::Group', target_id: VueScaffold::Group.first&.id || @admin.id, grantee_type: 'VueScaffold::User', grantee_id: @admin.id })
    assert_includes [ 403, 406 ], wrong.status, 'a group is no target'
  end

  test 'nested under a team: the list and the form leave out the target, and New makes a route to it' do
    AccessRoute.create!(target: @web, grantee: @admin)
    nesting = { _nesting_: { parent: 'Team', parent_id: @web.id, association: 'access_routes' } }
    list = scaffold(:get, LIST, nesting).body['_scaffold_']
    assert_equal 'Team', list.dig('config', 'columns', 'target', 'association', 'model'), 'the client leaves out the parent\'s column'
    assert_equal [ 'Root' ], list['items'].map { it.dig('grantee', 'value') }

    form = scaffold(:get, NEW, nesting).body['_panel_']
    assert_equal %w[grantee_type grantee enabled starts_at expires_at description], form['components'].map { it['column'] }
    button = form['buttons'].find { it['method'] == 'POST' }
    assert_equal [ 'Team', @web.id ], button['params'].values_at('target_type', 'target_id')

    group = VueScaffold::Group.create!(name: 'ops')
    created = scaffold(:post, button['url'], button['params'].merge('grantee_type' => 'VueScaffold::Group', 'grantee_id' => group.id, 'enabled' => true))
    assert_equal 201, created.status, created.body.except('_navbar_', '_i18n_').inspect[0, 600]
    assert_equal @web, AccessRoute.find_by!(grantee: group).target
  end

  test 'nested under a server the same way' do
    nesting = { _nesting_: { parent: 'Server', parent_id: @app1.id, association: 'access_routes' } }
    assert_equal 'Server', scaffold(:get, LIST, nesting).body.dig('_scaffold_', 'config', 'columns', 'target', 'association', 'model')
    assert_not_includes scaffold(:get, NEW, nesting).body.dig('_panel_', 'components').map { it['column'] }, 'target'
  end

  test 'Add access route on a team or a server: their row\'s action, a grant of that team or server' do
    row = scaffold(:get, '/en/admin/teams').body.dig('_scaffold_', 'items').find { it['id'] == @web.id }
    assert row['_actions_']['add_access_route']

    path = Team.vs_member_path('add_access_route', id: @web.id)
    form = scaffold(:get, path).body['_panel_']
    assert_equal 'New access route to web', form['label']
    assert_equal %w[grantee_type grantee enabled starts_at expires_at description], form['components'].map { it['column'] }
    assert_equal [ 'grantee' ], form['components'].first['options']['dependencies']
    assert_empty form['components'].second['options']['select'], 'no type yet: no records'

    groups = scaffold(:get, path, { _refresh_: { 'grantee_type' => { 'value' => 'VueScaffold::User' } }.to_json, _only_: [ 'grantee' ].to_json })
    assert_includes groups.body.dig('_panel_', 'components').sole['options']['select'].map(&:last), 'Root'

    grant = { grantee_type: 'VueScaffold::User', grantee_id: @admin.id, enabled: true }
    assert_equal 201, scaffold(:post, path, grant).status
    assert_equal 201, scaffold(:post, Server.vs_member_path('add_access_route', id: @app1.id), grant).status
    assert_equal [ @app1, @web ].map(&:id).sort, AccessRoute.where(grantee: @admin).pluck(:target_id).sort

    assert_equal 406, scaffold(:post, path, grant).status, 'already granted'
  end

  test 'Add access route is refused to whoever may not create access routes' do
    alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid', password: PASSWORD)
    sign_in(alice, PASSWORD)
    status = scaffold(:post, Team.vs_member_path('add_access_route', id: @web.id), { grantee_type: 'VueScaffold::User', grantee_id: alice.id, enabled: true }).status
    assert_includes [ 403, 404 ], status
    assert_empty AccessRoute.all
  end

  private

  def fields(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_panel_', 'components').index_by { it['column'] }
  end

  # the form's field re-rendered after another changed, as the client asks
  def refreshed(column, values)
    result = scaffold(:get, NEW, { _refresh_: values.transform_values { { 'value' => it } }.to_json, _only_: [ column ].to_json })
    fields(result).fetch(column)
  end
end
