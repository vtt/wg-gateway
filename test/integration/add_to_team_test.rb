require 'test_helper'

# "Add to team" in the Servers screen's context menu: a form picking the
# team, for one row or the marked ones; a server already in the team is
# skipped; only for whoever may put servers in teams.
class AddToTeamTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @web = Team.create!(name: 'web')
    @db = Team.create!(name: 'db')
    @app1 = Server.create!(name: 'app1', teams: [ @web ], ipv4: '203.0.113.11')
    @app2 = Server.create!(name: 'app2', ipv4: '203.0.113.12')
    @pg1 = Server.create!(name: 'pg1', ipv4: '203.0.113.21')
    @admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid', password: PASSWORD)
  end

  test 'one row: the form picks a team, its button adds the server' do
    sign_in(@admin, PASSWORD)
    row = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == @app2.id }
    assert row['_actions_']['add_to_team']
    assert scaffold(:get, '/en/servers').body.dig('_scaffold_', 'config', 'actions', 'add_to_team', 'batch'), 'offered on marked rows too'

    form = scaffold(:get, Server.vs_member_path('add_to_team', id: @app2.id))
    assert_equal 200, form.status
    panel = form.body['_panel_']
    assert_equal @app2.id, panel['id'], 'opened under its row'
    assert_equal %w[team servers], panel['components'].map { it['column'] }
    assert_equal %w[db web], panel['components'].first['options']['select'].map(&:last).sort
    add = panel['buttons'].find { it['method'] == 'POST' }

    assert_equal 201, scaffold(:post, add['url'], add['params'].merge(team_id: @db.id)).status
    assert_equal [ @db ], @app2.reload.teams
  end

  test 'marked rows: added together, one already in the team skipped' do
    sign_in(@admin, PASSWORD)
    marks = [ @app1, @app2 ].map { { id: it.id, label: it.name, lock_version: it.lock_version } }
    form = scaffold(:get, Server.vs_member_path('add_to_team', id: 0), { _batch_: marks })
    assert_equal 200, form.status
    panel = form.body['_panel_']
    assert_nil panel['id'], 'the list\'s own panel'
    assert_equal 'app1, app2', panel['components'].last['value']
    add = panel['buttons'].find { it['method'] == 'POST' }
    assert_equal [ @app1.id, @app2.id ].sort, add['params']['server_ids'].sort, 'the button carries the marked servers'

    added = scaffold(:post, add['url'], add['params'].merge(team_id: @web.id))
    assert_equal 201, added.status
    assert_match(/1 server \(1 already in it/, added.body.dig('_message_', 'text'))
    assert_equal [ @app1.id, @app2.id ].sort, @web.reload.servers.ids.sort
    assert_equal 1, @app1.team_servers.count, 'not twice'

    assert_equal 406, scaffold(:post, add['url'], add['params'].merge(team_id: nil)).status, 'no team picked'
  end

  test 'not for whoever may not put servers in teams' do
    ops = VueScaffold::Group.create!(name: 'Ops', parent_id: Team.administrators_group!.id)
    ops.permissions.create!(name: 'read', item_type: 'Team', item_id: @web.id, permissible_self: true, permissible_descendants: true)
    VueScaffold::Membership.create!(group: ops, user: @alice)
    sign_in(@alice, PASSWORD)
    row = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == @app1.id }
    assert row, 'the server is readable'
    assert_not row['_actions_']['add_to_team']
    assert_includes [ 403, 404 ], scaffold(:get, Server.vs_member_path('add_to_team', id: @app1.id)).status
    assert_includes [ 403, 404 ], scaffold(:post, Server.vs_member_path('add_to_team', id: @app1.id), { team_id: @db.id }).status
    assert_equal [ @web ], @app1.reload.teams
  end
end
