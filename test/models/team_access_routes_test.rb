require 'test_helper'

# Access granted by team: every server in it, those added later too, while
# the team is enabled; and a node's rules from it.
class TeamAccessRoutesTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid', password: 'Secret-pass-123')
    @bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid', password: 'Secret-pass-123')
    @web = Team.create!(name: 'web')
    @app1 = Server.create!(name: 'app1', teams: [ @web ], ipv4: '203.0.113.11')
    @app2 = Server.create!(name: 'app2', teams: [ @web ], ipv4: '203.0.113.12')
    @db = Server.create!(name: 'db', ipv4: '203.0.113.20') # in no team
    @alices = group_of(@alice)
    AccessRoute.create!(team: @web, group: @alices)
  end

  test "a route gives its group the dashboard (Home), once; saved again gives it back; a disabled one is left disabled" do
    dashboard = ->(group) { group.permissions.where(name: 'dashboard', item_type: nil, item_id: nil) }
    assert_equal 1, dashboard.(@alices).count, 'a route made by hand'
    AccessRoute.create!(team: Team.create!(name: 'ops'), group: @alices)
    assert_equal 1, dashboard.(@alices).count, 'once'

    dashboard.(@alices).destroy_all
    @alices.access_routes.first.update!(description: 'saved again')
    assert_equal 1, dashboard.(@alices).count, 'given back'

    dashboard.(@alices).update_all(enabled: false)
    @alices.access_routes.first.update!(description: 'and again')
    assert_equal [ false ], dashboard.(@alices).pluck(:enabled), 'as an administrator left it'
  end

  test 'a team grant reaches every server in the team, and those added later' do
    assert_equal %w[app1 app2], @alice.accessible_servers.order(:name).pluck(:name)
    Server.create!(name: 'app3', teams: [ @web ], ipv4: '203.0.113.13')
    assert_equal %w[app1 app2 app3], @alice.accessible_servers.order(:name).pluck(:name)
    assert_empty @bob.accessible_servers
  end

  test 'a server in no team is reached by nobody' do
    assert_not_includes @alice.accessible_servers, @db
    assert_not AccessRoute.reflect_on_association(:target), 'routes go to teams only'
  end

  test 'only through a group: its enabled members, while it is enabled' do
    VueScaffold::Membership.create!(group: @alices, user: @bob, enabled: false)
    assert_empty @bob.accessible_servers, 'a disabled membership'
    @alices.update!(enabled: false)
    assert_empty @alice.accessible_servers, 'a disabled group'
  end

  test 'a disabled team\'s routes reach nothing; other teams\' still do; a disabled server nothing' do
    ops = Team.create!(name: 'ops', servers: [ @app2 ])
    AccessRoute.create!(team: ops, group: @alices)
    @web.update!(enabled: false)
    assert_equal %w[app2], @alice.accessible_servers.pluck(:name), 'app2 through ops'

    @web.update!(enabled: true)
    @app2.update!(enabled: false)
    assert_equal %w[app1], @alice.accessible_servers.pluck(:name)
  end

  test 'a server in several teams: each team\'s route reaches it, once' do
    ops = Team.create!(name: 'ops')
    ops.servers << @app1
    assert_equal [ @web, ops ].map(&:name).sort, @app1.reload.teams.pluck(:name).sort
    AccessRoute.create!(team: ops, group: group_of(@bob))
    assert_equal %w[app1], @bob.accessible_servers.pluck(:name)
    assert_equal %w[app1 app2], @alice.accessible_servers.order(:name).pluck(:name)

    assert_not TeamServer.new(team: ops, server: @app1).valid?, 'in a team once'
  end

  test 'a server taken out of the team leaves the team\'s grant' do
    @web.team_servers.find_by!(server: @app2).destroy!
    assert_equal %w[app1], @alice.accessible_servers.pluck(:name)
    assert Server.exists?(@app2.id)
  end

  test 'a grant is of a group to a team, once a pair' do
    assert_not AccessRoute.new(group: @alices).valid?, 'no team'
    assert_not AccessRoute.new(team: @web).valid?, 'no group'
    assert_not AccessRoute.new(team: @web, group: @alices).valid?, 'already granted'
    assert AccessRoute.new(team: Team.create!(name: 'ops'), group: @alices).valid?, 'another team: a pair of its own'

    # (the database's checks, whatever writes it)
    row = { team_id: @web.id, group_id: group_of(@bob).id }
    insert = ->(values) { AccessRoute.transaction(requires_new: true) { AccessRoute.insert!(values) } } # (a savepoint each: a refused one aborts it)
    assert_raises(ActiveRecord::InvalidForeignKey) { insert.(row.merge(team_id: @app1.id)) }
    assert_raises(ActiveRecord::InvalidForeignKey) { insert.(row.merge(group_id: @alice.id)) }
    assert_raises(ActiveRecord::RecordNotUnique) { insert.(row.merge(group_id: @alices.id)) }
  end

  test 'a group deleted takes its routes; a user deleted leaves the group\'s' do
    assert_no_difference(-> { AccessRoute.count }) { @alice.destroy! }
    assert_difference(-> { AccessRoute.count }, -1) { @alices.destroy! }
  end

  test 'a team deleted takes its links and routes; its servers stay' do
    @web.destroy!
    assert_empty TeamServer.where(team_id: @web.id)
    assert_empty AccessRoute.where(team: @web)
    assert_equal 2, Server.where(id: [ @app1.id, @app2.id ]).count
  end

  test 'a server deleted leaves its teams' do
    @app1.destroy!
    assert_equal %w[app2], @web.reload.servers.pluck(:name)
  end

  test 'the node lets the device through to each of the team\'s servers, both ways' do
    laptop = @alice.wireguard_configs.create!(name: 'laptop')
    source = laptop.wireguard_peers.find_by!(node: @hub).ipv4.to_s
    access = @hub.reload.team_access.find { it.team == @web }
    assert_includes access.sources.map(&:to_s), source
    assert_equal %w[203.0.113.11/32 203.0.113.12/32], access.destinations.sort # (each way: the node's rules use the sets both ways)
    refute(@hub.team_access.any? { it.destinations.include?('203.0.113.20/32') })
  end

  test 'a team\'s change resyncs the node' do
    with_vpn_node('hub1') do
      assert_enqueued_with(job: NodeSyncJob) { @web.update!(enabled: false) }
    end
  end

  private

  def with_vpn_node(name)
    old = ENV['VPN_NODE']
    ENV['VPN_NODE'] = name
    yield
  ensure
    ENV['VPN_NODE'] = old
  end
end
