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
    @app1 = Server.create!(name: 'app1', team: @web, ipv4: '203.0.113.11')
    @app2 = Server.create!(name: 'app2', team: @web, ipv4: '203.0.113.12')
    @db = Server.create!(name: 'db', ipv4: '203.0.113.20') # on its own
    AccessRoute.create!(target: @web, grantee: @alice)
  end

  test 'a team grant reaches every server in the team, and those added later' do
    assert_equal %w[app1 app2], @alice.accessible_servers.order(:name).pluck(:name)
    Server.create!(name: 'app3', team: @web, ipv4: '203.0.113.13')
    assert_equal %w[app1 app2 app3], @alice.accessible_servers.order(:name).pluck(:name)
    assert_empty @bob.accessible_servers
  end

  test 'team and server grants add up; a group gets its team too' do
    AccessRoute.create!(target: @db, grantee: @alice)
    assert_equal %w[app1 app2 db], @alice.accessible_servers.order(:name).pluck(:name)

    ops = VueScaffold::Group.create!(name: 'ops')
    VueScaffold::Membership.create!(group: ops, user: @bob)
    AccessRoute.create!(target: @web, grantee: ops)
    assert_equal %w[app1 app2], @bob.accessible_servers.order(:name).pluck(:name)
  end

  test 'a disabled team reaches none of its servers, nor does a disabled server' do
    AccessRoute.create!(target: @app1, grantee: @bob) # (its own grant too)
    @web.update!(enabled: false)
    assert_empty @alice.accessible_servers
    assert_empty @bob.accessible_servers, 'a server\'s own grant doesn\'t outlive its team being disabled'

    @web.update!(enabled: true)
    @app2.update!(enabled: false)
    assert_equal %w[app1], @alice.accessible_servers.pluck(:name)
  end

  test 'a server moved out of the team leaves the team\'s grant' do
    @app2.update!(team: nil)
    assert_equal %w[app1], @alice.accessible_servers.pluck(:name)
  end

  test 'a grant is to a team or a server, of a user or a group, once a pair' do
    assert_not AccessRoute.new(grantee: @bob).valid?, 'no target'
    assert_not AccessRoute.new(target: @web).valid?, 'no grantee'
    assert_not AccessRoute.new(target: @alice, grantee: @bob).valid?, 'a user is no target'
    assert_not AccessRoute.new(target: @web, grantee: @db).valid?, 'a server is no grantee'
    assert_not AccessRoute.new(target: @web, grantee: @alice).valid?, 'already granted'
    assert AccessRoute.new(target: @db, grantee: @alice).valid?, 'another target: a pair of its own'

    # (the database's checks, whatever writes it)
    row = { target_type: 'Team', target_id: @web.id, grantee_type: 'VueScaffold::User', grantee_id: @bob.id }
    insert = ->(values) { AccessRoute.transaction(requires_new: true) { AccessRoute.insert!(values) } } # (a savepoint each: a refused one aborts it)
    assert_raises(ActiveRecord::StatementInvalid) { insert.(row.merge(target_type: 'Node')) }
    assert_raises(ActiveRecord::StatementInvalid) { insert.(row.merge(grantee_type: 'Team')) }
    assert_raises(ActiveRecord::RecordNotUnique) { insert.(row.merge(grantee_id: @alice.id)) }
  end

  test 'a user or a group deleted takes its grants along' do
    assert_difference -> { AccessRoute.count }, -1 do
      @alice.destroy!
    end
  end

  test 'a team with servers isn\'t deleted; an empty one is, with its grants' do
    assert_not @web.destroy
    assert Team.exists?(@web.id)

    @web.servers.update_all(team_id: nil)
    assert @web.reload.destroy
    assert_empty AccessRoute.where(target: @web)
  end

  test 'the node lets the device through to each of the team\'s servers, both ways' do
    laptop = @alice.wireguard_configs.create!(name: 'laptop')
    source = laptop.wireguard_peers.find_by!(node: @hub).ipv4.to_s
    v4 = NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: Pathname(Dir.mktmpdir), shell: Object.new).rules(4)
    %w[203.0.113.11 203.0.113.12].each do |server|
      assert_includes v4, "-i wg-vpn -s #{source}/32 -d #{server}/32 "
      assert_includes v4, "-o wg-vpn -s #{server}/32 -d #{source}/32 -m conntrack --ctstate ESTABLISHED,RELATED "
    end
    refute_includes v4, '203.0.113.20'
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
