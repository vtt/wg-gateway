require 'test_helper'

# Who reaches a server (VPNPermission): the enabled, direct members of an
# enabled group holding an enabled `access` on that one server; nothing else
# grants it (a child group, a grant on every server, read).
class ServerAccessTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    @alice = user('alice')
    @bob = user('bob')
    @app1 = Server.create!(name: 'app1', ipv4: '203.0.113.11')
    @app2 = Server.create!(name: 'app2', ipv4: '203.0.113.12')
    @db = Server.create!(name: 'db', ipv4: '203.0.113.20') # (granted to nobody)
    @alices = group_of(@alice, name: 'web')
    @grants = grant_access(@alices, @app1, @app2)
  end

  test 'a group\'s grants: its enabled, direct members reach those servers, nothing else' do
    assert_equal %w[app1 app2], Server.accessible_by(@alice).order(:name).pluck(:name)
    assert_empty Server.accessible_by(@bob)

    child = VueScaffold::Group.create!(name: 'web juniors', parent: @alices)
    child.memberships.create!(user: @bob)
    assert_empty Server.accessible_by(@bob), 'a child group\'s members: nothing (never inherited)'
  end

  test 'only an access grant on the server itself: not read, not a grant on every server' do
    readers = group_of(@bob)
    readers.permissions.create!(name: 'read', item_type: 'Server', item_id: @db.id, permissible_self: true)
    readers.permissions.create!(name: VPNPermission::ACCESS, item_type: 'Server', item_id: nil, permissible_self: true)
    assert_empty Server.accessible_by(@bob)

    VPNGroup.administrators!.memberships.create!(user: @bob)
    assert_empty Server.accessible_by(@bob), 'VPN: Administrators manage every server, reach none by it'
  end

  test 'an access grant on a server that would grant nothing (not on the server itself) is refused' do
    grant = @alices.permissions.build(name: VPNPermission::ACCESS, item: @db, permissible_self: false)
    assert_not grant.valid?
    assert_match(/grants nothing/, grant.errors[:permissible_self].join)
  end

  test 'nothing while the grant, the group, the membership, the user or the server is disabled' do
    off = ->(&change) { change.call; assert_empty Server.accessible_by(@alice.reload).where(id: @app1.id), 'off' }
    off.() { @grants.first.update!(enabled: false) }
    @grants.first.update!(enabled: true)
    off.() { @alices.update!(enabled: false) }
    @alices.update!(enabled: true)
    off.() { @alices.memberships.update_all(enabled: false) }
    @alices.memberships.update_all(enabled: true)
    off.() { @app1.update!(enabled: false) }
    @app1.update!(enabled: true)

    # a disabled user: the nodes leave their devices out, User access says why
    laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @alice.update!(enabled: false)
    refute(@hub.reload.group_access.any? { |access| access.sources.map(&:to_s).include?(laptop.wireguard_peers.find_by!(node: @hub).ipv4.to_s) })
    assert_equal [ 'user disabled' ], AccessPath.where(user: @alice).distinct.pluck(:status)
  end

  test 'a group given access gets the dashboard (Home), once; one an administrator disabled stays disabled' do
    dashboard = ->(group) { group.permissions.where(name: 'dashboard', item_type: nil, item_id: nil) }
    assert_equal 1, dashboard.(@alices).count
    dashboard.(@alices).update_all(enabled: false)
    grant_access(@alices, @db)
    assert_equal [ false ], dashboard.(@alices).pluck(:enabled), 'as an administrator left it'
    assert_empty dashboard.(group_of(@bob)), 'no access, no Home'
  end

  test 'a server deleted takes its grants; a group deleted its own; a user deleted leaves the group\'s' do
    @app1.destroy!
    assert_empty VueScaffold::Permission.where(item_type: 'Server', item_id: @app1.id)
    assert_no_difference(-> { VueScaffold::Permission.access_grants.count }) { @alice.destroy! }
    assert_difference(-> { VueScaffold::Permission.access_grants.count }, -1) { @alices.destroy! }
  end

  test 'the node lets the members\' devices through to each of the group\'s servers, both ways' do
    laptop = @alice.wireguard_configs.create!(name: 'laptop')
    source = laptop.wireguard_peers.find_by!(node: @hub).ipv4.to_s
    access = @hub.reload.group_access.find { it.group == @alices }
    assert_includes access.sources.map(&:to_s), source
    assert_equal %w[203.0.113.11/32 203.0.113.12/32], access.destinations.sort
    refute(@hub.group_access.any? { it.destinations.include?('203.0.113.20/32') })
  end

  test 'a grant given or taken back resyncs the node' do
    with_vpn_node('hub1') do
      assert_enqueued_with(job: NodeSyncJob) { grant_access(@alices, @db) }
      clear_enqueued_jobs
      assert_enqueued_with(job: NodeSyncJob) { @grants.first.destroy! }
    end
  end

  private

  def user(login) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: 'Secret-pass-123')

  def with_vpn_node(name)
    old = ENV['VPN_NODE']
    ENV['VPN_NODE'] = name
    yield
  ensure
    ENV['VPN_NODE'] = old
  end
end
