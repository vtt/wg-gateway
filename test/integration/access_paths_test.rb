require 'test_helper'
require 'csv'

# VPN › User access (AccessPath, the access_paths view): who reaches which server,
# through which group and team, and what stops a path.
class AccessPathsTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'
  ACCESS = '/en/access_paths'

  setup do
    @admin = user('root', admin: true)
    @alice = user('alice')
    @bob = user('bob')
    @carol = user('carol')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    @db = Server.create!(name: 'db', ipv4: '203.0.113.6')
    @nas = Server.create!(name: 'nas', ipv4: '203.0.113.7')
    @ops = Team.create!(name: 'ops', servers: [ @web, @db ])
    @home = Team.create!(name: 'home', servers: [ @nas ])
    @ops_group = group_of(@alice, @bob, name: 'ops people')
    AccessRoute.create!(team: @ops, group: @ops_group)
    @later = AccessRoute.create!(team: @home, group: group_of(@carol, name: 'home people'), starts_at: 1.day.from_now)
    Team.administrators_group!
  end

  test 'the paths the nodes apply: one per user, server and route; what stops one; opened on the active ones' do
    assert_equal [ 'alice db', 'alice web', 'bob db', 'bob web' ],
                 AccessPath.where(status: 'active').includes(:user, :server).map { "#{it.user.login} #{it.server.name}" }.sort
    assert_equal 'not started', AccessPath.find_by!(user: @carol).status
    assert_equal @alice.accessible_servers.map(&:id).sort, AccessPath.where(user: @alice, status: 'active').pluck(:server_id).sort, 'as Server.accessible_by'

    @bob.update!(enabled: false)
    @db.update!(enabled: false)
    assert_equal({ 'alice web' => 'active', 'alice db' => 'server disabled', 'bob web' => 'user disabled', 'bob db' => 'user disabled' },
                 AccessPath.where(team: @ops).includes(:user, :server).to_h { [ "#{it.user.login} #{it.server.name}", it.status ] })

    sign_in(@admin, PASSWORD)
    rows = items
    assert_equal [ 'Alice web' ], rows.map { "#{it['user']['value']} #{it['server']['value']}" }, 'the active ones first (its search\'s default)'
    all = items(_searching_: { columns: {} })
    assert_equal 5, all.size, 'cleared: every path'
    disabled = items(_searching_: { columns: { status: { operator: 'eq', value1: 'user disabled' } } })
    assert_equal %w[Bob Bob], disabled.map { it['user']['value'] }, 'a disabled user still in a group'
    assert_equal [ 'Alice' ], items(_searching_: { columns: { user: { operator: 'contains', value1: 'alic' }, status: { operator: 'eq', value1: 'active' } } }).map { it['user']['value'] }
  end

  test 'sorted by user, then server; the text box searches the free text: users (names, emails), servers, teams, groups; never the status' do
    sign_in(@admin, PASSWORD)
    row = ->(it) { "#{it['user']['value']} #{it['server']['value']}" }
    assert_equal [ 'Alice db', 'Alice web', 'Bob db', 'Bob web', 'Carol nas' ], items(_searching_: { columns: {} }).map(&row)
    assert_equal [ 'Carol nas' ], items(_searching_: { columns: {}, text: 'nas' }).map(&row), 'a server'
    assert_equal [ 'Bob db', 'Bob web' ], items(_searching_: { columns: {}, text: 'bob@' }).map(&row), 'a user\'s email'
    assert_equal [ 'Alice db', 'Alice web' ], items(_searching_: { columns: {}, text: 'alice' }).map(&row), 'a user\'s name'
    assert_equal [ 'Carol nas' ], items(_searching_: { columns: {}, text: 'home people' }).map(&row), 'a group'
    assert_equal 4, items(_searching_: { columns: {}, text: 'ops' }).size, 'a team (and its group)'
    assert_empty items(_searching_: { columns: {}, text: 'not started' }), 'not the status (an enumeration: the advanced search)'
  end

  test 'devices and last connected: the user\'s; a server\'s and a team\'s Reached by open their own active paths' do
    laptop = @alice.wireguard_configs.create!(name: 'laptop')
    Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    laptop.reload.wireguard_peers.first.update_columns(last_handshake_at: 3.days.ago)
    sign_in(@admin, PASSWORD)
    row = items.find { it['user']['value'] == 'Alice' }
    assert_equal [ 1, '3 days ago' ], [ row['devices']['value'], row['last_connected']['value'] ]
    assert_equal 'never', items.find { it['user']['value'] == 'Bob' }['last_connected']['value']

    servers = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').to_h { [ it['name']['value'], it['access_paths']['value'] ] }
    assert_equal({ 'web' => 2, 'db' => 2, 'nas' => 0 }, servers, 'active only: carol\'s route not started')
    nested = items(_nesting_: { parent: 'Server', parent_id: @web.id, association: 'access_paths' })
    assert_equal %w[Alice Bob], nested.map { it['user']['value'] }.sort
    assert_equal 4, items(_nesting_: { parent: 'Team', parent_id: @ops.id, association: 'access_paths' }).size
  end

  test 'site admins see every path; a team\'s security group its own team\'s; anyone else none' do
    @home.create_group!(@admin)
    reader = user('dave')
    VueScaffold::Group.find_by!(name: 'VPN Team: home').memberships.create!(user: reader)

    sign_in(reader, PASSWORD)
    visible = VueScaffold::User.authorized_query(reader, 'read').pluck(:login)
    expected = AccessPath.where(team: @home).includes(:user, :server).select { visible.include?(it.user.login) }.map { "#{it.user.name} #{it.server.name}" }.sort
    rows = items(_searching_: { columns: {} }).map { "#{it['user']['value']} #{it['server']['value']}" }.sort
    assert_equal expected, rows, 'home\'s alone, of the users the gem lets them see'
    assert_includes rows, 'Dave nas'
    assert rows.none? { it.start_with?(' ') }, 'never a path to an unnamed user'

    sign_in(@alice, PASSWORD) # (reaches ops, reads no team)
    result = scaffold(:get, ACCESS)
    assert(result.status != 200 || result.body.dig('_scaffold_', 'items').empty?, 'nothing')
  end

  test 'Download CSV: the list as it stands (its search, every column), for an access review' do
    sign_in(@admin, PASSWORD)
    get "#{ACCESS}/download_csv", params: { _searching_: { columns: { status: { operator: 'eq', value1: 'active' } } }.to_json, _sorting_: { user: 'asc' }.to_json }
    assert_response :success
    rows = CSV.parse(response.body.delete_prefix("\uFEFF"))
    assert_equal [ 'User', 'Server', 'Team', 'Group', 'Status', 'Route starts', 'Route expires', 'Devices', 'Last connected' ], rows.first
    assert_equal [ %w[Alice db ops], %w[Alice web ops], %w[Bob db ops], %w[Bob web ops] ], rows.drop(1).map { it.first(3) }.sort
    assert_equal %w[active], rows.drop(1).map { it[4] }.uniq
    assert_equal 'never', rows[1][8]
  end

  private

  def items(params = {})
    result = scaffold(:get, ACCESS, params)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items')
  end

  def user(login, admin: false) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: PASSWORD, admin:)
end
