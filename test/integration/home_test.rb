require 'test_helper'

# Home: the menu's order, the dashboard a group's users see (their access and
# tunnels), and the exit nodes a user reads through their own tunnels.
class HomeTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'

  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', ipv4: '198.51.100.1')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    @john = VueScaffold::User.create!(login: 'john', name: 'John', email: 'john@example.invalid', password: PASSWORD)
    @admin = VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: PASSWORD, admin: true)
    @johns = group_of(@john, name: 'portal')
    grant_access(@johns, @web) # (the dashboard with it)
    @phone = @john.wireguard_configs.create!(name: 'phone')
  end

  test 'the app at the site\'s root; the old /admin links lead to the same place' do
    assert_equal '', VueScaffold.config.mount_path
    { '/admin' => '/', '/admin/' => '/', '/en/admin' => '/en', '/admin/wireguard_configs' => '/wireguard_configs',
      '/en/admin/wireguard_configs' => '/en/wireguard_configs',
      '/admin/sessions/authorize?code=abc&state=xyz' => '/sessions/authorize?code=abc&state=xyz' }.each do |old, new|
      get old
      assert_response :moved_permanently, old
      assert_equal "http://www.example.com#{new}", response.location, old
    end
    get '/up'
    assert_response :success
  end

  test 'Home is for the users in a group holding the dashboard: no VPN: Users, none for a user in no group' do
    assert_not VueScaffold::Group.exists?(name: 'VPN: Users')
    assert @john.site_permission?('dashboard')
    loner = VueScaffold::User.create!(login: 'loner', name: 'Loner', email: 'loner@example.invalid', password: PASSWORD)
    assert_empty loner.memberships
    assert_not loner.site_permission?('dashboard')
  end

  test 'the dashboard: a user\'s access and tunnels; nodes, replication and sign-ins for site admins' do
    widgets = dashboard(@john)
    assert_equal %w[my_devices my_tunnels my_access], widgets.map { it[:id] }, "My access last, at its full height"
    assert_equal 'none', widgets.find { it[:id] == 'my_access' }[:max_height], 'never capped'
    assert_equal %w[alerts exit_nodes usage failed_jobs my_devices my_tunnels my_access], dashboard(@admin).select { it[:area].to_s == 'main' }.map { it[:id].to_s }, 'alerts first, then exit nodes, their usage below, My access last'
    assert_equal 'Version', dashboard(@admin).find { it[:id].to_s == 'version' }[:title]
    assert_equal %w[alerts database exit_nodes failed_jobs my_access my_tunnels], dashboard(@admin).select { it[:type].to_s == 'table' && it[:striped] }.map { it[:id].to_s }.sort, 'every table striped'
    assert_equal %w[version services replication background_jobs sign_ins], dashboard(@admin).select { it[:area].to_s == 'left' }.map { it[:id].to_s }, 'Services, Replication, Background jobs and Sign-ins below Version'
    assert_equal %w[Waiting Oldest\ waiting Running Failing\ now Dead Processed\ today], widget(dashboard(@admin), 'background_jobs').keys
    assert_equal %w[database], dashboard(@admin).select { it[:area].to_s == 'right' }.map { it[:id].to_s }, 'Database on the right'
    assert_equal [ [ 'web', '', 'portal', '203.0.113.5' ] ], widget(widgets, 'my_access')
    assert_equal [ [ 'phone', 'hub1', '10.10.0.2', 'never', '', '', 'download again' ] ], widget(widgets, 'my_tunnels'), 'none downloaded yet'

    admin = dashboard(@admin).map { it[:id] }
    assert_includes admin, 'exit_nodes'
    assert_includes admin, 'replication'
    assert_empty widget(dashboard(@admin), 'my_tunnels'), 'their own devices: none'
    assert_match 'No usage recorded yet', widget(dashboard(@admin), 'usage').to_s, 'Usage: site admins\' (none recorded here)'
  end

  test 'Failed jobs: the queue\'s dead and failing jobs, with their errors' do
    assert_empty widget(dashboard(@admin), 'failed_jobs')
    Skiplock::Job.create!(job_class: 'NodeSyncJob', queue_name: 'default', data: {}, executions: 5, expired_at: Time.now, exception_executions: { '[RuntimeError]' => 5 })
    Skiplock::Job.create!(job_class: 'VueScaffold::TranslationsJob', queue_name: 'default', data: {}, executions: 1, exception_executions: { '[ActiveRecord::RecordInvalid]' => 1 })
    rows = widget(dashboard(@admin), 'failed_jobs')
    assert_equal [ [ 'NodeSyncJob', 'dead after 5 tries', 'RuntimeError' ], [ 'VueScaffold::TranslationsJob', 'failing, runs again (1 tries so far)', 'ActiveRecord::RecordInvalid' ] ], rows.map { it.drop(1) }.sort
    assert_not dashboard(@john).any? { it[:id] == 'failed_jobs' }, 'site admins only'
  end

  test "Alerts: the app's own alerts on, the most serious first; site admins only" do
    assert_empty widget(dashboard(@admin), 'alerts')
    assert_equal 'No alerts on', dashboard(@admin).find { it[:id] == 'alerts' }[:empty]
    VueScaffold::Alert.raise!("nat_tunnel_down:#{@web.id}", 'Server web (behind NAT): its tunnel is down on hub1')
    rows = widget(dashboard(@admin), 'alerts')
    assert_equal 1, rows.size
    assert_match(/critical/i, rows.first[0], 'nat_tunnel_down: critical')
    assert_match 'Server web (behind NAT): its tunnel is down on hub1', rows.first[1]
    assert_not dashboard(@john).any? { it[:id] == 'alerts' }, 'site admins only'
    VueScaffold::Alert.clear!("nat_tunnel_down:#{@web.id}")
    assert_empty widget(dashboard(@admin), 'alerts')
  end

  test 'My access: only through the user\'s groups (a site admin reading every record reaches nothing by it), each server with the groups that grant it' do
    grant_access(group_of(@admin, name: 'billing'), @web) # (web granted to a second group, not John's)
    VPNGroup.administrators!.memberships.create!(user: @admin) # (access on every server: for delegating, reaches nothing)
    assert_equal [ [ 'web', '', 'portal', '203.0.113.5' ] ], widget(dashboard(@john), 'my_access'), 'portal only'
    assert_equal [ [ 'web', '', 'billing', '203.0.113.5' ] ], widget(dashboard(@admin), 'my_access'), 'the admin: their own group\'s grant only'
    VueScaffold::Membership.find_by!(user: @admin, group: VueScaffold::Group.find_by!(name: 'billing')).destroy
    assert_empty widget(dashboard(@admin), 'my_access'), 'a site admin in VPN: Administrators alone: no access'
  end

  test 'My access: a server\'s VPN name in full; behind NAT, its tunnel address on each exit node, and the networks behind it' do
    hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24', ipv4: '198.51.100.2')
    @web.update!(dns_name: 'web')
    home = Server.create!(name: 'home', dns_name: 'alex-home')
    grant_access(@johns, home)
    home.create_wireguard_config!(allowed_ips: [ '192.168.201.0/24' ])
    at = ->(node) { home.wireguard_config.wireguard_peers.find_by!(node:).ipv4.to_s }
    assert_equal [ [ 'home', 'alex-home.vpn', 'portal', "#{at.(@hub1)} (hub1), #{at.(hub2)} (hub2), 192.168.201.0/24" ],
                   [ 'web', 'web.vpn', 'portal', '203.0.113.5' ] ], widget(dashboard(@john), 'my_access')
  end

  test 'an admin simulating a user sees that user\'s dashboard' do
    @admin.simulated_user = @john
    assert_equal [ [ 'phone', 'hub1', '10.10.0.2', 'never', '', '', 'download again' ] ], widget(dashboard(@admin), 'my_tunnels')
  end

  test 'a user\'s tunnels show their exit node; the node reads without its operators\' columns' do
    sign_in(@john, PASSWORD)
    item = scaffold(:get, WireguardPeer.vs_collection_path).body.dig('_scaffold_', 'items').sole
    assert_equal 'hub1', item.dig('node', 'value')

    assert Node.authorized_for?(@john, 'read')
    assert_not Node.authorized_for?(@john, 'update')
    assert Node.authorized_column_for?(@john, 'read', 'endpoint')
    assert_not Node.authorized_column_for?(@john, 'read', 'sync_error')
    assert_not Node.authorized_column_for?(@john, 'read', 'ipv4')

    other = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid', password: PASSWORD)
    assert_not Node.authorized_for?(other, 'read'), 'no device: no node'
  end

  test 'the menu: Home, VPN, Devices (My devices, Tunnels, Connections below it), Security, Maintenance' do
    load Rails.root.join('db/seeds.rb')
    top = VueScaffold::Menu.where(parent_id: nil).order(:order).pluck(:name) - %w[replication] # (the gem's, with replication set up: last)
    assert_equal %w[home vpn devices security maintenance], top
    assert_equal 'devices', VueScaffold::Menu.find_by!(name: 'devices.tunnels').parent.name
    assert_equal %w[devices.mine devices.tunnels devices.connections], VueScaffold::Menu.where(parent: VueScaffold::Menu.find_by!(name: 'devices')).order(:order).pluck(:name), 'My devices first'
    assert_equal 'vue_scaffold_root_path', VueScaffold::Menu.find_by!(name: 'home').link
  end

  private

  def dashboard(user) = VueScaffold.config.dashboard.payload(user)

  def widget(widgets, id)
    found = widgets.find { it[:id] == id }
    assert found, "#{id}: not shown"
    found[:rows] || found[:data] || found.except(:id, :type, :title, :area, :refresh, :order)
  end
end
