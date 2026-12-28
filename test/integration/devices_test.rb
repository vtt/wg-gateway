require 'test_helper'
require 'csv'

# The Devices screen (WireguardConfig), its Tunnels (WireguardPeer) and their download.
class DevicesTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'
  DEVICES = '/en/wireguard_configs'

  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', dns: [ '10.10.0.1' ])
    @hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24')
    @alice = user('alice')
    @bob = user('bob')
    @admin = user('root', admin: true)
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    @alices = group_of(@alice, name: 'web')
    grant_access(@alices, @web)
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @phone = @bob.wireguard_configs.create!(name: 'phone')
  end

  test 'a user lists their own devices only; an admin everyone\'s, and no node\'s or server\'s key pair' do
    sign_in(@alice, PASSWORD)
    assert_equal [ 'laptop' ], names(scaffold(:get, DEVICES))

    @web.create_wireguard_config! # (behind NAT)
    sign_in(@admin, PASSWORD)
    assert_equal %w[laptop phone], names(scaffold(:get, DEVICES)).sort

    # a server's config: opened from its Server row (its own record, not a list)
    assert_equal 200, scaffold(:get, "#{DEVICES}/#{@web.wireguard_config.id}").status
  end

  test 'Mine: the searcher\'s own devices, a site admin\'s too (Home\'s My devices); Owner searched and sorted by name' do
    mine = { columns: { mine: { operator: 'equals', value1: 'yes' } } }
    @admin.wireguard_configs.create!(name: 'desktop')
    @web.create_wireguard_config!
    sign_in(@admin, PASSWORD)
    assert_equal %w[desktop], names(scaffold(:get, DEVICES, _searching_: mine)), 'not every user\'s'
    assert_not_includes names(scaffold(:get, DEVICES, _searching_: { columns: { mine: { operator: 'not_equals', value1: 'yes' } } })), 'desktop', 'not equals Yes: everyone else\'s'
    assert_equal({ 'yes' => 'Yes' }, scaffold(:get, DEVICES).body.dig('_scaffold_', 'config', 'columns', 'mine', 'options', 'select'))
    from_menu = scaffold(:get, DEVICES, _searching_: { columns: { mine: { operator: 'eq', value1: 'yes' } } }).body['_scaffold_'] # (My devices' link: WireguardConfig?mine=yes)
    assert_equal %w[desktop], from_menu['items'].map { it['name']['value'] }
    assert_equal 'equals', from_menu.dig('searching', 'columns', 'mine', 'operator'), 'shown as Equals in the search form (the gem: a select searched with eq)'
    assert_equal %w[Bob], owners(scaffold(:get, DEVICES, _searching_: { columns: { configurable: { operator: 'contains', value1: 'bo' } } }))
    assert_equal %w[Alice Bob Root], owners(scaffold(:get, DEVICES, _sorting_: { _order_: %w[configurable], configurable: 'sort-down' }))
    assert_equal %w[Root Bob Alice], owners(scaffold(:get, DEVICES, _sorting_: { _order_: %w[configurable], configurable: 'sort-up' }))
    sign_in(@alice, PASSWORD)
    assert_equal %w[laptop], names(scaffold(:get, DEVICES, _searching_: mine))

    widget = VueScaffold.config.dashboard.payload(@admin, id: 'my_devices').first
    assert_equal({ columns: { 'mine' => { 'operator' => 'eq', 'value1' => 'yes' } } }, widget[:search])
  end

  test "Devices › My devices: the menu's entry for the list searched for Mine, its own page (Reset: everyone's again)" do
    VueScaffold::Menus.sync!
    menu = VueScaffold::Menu.find_by!(name: 'devices.mine')
    assert_equal [ 'My devices', 'devices', 'WireguardConfig?mine=yes' ], [ menu.label, menu.parent.name, menu.link ]
    path, query = menu.url.split('?', 2)
    assert_equal VueScaffold::Menu.find_by!(name: 'devices').url, path, 'the Devices list, searched'
    searching = Rack::Utils.parse_query(query)['_searching_']
    assert_equal({ 'columns' => { 'mine' => { 'operator' => 'eq', 'value1' => 'yes' } } }, JSON.parse(searching))

    @admin.wireguard_configs.create!(name: 'desktop')
    sign_in(@admin, PASSWORD)
    assert_equal %w[desktop], names(scaffold(:get, DEVICES, _searching_: searching)), 'a site admin: their own alone'
    assert_equal %w[desktop laptop phone], names(scaffold(:get, DEVICES, _searching_: { columns: {} })).sort, 'reset: everyone\'s'
    sign_in(@alice, PASSWORD)
    assert_equal %w[laptop], names(scaffold(:get, DEVICES, _searching_: searching))
  end

  test 'Last connected: its latest handshake, stale when idle 90 days, disabled for it; its owner enables it again, idle from then' do
    @laptop.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 2.days.ago)
    @phone.update_columns(created_at: 100.days.ago)
    sign_in(@admin, PASSWORD)
    rows = scaffold(:get, DEVICES).body.dig('_scaffold_', 'items').to_h { [ it['name']['value'], it ] }
    assert_equal '2 days ago', rows['laptop']['last_connected']['value']
    assert_equal 'never (stale)', rows['phone']['last_connected']['value']

    @phone.update_columns(enabled: false, stale_disabled_at: Time.current)
    sign_in(@bob, PASSWORD)
    assert_equal [ 'never (disabled: stale)' ], names_and(scaffold(:get, DEVICES), 'last_connected')
    assert_equal 200, scaffold(:put, "#{DEVICES}/#{@phone.id}", { name: 'phone', enabled: true, lock_version: @phone.lock_version }).status
    @phone.reload
    assert @phone.enabled
    assert_nil @phone.stale_disabled_at
    assert @phone.kept_at
    assert_equal [ 'never' ], names_and(scaffold(:get, DEVICES), 'last_connected'), 'idle from now'
  end

  test 'Config: not downloaded, then up to date; download again after new servers or new keys, saying which tunnels and why' do
    sign_in(@alice, PASSWORD)
    status = -> { scaffold(:get, DEVICES).body.dig('_scaffold_', 'items').first['config_status'] }
    assert_equal 'not downloaded', status.()['value']

    @laptop.wireguard_peers.each { it.record_download!(it.routes) }
    assert_equal '', status.()['value'], 'up to date'

    db = Server.create!(name: 'db', ipv4: '203.0.113.6')
    grant_access(@alices, db) # (access to another server)
    cell = status.()
    assert_equal 'download again', cell['value']
    assert_includes cell['html'], 'hub1: new servers, hub2: new servers'

    @laptop.wireguard_peers.each { it.record_download!(it.routes) }
    @laptop.regenerate_keys!
    assert_includes status.()['html'], 'hub1: settings changed'

    @hub2.update!(enabled: false) # (a disabled node: left out)
    @laptop.reload.wireguard_peers.find_by!(node: @hub1).then { it.record_download!(it.routes) }
    assert_equal '', status.()['value']

    sign_in(@bob, PASSWORD) # (no access: nothing to download)
    assert_equal 'no access', status.()['value']
  end

  test 'Connections: a user\'s own devices\', an admin every one; Connected at finds those open then; a tunnel\'s count opens its own' do
    laptop = @laptop.wireguard_peers.find_by!(node: @hub1)
    phone = @phone.wireguard_peers.find_by!(node: @hub1)
    t = Time.zone.parse('2026-12-20 10:00')
    WireguardSession.create!(wireguard_peer: laptop, node: @hub1, label: 'Alice: laptop', endpoint: '198.51.100.1', started_at: t, ended_at: t + 2.hours, rx_bytes: 2048)
    WireguardSession.create!(wireguard_peer: laptop, node: @hub1, label: 'Alice: laptop', started_at: t + 5.hours)
    WireguardSession.create!(wireguard_peer: phone, node: @hub1, label: 'Bob: phone', started_at: t + 1.hour, ended_at: t + 1.hour + 30.minutes)
    WireguardSession.create!(node: @hub1, label: 'Carol: tablet', started_at: t, ended_at: t + 1.minute) # (a deleted device's)
    connections = '/en/wireguard_sessions'
    items = ->(params = {}) { scaffold(:get, connections, params).tap { assert_equal 200, it.status, it.body.inspect }.body.dig('_scaffold_', 'items') }

    sign_in(@alice, PASSWORD)
    rows = items.()
    assert_equal [ 'Alice: laptop' ] * 2, rows.map { it['label']['value'] }
    assert_equal [ '', '2 KB' ], rows.map { it['sent']['value'] }, 'newest first'
    assert_match(/\(connected\)\z/, rows.first['duration']['value'])
    assert_equal '2 hours', rows.last['duration']['value']
    assert_not rows.first['_actions_']&.dig('delete'), 'read only'

    sign_in(@admin, PASSWORD)
    assert_equal 4, items.().size, 'every one, a deleted device\'s too'
    at = ->(time) { items.(_searching_: { columns: { connected_at: { operator: 'eq', value1: time.strftime('%Y-%m-%dT%H:%M') } } }).map { it['label']['value'] }.sort }
    assert_equal [ 'Alice: laptop', 'Bob: phone' ], at.(t + 1.hour + 10.minutes)
    assert_equal [ 'Alice: laptop' ], at.(t + 30.days), 'the open one'

    nested = items.(_nesting_: { parent: 'WireguardPeer', parent_id: laptop.id, association: 'wireguard_sessions' })
    assert_equal 2, nested.size, 'a tunnel\'s own'

    sign_in(@alice, PASSWORD) # Download CSV: their own, as on the screen
    file = csv("#{connections}/download_csv")
    assert_equal [ 'Device', 'Exit node', 'Connected', 'Disconnected', 'Duration', 'From', 'Place', 'Sent', 'Received' ], file.first
    assert_equal [ [ 'Alice: laptop', 'hub1' ] ] * 2, file.drop(1).map { it.first(2) }
    assert_equal [ '2 hours', '198.51.100.1', '2 KB' ], file.last.values_at(4, 5, 7)
  end

  test 'Download CSV of Devices: an inventory, the list as it stands (Mine searched: one\'s own)' do
    sign_in(@admin, PASSWORD)
    file = csv('/en/wireguard_configs/download_csv', _searching_: { columns: {} }.to_json)
    assert_equal [ 'Name', 'Owner', 'Enabled', 'Expires at', 'Last connected', 'Config', 'Tunnels', 'Updated by', 'Updated at' ], file.first, 'not the audits\' count'
    assert_operator file.size - 1, :>=, 2
    assert_includes file.drop(1).map { it.first(2) }, [ 'laptop', 'Alice' ]

    sign_in(@alice, PASSWORD)
    assert_equal [ 'laptop' ], csv('/en/wireguard_configs/download_csv').drop(1).map(&:first), 'a user\'s own'
  end

  test 'a user adds a device by its name: theirs, with a tunnel per node' do
    sign_in(@alice, PASSWORD)
    result = scaffold(:post, DEVICES, { name: 'tablet' })
    assert_equal 201, result.status, result.body.inspect
    tablet = @alice.wireguard_configs.find_by!(name: 'tablet')
    assert_equal [ @hub1, @hub2 ].sort_by(&:id), tablet.nodes.sort_by(&:id)
  end

  test 'the New and Edit forms show a user their columns, an admin every one' do
    sign_in(@alice, PASSWORD)
    assert_equal %w[name enabled vpn_dns persistent_keepalive], form_columns(scaffold(:get, "#{DEVICES}/new"))
    assert_equal %w[name enabled vpn_dns persistent_keepalive], form_columns(scaffold(:get, "#{DEVICES}/#{@laptop.id}/edit"))

    sign_in(@admin, PASSWORD)
    assert_includes form_columns(scaffold(:get, "#{DEVICES}/new")), 'enabled'
    # a server's networks behind it: on a server's config alone
    assert_not_includes form_columns(scaffold(:get, "#{DEVICES}/new")), 'allowed_ips'
    assert_not_includes form_columns(scaffold(:get, "#{DEVICES}/#{@laptop.id}/edit")), 'allowed_ips'
    nesting = { _nesting_: { parent: 'Server', parent_id: @web.id, association: 'wireguard_config' }.to_json }
    assert_includes form_columns(scaffold(:get, "#{DEVICES}/new", nesting)), 'allowed_ips'
    server_config = @web.create_wireguard_config!
    assert_includes form_columns(scaffold(:get, "#{DEVICES}/#{server_config.id}/edit")), 'allowed_ips'
  end

  test 'a user can\'t set what admins set, nor touch another\'s device; disables and enables their own' do
    sign_in(@alice, PASSWORD)
    scaffold(:put, "#{DEVICES}/#{@laptop.id}", { name: 'laptop', expires_at: 1.day.from_now.iso8601, lock_version: @laptop.lock_version })
    assert_nil @laptop.reload.expires_at, 'its expiry is the admins\''
    assert_equal 200, scaffold(:put, "#{DEVICES}/#{@laptop.id}", { name: 'laptop', enabled: false, lock_version: @laptop.reload.lock_version }).status
    assert_not @laptop.reload.enabled?, 'enabled is its owner\'s too'

    assert_includes [ 403, 404 ], scaffold(:get, "#{DEVICES}/#{@phone.id}").status
    assert_includes [ 403, 404 ], scaffold(:delete, "#{DEVICES}/#{@phone.id}", { lock_version: @phone.lock_version }).status
    assert WireguardConfig.exists?(@phone.id)
  end

  test 'new keys: a new key pair and preshared keys' do
    sign_in(@alice, PASSWORD)
    old_key = @laptop.public_key
    old_psk = @laptop.wireguard_peers.first.preshared_key
    result = scaffold(:post, "#{DEVICES}/#{@laptop.id}/regenerate")
    assert_equal 200, result.status, result.body.inspect
    refute_equal old_key, @laptop.reload.public_key
    refute_equal old_psk, @laptop.wireguard_peers.first.preshared_key

    assert_includes [ 403, 404 ], scaffold(:post, "#{DEVICES}/#{@phone.id}/regenerate").status
  end

  test 'a user deletes their device, its tunnels with it' do
    sign_in(@alice, PASSWORD)
    result = scaffold(:delete, "#{DEVICES}/#{@laptop.id}", { lock_version: @laptop.lock_version })
    assert_includes [ 200, 204 ], result.status, result.body.inspect
    refute WireguardConfig.exists?(@laptop.id)
    assert_empty WireguardPeer.where(wireguard_config_id: @laptop.id)
  end

  test 'a device\'s tunnels, nested' do
    sign_in(@alice, PASSWORD)
    result = scaffold(:get, '/en/wireguard_peers', { _nesting_: { parent: 'WireguardConfig', parent_id: @laptop.id, association: 'wireguard_peers' } })
    assert_equal 200, result.status, result.body.inspect
    assert_equal 2, result.body.dig('_scaffold_', 'items').size
  end

  test 'its owner downloads a tunnel: the WireGuard config' do
    sign_in(@alice, PASSWORD)
    tunnel = @laptop.wireguard_peers.find_by!(node: @hub1)
    get WireguardPeer.vs_member_path('download', id: tunnel.id), headers: { 'Accept' => 'text/html' }
    assert_response :ok
    assert_equal 'no-store', response.headers['Cache-Control']
    assert_match(/attachment; filename="hub1.conf"/, response.headers['Content-Disposition'])
    assert_includes response.body, "PrivateKey = #{@laptop.private_key}"
    assert_includes response.body, "PublicKey = #{@hub1.wireguard_config.public_key}"
    assert_includes response.body, 'Endpoint = hub1.example.org:51821'
    assert_includes response.body, 'AllowedIPs = 203.0.113.5/32'

    audit = VueScaffold::Audit.where(item_type: 'WireguardPeer', item_id: tunnel.id, event: 'security').sole
    assert_equal 'wireguard_config_downloaded', audit.message
    assert_equal 'alice', audit.operator
    assert_equal({ 'tunnel' => tunnel.to_label }, audit.meta)
    assert_audits_list_shows(audit, 'WireGuard config downloaded')
  end

  test 'QR code: its owner sees the tunnel\'s config as a QR code (audited, a download); nobody else, and never a server\'s tunnel' do
    tunnel = @laptop.wireguard_peers.find_by!(node: @hub1)
    path = WireguardPeer.vs_member_path('qr_code', id: tunnel.id)
    sign_in(@alice, PASSWORD)
    result = scaffold(:get, path)
    assert_equal 200, result.status, result.body.inspect
    message = result.body['_message_']
    assert_equal 'QR code: hub1', message['label']
    assert_match %r{\A<div class="has-text-centered"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 \d+ \d+"}, message['text']
    assert_includes message['text'], 'Scan from QR code'
    refute_includes message['text'], tunnel.wireguard_config.private_key, 'drawn, never written out'
    assert_not tunnel.reload.outdated?, 'its owner\'s copy now'
    audit = VueScaffold::Audit.find_by!(event: 'security', message: 'wireguard_config_qr_shown')
    assert_equal [ 'WireguardPeer', tunnel.id, 'alice' ], [ audit.item_type, audit.item_id, audit.operator ]

    sign_in(@bob, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:get, path).status
    sign_in(@admin, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:get, path).status, 'a device\'s private key: its owner only'

    @web.create_wireguard_config!
    server_tunnel = @web.wireguard_config.wireguard_peers.find_by!(node: @hub1)
    assert_not WireguardPeer.qr_code_authorized_for?(@admin, server_tunnel), 'onto the server, not a phone'
    assert WireguardPeer.download_authorized_for?(@admin, server_tunnel)
  end

  test 'QR codes: its owner sees every tunnel\'s QR code in one dialog, each named after its node (audited, downloads); a disabled node\'s left out; nobody else, never a server\'s' do
    @hub2.update!(enabled: false)
    Node.create!(name: 'hub3', endpoint: 'hub3.example.org', tunnel_ipv4: '10.30.0.0/24')
    path = WireguardConfig.vs_member_path('qr_codes', id: @laptop.id)
    sign_in(@alice, PASSWORD)
    result = scaffold(:get, path)
    assert_equal 200, result.status, result.body.inspect
    text = result.body.dig('_message_', 'text')
    assert_equal 'QR codes: laptop', result.body.dig('_message_', 'label')
    assert_equal 2, text.scan('<svg ').size
    assert_equal %w[hub1 hub3], text.scan(%r{<strong>(hub\d)</strong></p><div class="has-text-centered"><svg }).flatten
    assert_includes text, 'Create from QR code'
    @laptop.wireguard_peers.reload.each { |peer| assert_equal peer.node != @hub2, !peer.outdated?, peer.node.name }
    audit = VueScaffold::Audit.find_by!(event: 'security', message: 'wireguard_configs_qr_shown')
    assert_equal({ 'wireguard_device' => 'Alice: laptop', 'tunnels' => 'hub1, hub3' }, audit.meta)

    sign_in(@bob, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:get, path).status
    sign_in(@admin, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:get, path).status, 'a device\'s private key: its owner only'
    @web.create_wireguard_config!
    assert_not WireguardConfig.qr_codes_authorized_for?(@admin, @web.wireguard_config), 'onto the server, not a phone'
  end

  test 'QR code: what a QR code can\'t hold gives nil (Download instead)' do
    assert_match(/\A<svg /, WireguardPeer.qr_svg('x' * 2000))
    assert_nil WireguardPeer.qr_svg('x' * 4000)
  end

  test 'nobody else downloads it, admins neither; nor a disabled device\'s' do
    tunnel = @laptop.wireguard_peers.find_by!(node: @hub1)
    path = WireguardPeer.vs_member_path('download', id: tunnel.id)

    sign_in(@bob, PASSWORD)
    get path, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status

    sign_in(@admin, PASSWORD)
    get path, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status

    @laptop.update!(enabled: false)
    sign_in(@alice, PASSWORD)
    get path, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status
    assert_empty VueScaffold::Audit.where(item_type: 'WireguardPeer', item_id: tunnel.id, event: 'security') # (a refused download records nothing)
  end

  test 'its owner downloads all its tunnels in one zip, a disabled node\'s left out' do
    @hub3 = Node.create!(name: 'hub3', endpoint: 'hub3.example.org', tunnel_ipv4: '10.30.0.0/24', enabled: false)
    sign_in(@alice, PASSWORD)
    assert_includes row_actions(@laptop), 'download_all'

    get WireguardConfig.vs_member_path('download_all', id: @laptop.id), headers: { 'Accept' => 'text/html' }
    assert_response :ok
    assert_equal 'no-store', response.headers['Cache-Control']
    assert_equal 'application/zip', response.media_type
    assert_match(/attachment; filename="laptop.zip"/, response.headers['Content-Disposition'])
    files = {}
    Zip::InputStream.open(StringIO.new(response.body)) { |zip| while (entry = zip.get_next_entry) do files[entry.name] = zip.read end }
    assert_equal %w[hub1.conf hub2.conf], files.keys
    [ @hub1, @hub2 ].each do |node|
      assert_equal @laptop.wireguard_peers.find_by!(node:).to_conf, files["#{node.name}.conf"]
    end

    audit = VueScaffold::Audit.where(item_type: 'WireguardConfig', item_id: @laptop.id, event: 'security').sole
    assert_equal 'wireguard_configs_downloaded', audit.message
    assert_equal 'alice', audit.operator
    assert_equal({ 'wireguard_device' => 'Alice: laptop', 'tunnels' => 'hub1, hub2' }, audit.meta)
    assert_audits_list_shows(audit, 'WireGuard configs downloaded (zip)')
  end

  test 'Download asks first: the link when the user has access; with none, the message, and the link refuses too' do
    sign_in(@alice, PASSWORD)
    tunnel = @laptop.wireguard_peers.find_by!(node: @hub1)
    ready = scaffold(:get, WireguardPeer.vs_member_path('download_ready', id: tunnel.id))
    assert_equal 200, ready.status
    assert_equal WireguardPeer.vs_member_path('download', id: tunnel.id), ready.body['url']
    assert_nil ready.body['_message_']
    all = scaffold(:get, WireguardConfig.vs_member_path('download_all_ready', id: @laptop.id))
    assert_equal WireguardConfig.vs_member_path('download_all', id: @laptop.id), all.body['url']

    # bob: in no group, so no access
    sign_in(@bob, PASSWORD)
    phone = @phone.wireguard_peers.find_by!(node: @hub1)
    assert_equal 'AllowedIPs = 10.10.0.1/32', phone.to_conf[/AllowedIPs = .*/], 'no server: only the node itself (its DNS)'
    [ WireguardPeer.vs_member_path('download_ready', id: phone.id), WireguardConfig.vs_member_path('download_all_ready', id: @phone.id) ].each do |path|
      refused = scaffold(:get, path)
      assert_equal 200, refused.status, 'not a failure: the message shows'
      assert_nil refused.body['url']
      assert_equal WireguardConfig::NO_ACCESS, refused.body.dig('_message_', 'text')
    end
    [ WireguardPeer.vs_member_path('download', id: phone.id), WireguardConfig.vs_member_path('download_all', id: @phone.id) ].each do |path|
      get path, headers: { 'Accept' => 'text/html' }
      assert_response :forbidden
      assert_equal WireguardConfig::NO_ACCESS, response.body
    end
    assert_empty VueScaffold::Audit.where(event: 'security', message: %w[wireguard_config_downloaded wireguard_configs_downloaded]), 'nothing taken'

    # someone else's tunnel: still not theirs to ask about
    assert_includes [ 403, 404 ], scaffold(:get, WireguardPeer.vs_member_path('download_ready', id: tunnel.id)).status
  end

  test 'nobody else downloads all of it, admins neither; nor a disabled device\'s' do
    path = WireguardConfig.vs_member_path('download_all', id: @laptop.id)
    sign_in(@bob, PASSWORD)
    get path, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status

    sign_in(@admin, PASSWORD)
    get path, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status
    assert_not_includes row_actions(@laptop), 'download_all'

    @laptop.update!(enabled: false)
    sign_in(@alice, PASSWORD)
    get path, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status
    assert_empty VueScaffold::Audit.where(item_type: 'WireguardConfig', item_id: @laptop.id, event: 'security')
  end

  test 'an admin simulating a user sees and makes devices as that user' do
    sign_in(@admin, PASSWORD)
    assert_equal 200, scaffold(:post, "/en/users/#{@alice.id}/simulate").status

    assert_equal [ 'laptop' ], names(scaffold(:get, DEVICES))
    assert_equal 201, scaffold(:post, DEVICES, { name: 'tablet', persistent_keepalive: 25 }).status
    assert_equal @alice, WireguardConfig.find_by!(name: 'tablet').configurable
    assert_equal %w[laptop tablet], names(scaffold(:get, DEVICES)).sort
    assert_includes [ 403, 404 ], scaffold(:get, "#{DEVICES}/#{@phone.id}").status # (bob's: not alice's)
    assert_not WireguardConfig.new(configurable: @bob).authorized_for?(@admin.tap { it.simulated_user = @alice }, 'update')
  end

  test 'Add tunnel (behind NAT): a server\'s context menu, until it has one; its column then ticked; site admins only' do
    home = Server.create!(name: 'home-server')
    sign_in(@alice, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:post, Server.vs_member_path('add_tunnel', id: home.id)).status
    assert_nil home.reload.wireguard_config

    sign_in(@admin, PASSWORD)
    row = -> { scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == home.id } }
    assert row.call['_actions_']['add_tunnel']
    assert_equal false, row.call.dig('nat_tunnel', 'value'), 'none yet'

    added = scaffold(:post, Server.vs_member_path('add_tunnel', id: home.id))
    assert_equal 201, added.status
    tunnel = home.reload.wireguard_config
    assert_equal [ @hub1, @hub2 ].map(&:id).sort, tunnel.wireguard_peers.pluck(:node_id).sort, 'a peer of every node'
    assert_equal true, row.call.dig('nat_tunnel', 'value')
    assert_not row.call['_actions_']['add_tunnel'], 'once'

    assert row.call['_actions_']['edit_tunnel']
    form = scaffold(:get, Server.vs_member_path('edit_tunnel', id: home.id))
    assert_equal 200, form.status
    panel = form.body['_panel_']
    assert_equal home.id, panel['id'], 'opened under the server\'s row (the client finds it by this id)'
    assert_includes panel['components'].map { it['column'] }, 'allowed_ips'
    assert_not_includes panel['components'].map { it['column'] }, 'name', 'a device\'s: the tunnel is named after its server'
    update = panel['buttons'].find { it['method'] == 'PUT' }
    assert_equal WireguardConfig.vs_member_path(id: tunnel.id), update['url'], 'saved on the tunnel'
    assert_equal 200, scaffold(:put, update['url'], { allowed_ips: [ '192.168.201.1/32' ], lock_version: tunnel.reload.lock_version }).status
    assert_equal [ '192.168.201.1/32' ], tunnel.reload.allowed_ips.map { ApplicationRecord.cidr(it) }

    sign_in(@alice, PASSWORD)
    assert_includes [ 403, 404 ], scaffold(:get, Server.vs_member_path('edit_tunnel', id: home.id)).status
  end

  test 'VPN names: the owner ticks it on a device, which then asks the node for names (download again); not on a server\'s tunnel' do
    sign_in(@alice, PASSWORD)
    assert_includes form_columns(scaffold(:get, "#{DEVICES}/#{@laptop.id}/edit")), 'vpn_dns'
    assert_equal 200, scaffold(:put, "#{DEVICES}/#{@laptop.id}", { vpn_dns: true, lock_version: @laptop.lock_version }).status
    conf = @laptop.reload.wireguard_peers.find_by(node: @hub1).to_conf
    assert_match(/^DNS = 10\.10\.0\.1, vpn$/, conf)

    home = Server.create!(name: 'home-server')
    home.create_wireguard_config!
    sign_in(@admin, PASSWORD)
    assert_not_includes scaffold(:get, Server.vs_member_path('edit_tunnel', id: home.id)).body['_panel_']['components'].map { it['column'] }, 'vpn_dns'
  end

  test 'a server\'s tunnel masquerading: PostUp/PostDown for each node\'s subnet, out of any interface but the tunnel; servers only, admins only' do
    home = Server.create!(name: 'home-server')
    tunnel = home.create_wireguard_config!(allowed_ips: [ '192.168.201.1/32' ])
    peer = tunnel.wireguard_peers.find_by(node: @hub1)
    assert_no_match(/PostUp/, peer.to_conf, 'off by default')

    sign_in(@admin, PASSWORD)
    form = scaffold(:get, Server.vs_member_path('edit_tunnel', id: home.id))
    assert_includes form.body['_panel_']['components'].map { it['column'] }, 'masquerade'
    assert_equal 200, scaffold(:put, WireguardConfig.vs_member_path(id: tunnel.id), { masquerade: true, lock_version: tunnel.lock_version }).status
    conf = peer.reload.to_conf
    assert_includes conf, 'PostUp = sysctl -qw net.ipv4.ip_forward=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; ' \
                          'iptables -t nat -A POSTROUTING -s 10.10.0.0/24 ! -o %i -j MASQUERADE'
    assert_includes conf, 'PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; ' \
                          'iptables -t nat -D POSTROUTING -s 10.10.0.0/24 ! -o %i -j MASQUERADE'
    assert_includes tunnel.reload.wireguard_peers.find_by(node: @hub2).to_conf, '-s 10.20.0.0/24 ! -o %i', 'each node its own subnet'

    assert_not_includes form_columns(scaffold(:get, "#{DEVICES}/#{@laptop.id}/edit")), 'masquerade', 'not on a device'
    assert_not @laptop.update(masquerade: true)
    assert_raises(ActiveRecord::StatementInvalid) { WireguardConfig.transaction(requires_new: true) { WireguardConfig.where(id: @laptop.id).update_all(masquerade: true) } } # (the database's rule too)

    sign_in(@alice, PASSWORD)
    @laptop.reload
    assert_equal 200, scaffold(:put, "#{DEVICES}/#{@laptop.id}", { name: 'laptop', lock_version: @laptop.lock_version }).status
  end

  test 'a server\'s tunnel (behind NAT): downloaded by whoever reaches it through a group of theirs, and site admins; no one else' do
    home = Server.create!(name: 'home-server')
    tunnel = home.create_wireguard_config!(allowed_ips: [ '192.168.201.1/32' ])
    grant = grant_access(group_of(@bob, name: 'VPN: home network'), home).sole
    zip = WireguardConfig.vs_member_path('download_all', id: tunnel.id)

    sign_in(@bob, PASSWORD)
    row = scaffold(:get, '/en/servers').body.dig('_scaffold_', 'items').find { it['id'] == home.id }
    assert row['_actions_']['download_tunnel'], 'on its context menu'
    ready = scaffold(:get, Server.vs_member_path('download_tunnel_ready', id: home.id))
    assert_equal zip, ready.body['url']
    get zip, headers: { 'Accept' => 'text/html' }
    assert_response :success
    assert_equal 'application/zip', response.media_type
    peer = tunnel.wireguard_peers.find_by(node: @hub1)
    get WireguardPeer.vs_member_path('download', id: peer.id), headers: { 'Accept' => 'text/html' }
    assert_response :success
    assert_includes response.body, tunnel.private_key

    sign_in(@alice, PASSWORD) # (reaches web, not home)
    assert_includes [ 403, 404 ], scaffold(:get, Server.vs_member_path('download_tunnel_ready', id: home.id)).status
    get zip, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status
    get WireguardPeer.vs_member_path('download', id: peer.id), headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status

    sign_in(@admin, PASSWORD)
    get zip, headers: { 'Accept' => 'text/html' }
    assert_response :success

    grant.update!(enabled: false) # (no access: no download)
    sign_in(@bob, PASSWORD)
    get zip, headers: { 'Accept' => 'text/html' }
    assert_includes [ 403, 404 ], response.status
  end

  private

  # a list's Download CSV, as rows (its header first)
  def csv(path, params = {})
    get path, params: params
    assert_response :success
    CSV.parse(response.body.dup.force_encoding('UTF-8').delete_prefix("\uFEFF"))
  end

  # the entry on the Audits screen, as the gem renders it (a site admin's)
  def assert_audits_list_shows(audit, text)
    sign_in(@admin, PASSWORD)
    list = scaffold(:get, VueScaffold::Audit.vs_collection_path)
    assert_equal 200, list.status
    row = list.body.dig('_scaffold_', 'items').find { it['id'] == audit.id }
    assert row, 'not listed'
    assert_includes row.to_json, text
  end

  # the row's actions the client shows (true: allowed)
  def row_actions(config)
    row = scaffold(:get, DEVICES).body.dig('_scaffold_', 'items').find { it['id'] == config.id }
    (row || {}).fetch('_actions_', {}).select { |_, allowed| allowed }.keys
  end

  def user(login, admin: false) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: PASSWORD, admin:)

  def form_columns(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_panel_', 'components').map { it['column'] }
  end

  test 'Exit nodes: Peers those set up, Connected those with a handshake in the last 3 minutes, Devices the users\' devices among them' do
    @laptop.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 30.seconds.ago)
    @phone.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 10.minutes.ago) # (gone: not connected)
    @web.create_wireguard_config!.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 1.minute.ago) # (a server behind NAT)
    sign_in(@admin, PASSWORD)
    result = scaffold(:get, '/en/nodes')
    assert_equal 200, result.status, result.body.inspect
    counts = result.body.dig('_scaffold_', 'items').to_h { [ it['name']['value'], [ it['connected']['value'], it['devices_connected']['value'] ] ] }
    assert_equal({ 'hub1' => [ 2, 1 ], 'hub2' => [ 0, 0 ] }, counts, 'Connected: the laptop and the server; Devices: the laptop alone')
    assert_equal({ @hub1.id => 2 }, Node.connected_counts, "the dashboard's Exit nodes count the same")
    row = VueScaffold.config.dashboard.payload(@admin, id: 'exit_nodes').first[:data].find { it.first == 'hub1' }
    assert_equal [ 2, 1 ], row[3, 2], "the dashboard's Connected and Devices"
  end

  def names(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items').map { it['name']['value'] }
  end

  def names_and(result, column)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items').map { it[column]['value'] }
  end

  def owners(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items').map { it['configurable']['value'].to_s }
  end
end
