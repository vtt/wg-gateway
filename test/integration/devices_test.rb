require 'test_helper'

# The Devices screen (WireguardConfig), its Tunnels (WireguardPeer) and their download.
class DevicesTest < ScaffoldTestCase
  PASSWORD = 'Secret-pass-123'
  DEVICES = '/en/admin/wireguard_configs'

  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', dns: [ '10.10.0.1' ])
    @hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24')
    @alice = user('alice')
    @bob = user('bob')
    @admin = user('root', admin: true)
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    ServerAccess.create!(server: @web, user: @alice)
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @phone = @bob.wireguard_configs.create!(name: 'phone')
  end

  test 'a user lists their own devices only; an admin every config' do
    sign_in(@alice, PASSWORD)
    assert_equal [ 'laptop' ], names(scaffold(:get, DEVICES))

    sign_in(@admin, PASSWORD)
    assert_equal 4, scaffold(:get, DEVICES).body.dig('_scaffold_', 'pagination', 'total') # (two devices, two nodes' own)
  end

  test 'a user adds a device by its name: theirs, with a tunnel per node' do
    sign_in(@alice, PASSWORD)
    result = scaffold(:post, DEVICES, { name: 'tablet' })
    assert_equal 201, result.status, result.body.inspect
    tablet = @alice.wireguard_configs.find_by!(name: 'tablet')
    assert_equal [ @hub1, @hub2 ].sort_by(&:id), tablet.nodes.sort_by(&:id)
  end

  test 'a user can\'t set what admins set, nor touch another\'s device' do
    sign_in(@alice, PASSWORD)
    scaffold(:put, "#{DEVICES}/#{@laptop.id}", { name: 'laptop', enabled: false, lock_version: @laptop.lock_version })
    assert @laptop.reload.enabled?, 'enabled is the admins\''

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
    result = scaffold(:get, '/en/admin/wireguard_peers', { _nesting_: { parent: 'WireguardConfig', parent_id: @laptop.id, association: 'wireguard_peers' } })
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
    assert_equal "Alice downloaded the WireGuard config of #{tunnel.to_label}", I18n.t("audit.messages.#{audit.message}", **audit.meta.symbolize_keys)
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

  private

  def user(login, admin: false) = VueScaffold::User.create!(login:, name: login.capitalize, email: "#{login}@example.invalid", password: PASSWORD, admin:)

  def names(result)
    assert_equal 200, result.status, result.body.inspect
    result.body.dig('_scaffold_', 'items').map { it['name']['value'] }
  end
end
