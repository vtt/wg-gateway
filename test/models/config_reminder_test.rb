require 'test_helper'
require_relative 'node_sync_test' # (its FakeShell)

# Reminding a device's owner to download a tunnel's config again
# (ConfigReminder), when a node's sync sees the tunnel connect.
class ConfigReminderTest < ActiveSupport::TestCase
  include ActionMailer::TestHelper

  setup do
    @dir = Pathname(Dir.mktmpdir('config_reminder'))
    @shell = NodeSyncTest::FakeShell.new
    @hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    @group = group_of(@alice)
    grant_access(@group, @web)
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @peer = @laptop.wireguard_peers.find_by!(node: @hub)
    @handshake = 2.minutes.ago.to_i
  end

  test 'an imported user\'s (none downloaded here): reminded once, on connecting' do
    assert_equal :never, @peer.missing
    assert_emails(1) { connect }
    mail = ActionMailer::Base.deliveries.last
    assert_equal [ 'alice@example.invalid' ], mail.to
    assert_match 'Download your VPN config for laptop again', mail.subject
    assert_match 'not downloaded from this site', mail.text_part.body.to_s
    assert_match %r{https://[^/]+/en/wireguard_configs}, mail.text_part.body.to_s

    assert_no_emails { connect } # (connected again: told already)
  end

  test 'reminded within the minute of connecting, between two stats' do
    sync = NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: @dir, shell: @shell)
    now = Time.current.change(usec: 0)
    @shell.dump = "priv\tpub\t51820\toff\n#{@laptop.public_key}\tpsk\t(none)\t#{@peer.ipv4}/32\t0\t0\t0\t0\n"
    assert_no_emails { perform_enqueued_jobs { sync.run!(now:) } } # (the stats: not connected)
    @shell.dump = "priv\tpub\t51820\toff\n#{@laptop.public_key}\tpsk\t198.51.100.1:4000\t#{@peer.ipv4}/32\t#{(now + 50).to_i}\t1\t2\t0\n"
    assert_emails(1) { perform_enqueued_jobs { sync.run!(now: now + 60) } }
  end

  test 'a current copy: none; access granted since: reminded once, naming the servers' do
    @peer.record_download!(@peer.routes)
    assert_nil @peer.reload.missing
    assert_no_emails { connect }

    grant_access(@group, Server.create!(name: 'db', ipv4: '203.0.113.7'))
    assert_equal [ '203.0.113.7/32' ], @peer.reload.missing
    assert_emails(1) { connect }
    assert_match 'more servers', ActionMailer::Base.deliveries.last.text_part.body.to_s
    assert_match 'db', ActionMailer::Base.deliveries.last.text_part.body.to_s
    assert_no_emails { connect }

    grant_access(@group, Server.create!(name: 'cache', ipv4: '203.0.113.8')) # (another change: another reminder)
    assert_emails(1) { connect }

    @peer.record_download!(@peer.reload.routes) # (downloaded again: current)
    assert_nil @peer.reload.missing
    assert_no_emails { connect }
  end

  test 'access taken away: no reminder (the node blocks it, the device works)' do
    @peer.record_download!(@peer.routes)
    @group.permissions.find_by!(name: VPNPermission::ACCESS, item_id: @web.id).destroy
    assert_nil @peer.reload.missing
    assert_no_emails { connect }
  end

  test 'the node\'s settings changed: reminded' do
    @peer.record_download!(@peer.routes)
    @hub.update!(endpoint: 'vpn.example.org')
    assert_equal :settings, @peer.reload.missing
    assert_emails(1) { connect }
    assert_match 'settings changed', ActionMailer::Base.deliveries.last.text_part.body.to_s
  end

  test 'no reminder without a new handshake, for a server behind NAT, or a user without email' do
    @handshake = nil
    assert_no_emails { connect } # (never connected)

    @handshake = 2.minutes.ago.to_i
    connect
    ActionMailer::Base.deliveries.clear
    @peer.update_columns(reminded_digest: nil)
    assert_no_emails { connect(again: true) } # (the same handshake: not a new connection)

    nas = Server.create!(name: 'nas')
    nas.create_wireguard_config!(allowed_ips: [ '192.168.50.0/24' ])
    nas_peer = nas.wireguard_config.wireguard_peers.find_by!(node: @hub)
    assert_no_emails { connect(nas.wireguard_config, nas_peer) }

    @alice.update_columns(email: '')
    @peer.update_columns(reminded_digest: nil)
    assert_no_emails { connect }
  end

  private

  # a sync recording stats with config's tunnel handshaking now (again: the
  # handshake recorded already)
  def connect(config = @laptop, peer = @peer, again: false)
    @handshake += 130 if @handshake && !again
    @shell.dump = "priv\tpub\t51820\toff\n#{config.public_key}\tpsk\t198.51.100.1:4000\t#{peer.ipv4}/32\t#{@handshake.to_i}\t1\t2\t0\n"
    perform_enqueued_jobs { NodeSync.new(@hub.reload, interface: 'wg-vpn', dir: @dir, shell: @shell).record_stats! }
  end
end
