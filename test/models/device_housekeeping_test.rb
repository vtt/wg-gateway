require 'test_helper'

# Users' devices kept in order (DeviceHousekeeping): expiry reminders, stale
# devices warned, then disabled; on the cluster's leader node alone.
class DeviceHousekeepingTest < ActiveSupport::TestCase
  include ActionMailer::TestHelper

  setup do
    @hub = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', synced_at: Time.current)
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid')
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @now = Time.current.change(usec: 0)
  end

  test 'expiry: a week before, then the day before, each once; a new date sends new ones' do
    @laptop.update!(expires_at: @now + 10.days)
    assert_no_emails { run_at(@now) }

    assert_emails(1) { run_at(@now + 3.days + 1.hour) } # (6 days 23 hours left)
    mail = ActionMailer::Base.deliveries.last
    assert_equal [ 'alice@example.invalid' ], mail.to
    assert_match 'Your VPN device laptop expires', mail.subject
    assert_match 'ask a site administrator to extend it', mail.text_part.body.to_s
    assert_no_emails { run_at(@now + 4.days) }

    assert_emails(1) { run_at(@now + 9.days + 1.hour) } # (the day before)
    assert_no_emails { run_at(@now + 9.days + 2.hours) }

    @laptop.update!(expires_at: @now + 9.days + 5.hours + 7.days) # (extended)
    assert_emails(1) { run_at(@now + 9.days + 6.hours) }
    assert_no_emails { run_at(@now + 9.days + 20.days) } # (expired: not active, nothing)
  end

  test 'stale: warned once at 90 days idle, with the date it goes; disabled at 180 (audited), its owner told' do
    @laptop.wireguard_peers.update_all(last_handshake_at: @now)
    assert_no_emails { run_at(@now + 89.days) }

    assert_emails(1) { run_at(@now + 91.days) }
    mail = ActionMailer::Base.deliveries.last
    assert_match 'hasn\'t connected for a while', mail.subject
    assert_match "Unless it connects before #{(@now + 180.days).to_date.to_fs(:long)}", mail.text_part.body.to_s
    assert_no_emails { run_at(@now + 100.days) }
    assert @laptop.reload.enabled

    assert_emails(1) { run_at(@now + 181.days) }
    assert_match 'was disabled', ActionMailer::Base.deliveries.last.subject
    @laptop.reload
    assert_not @laptop.enabled
    assert @laptop.stale_disabled_at
    assert VueScaffold::Audit.where(item_type: 'WireguardConfig', item_id: @laptop.id).exists?, 'its disabling in its audit trail'
    assert_no_emails { run_at(@now + 182.days) }
  end

  test 'connecting again resets it: warned afresh only after another 90 days' do
    @laptop.wireguard_peers.update_all(last_handshake_at: @now)
    assert_emails(1) { run_at(@now + 91.days) }
    @laptop.wireguard_peers.update_all(last_handshake_at: @now + 95.days)
    assert_no_emails { run_at(@now + 181.days) }
    assert @laptop.reload.enabled, 'idle 86 days only'
    assert_emails(1) { run_at(@now + 186.days) }
  end

  test 'never connected: idle since it was made; a disabled user\'s devices and a disabled device left alone' do
    @laptop.update_columns(created_at: @now - 200.days)
    phone = @alice.wireguard_configs.create!(name: 'phone', enabled: false)
    phone.update_columns(created_at: @now - 200.days)
    bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid')
    tablet = bob.wireguard_configs.create!(name: 'tablet')
    tablet.update_columns(created_at: @now - 200.days)
    bob.update!(enabled: false)

    assert_emails(1) { run_at(@now) }
    assert_not @laptop.reload.enabled
    assert tablet.reload.enabled
    assert_nil phone.reload.stale_disabled_at
  end

  test 'enabled again (its owner\'s Enable again, an admin\'s edit): idle from then, the marks cleared' do
    @laptop.update_columns(created_at: @now - 200.days)
    run_at(@now)
    assert_not @laptop.reload.enabled
    VueScaffold.trusted_write { @laptop.update!(enabled: true) }
    @laptop.reload
    assert_nil @laptop.stale_disabled_at
    assert_nil @laptop.stale_notified_at
    assert_in_delta Time.current, @laptop.kept_at, 5
    assert_no_emails { run_at(Time.current + 1.day) }
    assert @laptop.reload.enabled
  end

  test 'connections: deleted 90 days after they ended; one left open on a node that stopped syncing closed at its last handshake' do
    peer = @laptop.wireguard_peers.find_by!(node: @hub)
    old = WireguardSession.create!(wireguard_peer: peer, node: @hub, label: 'Alice: laptop', started_at: @now - 100.days, ended_at: @now - 91.days)
    recent = WireguardSession.create!(wireguard_peer: peer, node: @hub, label: 'Alice: laptop', started_at: @now - 10.days, ended_at: @now - 9.days)
    open = WireguardSession.create!(wireguard_peer: peer, node: @hub, label: 'Alice: laptop', started_at: @now - 3.hours, rx_start: 10)
    peer.update_columns(last_handshake_at: @now - 2.hours, rx_bytes: 110)
    run_at(@now)
    assert_not WireguardSession.exists?(old.id)
    assert WireguardSession.exists?(recent.id)
    assert_nil open.reload.ended_at, 'its node syncing: its own to close'

    @hub.update_columns(synced_at: @now - 2.hours)
    run_at(@now)
    assert_equal [ @now - 2.hours, 100 ], [ open.reload.ended_at, open.rx_bytes ]
  end

  test 'usage: an exit node\'s hours kept 400 days' do
    old = NodeUsage.create!(node: @hub, hour: (@now - 401.days).beginning_of_hour, rx_bytes: 1)
    kept = NodeUsage.create!(node: @hub, hour: (@now - 399.days).beginning_of_hour, rx_bytes: 1)
    run_at(@now)
    assert_equal [ kept.id ], NodeUsage.pluck(:id)
    assert_not NodeUsage.exists?(old.id)
  end

  test 'only the leader node: the first enabled node by name syncing; the next one when it stops' do
    @laptop.update_columns(created_at: @now - 200.days)
    hub0 = Node.create!(name: 'hub0', endpoint: 'hub0.example.org', tunnel_ipv4: '10.20.0.0/24', synced_at: @now)
    with_node('hub1') do
      assert_not DeviceHousekeeping.leader?(@now)
      assert_no_emails { perform_enqueued_jobs { DeviceHousekeepingJob.perform_now(now: @now) } }
      assert @laptop.reload.enabled

      hub0.update_columns(synced_at: @now - 2.hours) # (stopped syncing)
      assert DeviceHousekeeping.leader?(@now)
      assert_emails(1) { perform_enqueued_jobs { DeviceHousekeepingJob.perform_now(now: @now) } }
    end
    with_node(nil) { assert_not DeviceHousekeeping.leader?(@now), 'no node: none' }
  end

  private

  def run_at(time) = perform_enqueued_jobs { travel_to(time) { DeviceHousekeeping.run!(time) } }

  def with_node(name)
    old = ENV['VPN_NODE']
    ENV['VPN_NODE'] = name
    yield
  ensure
    ENV['VPN_NODE'] = old
  end
end
