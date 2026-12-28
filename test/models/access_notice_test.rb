require 'test_helper'

# Users told by email what they reach, once their access settles (AccessNotice).
class AccessNoticeTest < ActiveSupport::TestCase
  include ActionMailer::TestHelper

  setup do
    @now = Time.current.change(usec: 0)
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5', dns_name: 'web')
    @db = Server.create!(name: 'db', ipv4: '203.0.113.6')
    @ops = Team.create!(name: 'ops', servers: [ @web ])
    @data = Team.create!(name: 'data', servers: [ @db ])
    @group = group_of(@alice)
    AccessRoute.create!(team: @ops, group: @group)
  end

  test 'the first check records everyone\'s access silently; a later change is told an hour after it settles' do
    assert_no_emails { run_at(@now) }
    assert_equal [ @web.id ], AccessNotice.find_by!(user: @alice).notified_server_ids

    AccessRoute.create!(team: @data, group: @group)
    assert_no_emails { run_at(@now + 10.minutes) }
    assert_no_emails { run_at(@now + 60.minutes) } # (not yet an hour)
    assert_emails(1) { run_at(@now + 71.minutes) }
    mail = ActionMailer::Base.deliveries.last
    assert_equal [ 'alice@example.invalid' ], mail.to
    assert_match 'You can reach db through the VPN', mail.subject
    body = mail.text_part.body.to_s
    assert_match '- db: 203.0.113.6 [data]', body
    assert_match 'add a device on the Devices screen', body
    assert_no_emails { run_at(@now + 3.hours) } # (once)
  end

  test 'a burst of changes: one email an hour after the last, listing them all; devices told to download again' do
    run_at(@now)
    @alice.wireguard_configs.create!(name: 'laptop')
    nas = Server.create!(name: 'nas', ipv4: '203.0.113.7')
    AccessRoute.create!(team: @data, group: @group)
    run_at(@now + 10.minutes)
    @ops.servers << nas # (another, 40 minutes on: the hour starts again)
    assert_no_emails { run_at(@now + 50.minutes) }
    assert_no_emails { run_at(@now + 100.minutes) }
    assert_emails(1) { run_at(@now + 111.minutes) }
    body = ActionMailer::Base.deliveries.last.text_part.body.to_s
    assert_match '- db: ', body
    assert_match '- nas: ', body
    assert_match 'Download the config for your devices again (laptop)', body
    assert_match 'You can reach 2 more servers', ActionMailer::Base.deliveries.last.subject
  end

  test "a device already downloaded with every server added: no email; with only some of them, or none downloaded: emailed" do
    Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    laptop = @alice.wireguard_configs.create!(name: 'laptop')
    @alice.wireguard_configs.create!(name: 'phone') # (an older copy, or none: told as it connects)
    run_at(@now)

    AccessRoute.create!(team: @data, group: @group)
    laptop.wireguard_peers.each { it.record_download!(it.routes) } # (downloaded at once)
    run_at(@now + 10.minutes)
    assert_no_emails { run_at(@now + 71.minutes) }
    assert_equal [ @db.id, @web.id ].sort, AccessNotice.find_by!(user: @alice).notified_server_ids.sort
    assert_nil AccessNotice.find_by!(user: @alice).notified_at

    nas = Server.create!(name: 'nas', ipv4: '203.0.113.7')
    cache = Server.create!(name: 'cache', ipv4: '203.0.113.8')
    @data.servers << nas
    laptop.wireguard_peers.each { it.record_download!(it.routes) } # (nas in it)
    @data.servers << cache # (not in it)
    run_at(@now + 2.hours)
    assert_emails(1) { run_at(@now + 3.hours) }
    assert_match 'Download the config for your devices again (laptop, phone)', ActionMailer::Base.deliveries.last.text_part.body.to_s
  end

  test 'added and taken away before it\'s sent, or access lost alone: no email; a disabled user none either' do
    run_at(@now)
    route = AccessRoute.create!(team: @data, group: @group)
    run_at(@now + 10.minutes)
    route.destroy!
    assert_no_emails { run_at(@now + 20.minutes) }
    assert_no_emails { run_at(@now + 2.hours) }

    AccessRoute.find_by!(team: @ops).destroy! # (lost alone)
    assert_no_emails { run_at(@now + 3.hours); run_at(@now + 5.hours) }
    assert_empty AccessNotice.find_by!(user: @alice).notified_server_ids

    AccessRoute.create!(team: @ops, group: @group)
    @alice.update!(enabled: false)
    assert_no_emails { run_at(@now + 6.hours); run_at(@now + 8.hours) }
  end

  test 'a user given access after the notices began is told; on the leader node alone, every 10 minutes' do
    run_at(@now)
    bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid')
    group_of(bob).then { AccessRoute.create!(team: @ops, group: it) }
    run_at(@now + 10.minutes)
    assert_emails(1) { run_at(@now + 80.minutes) }
    assert_equal [ 'bob@example.invalid' ], ActionMailer::Base.deliveries.last.to

    assert_equal '*/10 * * * *', AccessNoticeJob::CRON
    assert_not DeviceHousekeeping.leader?(@now), '(no node here: not the leader)'
    assert_no_changes(-> { AccessNotice.maximum(:updated_at) }) { AccessNoticeJob.perform_now(now: @now + 1.day) }
  end

  test 'the wait is a setting on the Configurations screen: made by the first check, then read; 0 sends nothing' do
    run_at(@now)
    setting = VueScaffold::Configuration.find_by!(name: AccessNotice::SETTING)
    assert_equal [ 'integer', '60' ], [ setting.category, setting.value ]
    VueScaffold.trusted_write { setting.update!(value: '15') }
    AccessRoute.create!(team: @data, group: @group)
    run_at(@now + 10.minutes)
    assert_no_emails { run_at(@now + 20.minutes) }
    assert_emails(1) { run_at(@now + 26.minutes) }
    assert_equal '15', VueScaffold::Configuration.find_by!(name: AccessNotice::SETTING).value, 'a value set is kept'

    VueScaffold.trusted_write { setting.reload.update!(value: '0') }
    AccessRoute.find_by!(team: @data).destroy!
    AccessRoute.create!(team: @data, group: @group, starts_at: @now + 1.hour)
    assert_no_emails { run_at(@now + 2.hours); run_at(@now + 5.hours) }
  end

  private

  def run_at(time) = perform_enqueued_jobs { travel_to(time) { AccessNotice.run!(time) } }
end
