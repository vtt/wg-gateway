require 'test_helper'

# The monthly access review emailed to the site admin (AccessReview): the
# access assigned and no longer used.
class AccessReviewTest < ActiveSupport::TestCase
  include ActionMailer::TestHelper

  setup do
    @now = Time.current.change(usec: 0)
    @long_ago = @now - 1.year
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid')
    @bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5')
    @db = Server.create!(name: 'db', ipv4: '203.0.113.6')
    @ops_group = group_of(@alice, @bob, name: 'Ops people')
    @data_group = group_of(@bob, name: 'Data people')
    @ops_grant = grant_access(@ops_group, @web).sole
    @data_grant = grant_access(@data_group, @db).sole
    long_given
  end

  test 'idle users (never, or not for the days) with the groups they reach through; groups none of whose users connected' do
    connected(@alice, 3.days)
    connected(@bob, 90.days)
    review = AccessReview.new(@now)
    assert_equal 60, review.days
    assert_equal [ [ 'Bob', 'Data people, Ops people', 1 ] ], review.idle_users.map { [ it.user.name, it.groups.join(', '), it.devices ] }
    assert_equal (@now - 90.days).to_i, review.idle_users.first.last_connected.to_i
    assert_equal [ 'Data people' ], review.unused_groups.map { it.group.name }, 'Alice used ops'

    carol = VueScaffold::User.create!(login: 'carol', name: 'Carol', email: 'carol@example.invalid')
    VueScaffold::Membership.where(id: VueScaffold::Membership.create!(group: @ops_group, user: carol).id).update_all(created_at: @long_ago)
    assert_equal %w[Carol Bob], AccessReview.new(@now).idle_users.map { it.user.name }, 'never connected first'
  end

  test 'access given within the days is not judged yet: a membership or an access grant made since' do
    review = AccessReview.new(@now)
    assert_equal %w[Alice Bob], review.idle_users.map { it.user.name }
    assert_equal 2, review.unused_groups.size

    VueScaffold::Permission.where(id: @data_grant.id).update_all(created_at: @now - 10.days)
    VueScaffold::Membership.where(group: @ops_group, user: @alice).update_all(created_at: @now - 10.days)
    review = AccessReview.new(@now)
    assert_equal %w[Bob], review.idle_users.map { it.user.name }, 'Bob has had ops for long'
    assert_equal [ 'Ops people' ], review.unused_groups.map { it.group.name }
  end

  test 'enabled servers nobody can reach (granted to no group, or to one without an enabled member)' do
    lone = Server.create!(name: 'lone', ipv4: '203.0.113.7')
    Server.create!(name: 'off', ipv4: '203.0.113.8', enabled: false)
    lost = Server.create!(name: 'lost', ipv4: '203.0.113.9')
    grant_access(group_of(name: 'empty'), lost)
    assert_equal [ lone, lost ], AccessReview.new(@now).unreached_servers
  end

  test 'emailed to site_email on the leader node; none without one, or with 0 days; the mail lists each part' do
    connected(@alice, 3.days)
    Server.create!(name: 'lone', ipv4: '203.0.113.7')
    assert_no_emails { perform_enqueued_jobs { AccessReview.run!(@now) } }

    site_email('admin@example.invalid')
    assert_emails(1) { perform_enqueued_jobs { AccessReview.run!(@now) } }
    mail = ActionMailer::Base.deliveries.last
    assert_equal [ 'admin@example.invalid' ], mail.to
    assert_equal '[VPN] Access review: 1 idle user, 1 unused group', mail.subject.sub(/\[[^\]]+\]/, '[VPN]')
    text = mail.text_part.body.to_s
    assert_match '- Bob (bob@example.invalid): last connected never, no devices; through Data people, Ops people', text
    assert_match '- Data people: 1 user, last connected never', text
    assert_match(/SERVERS NOBODY CAN REACH \(1\)\n.*\n\n- lone\n/, text)
    assert_match 'Ops people', mail.html_part.body.to_s

    VueScaffold.trusted_write { VueScaffold::Configuration.find_by!(name: AccessReview::SETTING).update!(value: '0') }
    assert_no_emails { perform_enqueued_jobs { AccessReview.run!(@now) } }

    assert_equal '0 7 1 * *', AccessReviewJob::CRON
    assert_no_emails { perform_enqueued_jobs { AccessReviewJob.perform_now(now: @now) } } # (no node here: not the leader)
  end

  private

  # everyone's access given long ago (judged)
  def long_given
    VueScaffold::Membership.where(group: [ @ops_group, @data_group ]).update_all(created_at: @long_ago)
    VueScaffold::Permission.where(id: [ @ops_grant.id, @data_grant.id ]).update_all(created_at: @long_ago)
  end

  def connected(user, ago)
    node = Node.first || Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24')
    config = user.wireguard_configs.create!(name: 'laptop')
    config.wireguard_peers.find_by!(node:).update_columns(last_handshake_at: @now - ago)
  end

  def site_email(address)
    VueScaffold.trusted_write do
      VueScaffold::Configuration.find_or_initialize_by(name: 'site_email').tap { it.value = address }.save!
    end
  end
end
