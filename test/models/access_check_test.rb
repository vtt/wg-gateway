require 'test_helper'

# Whether a user reaches a server, and if not why (AccessCheck): the grant,
# the server's routing, each device's copy, the exit nodes.
class AccessCheckTest < ActiveSupport::TestCase
  setup do
    @hub1 = Node.create!(name: 'hub1', endpoint: 'hub1.example.org', tunnel_ipv4: '10.10.0.0/24', synced_at: Time.current)
    @hub2 = Node.create!(name: 'hub2', endpoint: 'hub2.example.org', tunnel_ipv4: '10.20.0.0/24', synced_at: Time.current)
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid')
    @team = Team.create!(name: 'web')
    @web = Server.create!(name: 'web', ipv4: '203.0.113.5', dns_name: 'web', teams: [ @team ])
    @group = group_of(@alice, name: 'web-users')
    @route = AccessRoute.create!(team: @team, group: @group)
    @laptop = @alice.wireguard_configs.create!(name: 'laptop')
  end

  test 'granted, routed, the device downloaded since: reached, every step passed but the VPN name note' do
    @laptop.wireguard_peers.each { it.record_download!(it.routes) }
    @laptop.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 2.minutes.ago)
    check = AccessCheck.new(user: @alice, server: @web)
    assert check.reached?
    assert_equal [ 'laptop' ], check.ready_devices
    assert_includes texts(check, :ok), 'Granted through web (group web-users)'
    assert_includes texts(check, :ok), 'Device laptop: its config routes to web (last connected 2 minutes ago)'
    assert_includes texts(check, :info), "Device laptop doesn't look names up through the VPN: use web's address, not web.#{zone}"
    assert_empty texts(check, :fail) + texts(check, :warn)
    assert_equal 'Alice reaches web (from laptop)', ChecksAccess.verdict(check)
  end

  test 'granted, but the copy predates the grant, or is from before downloads were recorded' do
    check = AccessCheck.new(user: @alice, server: @web)
    assert_includes texts(check, :fail), 'Device laptop: no config downloaded from here (never connected)'
    assert_equal 'Alice is granted web, but no device of theirs is ready', ChecksAccess.verdict(check)

    @laptop.wireguard_peers.each { it.record_download!([]) } # (downloaded before the grant)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :fail), 'Device laptop: its config lacks the route to web, or is out of date (never connected)'
    @laptop.wireguard_peers.find_by!(node: @hub1).record_download!(@laptop.wireguard_peers.find_by!(node: @hub1).routes)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :warn), 'Device laptop: its config for hub2 lacks the route to web, or is out of date (never connected)'
  end

  test 'no route: the groups that reach its teams named; a blocked route says what stops it' do
    bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid')
    check = AccessCheck.new(user: bob, server: @web)
    assert_not check.reached?
    step = check.steps.find { it[1].start_with?('No group of theirs') }
    assert_equal [ :fail, "No group of theirs has an access route to web (web's team)" ], step.first(2)
    assert_includes step[2], 'web-users (to web)'
    assert_includes texts(check, :fail), 'Bob has no devices'
    assert_equal "Bob can't reach web", ChecksAccess.verdict(check)

    @route.update!(expires_at: 1.hour.ago, starts_at: 2.hours.ago)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :fail), 'Through web (group web-users): the access route expired about 1 hour ago'
    @route.update!(expires_at: nil, starts_at: nil, enabled: false)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :fail), 'Through web (group web-users): the access route is disabled'
    @route.update!(enabled: true)
    @group.memberships.update_all(enabled: false)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :fail), 'Through web (group web-users): their membership of web-users is disabled'
  end

  test 'the user, the server, its team; a device disabled or expired; an exit node not syncing' do
    @web.update!(enabled: false)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :fail), 'web is disabled'
    @web.update!(enabled: true)
    @web.team_servers.destroy_all
    assert_includes texts(AccessCheck.new(user: @alice, server: @web.reload), :fail), 'web is in no team: nobody reaches it'

    @alice.update!(enabled: false)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :fail), 'Alice is disabled'

    @laptop.update_columns(enabled: false)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web, device: @laptop.reload), :fail), 'Device laptop is disabled'
    @laptop.update_columns(enabled: true, expires_at: 2.days.ago)
    assert_includes texts(AccessCheck.new(user: @alice, server: @web, device: @laptop.reload), :fail), 'Device laptop expired 2 days ago'

    @hub2.update_columns(sync_error: 'wg: failed')
    assert_includes texts(AccessCheck.new(user: @alice, server: @web), :warn), 'hub2: exit node not syncing (wg: failed)'
  end

  test 'behind NAT, or reached through a server behind NAT: its tunnel down on a node, or everywhere; its Monitor failing' do
    home = Server.create!(name: 'home', teams: [ @team ])
    tunnel = home.create_wireguard_config!(allowed_ips: [ '192.168.203.0/24' ])
    dev = Server.create!(name: 'dev', ipv4: '192.168.203.10', via_server: home, teams: [ @team ], monitor: 'ping')
    assert_includes texts(AccessCheck.new(user: @alice, server: home.reload), :fail), 'Behind NAT: its tunnel is down on every exit node'
    tunnel.wireguard_peers.find_by!(node: @hub1).update_columns(last_handshake_at: 1.minute.ago)
    assert_includes texts(AccessCheck.new(user: @alice, server: dev.reload), :warn), "Reached through home's tunnel is down on hub2: a device connected there doesn't reach it"
    tunnel.wireguard_peers.update_all(last_handshake_at: 1.minute.ago)
    assert_includes texts(AccessCheck.new(user: @alice, server: dev.reload), :ok), "Reached through home's tunnel is up"
    assert_includes texts(AccessCheck.new(user: @alice, server: dev.reload), :ok), 'Answering its Monitor (ping)'

    VueScaffold::Alert.create!(key: "server_unreachable:#{dev.id}:hub2", kind: 'server_unreachable', node: 'hub2', level: 'critical', message: 'down', opened_at: Time.current, raised_at: Time.current)
    assert_includes texts(AccessCheck.new(user: @alice, server: dev.reload), :warn), 'Not answering its Monitor from hub2'

    home.update!(enabled: false)
    assert_includes texts(AccessCheck.new(user: @alice, server: dev.reload), :fail), 'Reached through home, which is disabled'
  end

  private

  def texts(check, state) = check.steps.select { it.first == state }.map { it[1] }
  def zone = Rails.application.config.x.vpn.dns_zone
end
