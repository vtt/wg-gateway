require 'test_helper'
require 'bson'

# A Pritunl mongodump (made here, a few documents per collection) imported:
# servers as security groups ("VPN: <server>"), the users of the
# organizations on it as its members; route addresses as servers, granted to
# the group of every server routing to them (access: VPNPermission).
class PritunlImportTest < ActiveSupport::TestCase
  setup do
    @dir = Dir.mktmpdir
    ops, dev, pool = Array.new(3) { BSON::ObjectId.new }
    write('organizations', [ { _id: ops, name: 'Ops', type: 'default' }, { _id: dev, name: 'Dev', type: 'default' }, { _id: pool, name: nil, type: 'pool' } ])
    write('users', [
      client(ops, 'jane.doe', 'Jane@example.invalid'),
      client(dev, 'jane', 'jane@example.invalid'),                     # the same person, named differently
      client(dev, 'old.timer', 'old@example.invalid', disabled: true),
      client(ops, 'nomail', nil),
      client(ops, 'twin', 'twin1@example.invalid'),
      client(dev, 'twin', 'twin2@example.invalid'),                    # a login two emails want
      { _id: BSON::ObjectId.new, org_id: ops, type: 'server', name: 'cert', email: nil, disabled: false, groups: [] }
    ])
    write('servers', [
      server('Ops', 'online', [ ops ], [ route('198.51.100.1/32', 'gw'), route('198.51.100.2/32', 'web1.example.org'), route('virtual', nil) ]),
      server('Dev', 'offline', [ dev ], [ route('198.51.100.2/32', 'web1'), route('10.0.0.0/16', nil), route('0.0.0.0/0', nil) ])
    ])
    write('administrators', [
      admin('jane', super_user: true),      # jane.doe, by first name
      admin('jdoe', super_user: true),      # j + doe: jane.doe too
      admin('ghost', super_user: true),     # nobody
      admin('timer', super_user: true, disabled: true),
      admin('helper', super_user: false)
    ])
    write('hosts', [ { _id: BSON::ObjectId.new, name: 'h1', status: 'online', public_address: 'h1.example.org', local_networks: [ '10.0.0.0/16' ] } ])
  end

  teardown { FileUtils.remove_entry(@dir) }

  test 'a dry run writes nothing, and reports what applying would do' do
    out = StringIO.new
    before = counts
    PritunlImport.new(@dir, out: out).run
    assert_equal before, counts
    assert_match(/dry run/, out.string)
    assert_match(/servers\s+3 to create/, out.string)
  end

  test 'organizations, users, servers and routes come across; Pritunl\'s access with them' do
    run_import

    assert_equal [ 'VPN: Dev', 'VPN: Ops' ], VueScaffold::Group.where('name LIKE ?', 'VPN:%').where.not(name: VPNGroup::ADMINISTRATORS).order(:name).pluck(:name)
    assert_not VueScaffold::Group.find_by!(name: 'VPN: Dev').enabled, 'offline in Pritunl'
    web = Server.find_by!(ipv4: '198.51.100.2')
    assert_equal 'web1.example.org', web.name, 'its longest comment'
    assert_equal 'web1.example.org / web1', web.description
    assert_equal [ 'VPN: Dev', 'VPN: Ops' ], VueScaffold::Group.where(id: web.access_grants.select(:group_id)).order(:name).pluck(:name), 'one server, granted to both'
    assert_equal '10.0.0.0/16', Server.find_by!(name: '10.0.0.0/16').ipv4.then { "#{it}/#{it.prefix}" }
    assert_equal 3, Server.count, 'neither the client-to-client nor the full-tunnel route'

    jane = VueScaffold::User.find_by!(login: 'jane.doe')
    assert_equal [ 'Jane Doe', 'jane@example.invalid', nil ], [ jane.name, jane.email, jane.password_digest ]
    assert_equal [ 'VPN: Dev', 'VPN: Ops' ], jane.memberships.joins(:group).where('groups.name LIKE ?', 'VPN:%').pluck('groups.name').sort
    assert_equal %w[gw web1.example.org], jane.accessible_servers.order(:name).pluck(:name), 'through Ops (Dev is offline)'

    old = VueScaffold::User.find_by!(login: 'old.timer')
    assert_not old.enabled
    assert_not old.memberships.joins(:group).find_by!(groups: { name: 'VPN: Dev' }).enabled
    nomail = VueScaffold::User.find_by!(login: 'nomail')
    assert_equal 'nomail@no-email.invalid', nomail.email
    assert_empty nomail.memberships.joins(:group).where('groups.name LIKE ?', 'VPN:%'), 'in no group'
    assert_nil VueScaffold::User.find_by(login: 'twin')
    assert_nil VueScaffold::User.find_by(login: 'cert'), 'Pritunl\'s own certificates aren\'t users'

    assert_equal 4, VueScaffold::Permission.access_grants.count, 'gw and web1 for Ops, web1 and 10.0.0.0/16 for Dev'
    assert jane.admin?, 'a Pritunl super user: a site admin (reads every server, reaches only her groups\')'
    ops = VueScaffold::Group.find_by!(name: 'VPN: Ops')
    assert_equal 'VPN: Administrators', ops.parent.name
    assert_equal %w[access access dashboard], ops.permissions.pluck(:name).sort, 'Home too'
    assert jane.site_permission?('dashboard')
    assert_equal 'Reaches the servers granted to it', ops.description
    assert_empty VueScaffold::Group.where('name LIKE ? OR description LIKE ?', '%Pritunl%', '%Pritunl%')
    assert_empty VueScaffold::Permission.where('description LIKE ?', '%Pritunl%')
  end

  test 'the report lists what wasn\'t imported, and the hosts' do
    out = run_import.string
    assert_match(/nomail \(Ops\): no email in Pritunl; imported as nomail@no-email\.invalid, in no group/, out)
    assert_match(/site_admin ghost: Pritunl super user: no user matches/, out)
    assert_match(/user twin: twin1@example\.invalid: another user named twin/, out)
    assert_match(/route virtual: Ops: client-to-client network/, out)
    assert_match(%r{route 0\.0\.0\.0/0: Dev: full tunnel}, out)
    assert_match(/host h1 \(online, h1\.example\.org\)/, out)
  end

  test 'run again, it adds nothing; what was there is used, not changed' do
    group = VueScaffold::Group.create!(name: 'VPN: Ops', description: 'mine')
    jane = VueScaffold::User.create!(login: 'jdoe', name: 'J', email: 'JANE@example.invalid', password: 'Secret-pass-123')
    run_import
    assert_equal 'mine', group.reload.description
    assert_nil VueScaffold::User.find_by(login: 'jane.doe'), 'found by email'
    assert_equal 2, jane.memberships.joins(:group).where('groups.name LIKE ?', 'VPN:%').count

    before = counts
    run_import
    assert_equal before, counts
  end

  test 'an organization on two servers: its users in both servers\' groups; a group made by hand first is used' do
    VueScaffold::Group.create!(name: 'VPN: Ops', parent: VPNGroup.administrators!)
    servers = File.binread(File.join(@dir, 'servers.bson'))
    ops_id = Hash.from_bson(BSON::ByteBuffer.new(servers))['organizations'].first
    File.binwrite(File.join(@dir, 'servers.bson'), servers + server('Shared', 'online', [ ops_id ], [ route('198.51.100.9/32', 'shared') ]).to_bson.to_s)
    run_import
    assert_equal 1, VueScaffold::Group.where(name: 'VPN: Ops').count
    jane = VueScaffold::User.find_by!(login: 'jane.doe')
    assert_equal [ 'VPN: Dev', 'VPN: Ops', 'VPN: Shared' ], jane.memberships.joins(:group).where('groups.name LIKE ?', 'VPN:%').pluck('groups.name').sort
  end

  test 'a login taken by someone else is not merged into them' do
    VueScaffold::User.create!(login: 'old.timer', name: 'Other', email: 'other@example.invalid', password: 'Secret-pass-123')
    out = run_import.string
    assert_match(/user old\.timer: old@example\.invalid: the login is taken/, out)
    assert_empty VueScaffold::User.find_by!(login: 'old.timer').memberships.joins(:group).where('groups.name LIKE ?', 'VPN:%')
  end

  test 'a server named Administrators gets no group: it would be VPN: Administrators' do
    File.binwrite(File.join(@dir, 'servers.bson'), File.binread(File.join(@dir, 'servers.bson')) + server('Administrators', 'online', [ BSON::ObjectId.new ], [ route('198.51.100.7/32', 'adm') ]).to_bson.to_s)
    out = run_import.string
    assert_match(/Administrators: its group would be VPN: Administrators/, out)
    assert_empty VueScaffold::Group.find_by!(name: VPNGroup::ADMINISTRATORS).permissions.where.not(item_id: nil), 'no access on one server'
  end

  test 'a missing dump says so' do
    assert_raises(PritunlImport::DumpMissing) { PritunlImport.new(File.join(@dir, 'nope'), out: StringIO.new).run }
  end

  private

  def counts = [ VueScaffold::Group, VueScaffold::User, VueScaffold::Membership, VueScaffold::Permission, Server ].map(&:count)

  def run_import = StringIO.new.tap { PritunlImport.new(@dir, apply: true, out: it).run }

  test 'Pritunl\'s enabled super users: the one user each matches made a site admin; none other' do
    out = run_import.string
    assert VueScaffold::User.find_by!(login: 'jane.doe').admin?, 'jane and jdoe both match her'
    assert_not VueScaffold::User.find_by!(login: 'old.timer').admin?, 'a disabled super user'
    assert_equal [ 'jane.doe' ], VueScaffold::User.where(admin: true).pluck(:login)
    assert_match(/Pritunl super user jane: jane\.doe made a site admin/, out)

    VueScaffold::User.create!(login: 'root', name: 'Root', email: 'root@example.invalid', password: 'Secret-pass-123', admin: true) # (the last site admin stays one)
    VueScaffold::User.create!(login: 'jane.roe', name: 'Jane Roe', email: 'roe@example.invalid', password: 'Secret-pass-123')
    VueScaffold::User.find_by!(login: 'jane.doe').update!(admin: false)
    out = run_import.string
    assert_match(/site_admin jane: Pritunl super user: matches jane\.doe, jane\.roe/, out)
    assert_not VueScaffold::User.find_by!(login: 'jane.roe').admin?, 'two match: neither made one by it'
  end

  def admin(username, super_user:, disabled: false) = { _id: BSON::ObjectId.new, username:, super_user:, disabled:, password: 'x' }

  def write(collection, documents)
    File.binwrite(File.join(@dir, "#{collection}.bson"), documents.map { it.to_bson.to_s }.join)
  end

  def client(org, name, email, disabled: false) = { _id: BSON::ObjectId.new, org_id: org, type: 'client', name: name, email: email, disabled: disabled, groups: [] }

  def server(name, status, organizations, routes)
    { _id: BSON::ObjectId.new, name: name, status: status, organizations: organizations, routes: routes, groups: [], dns_servers: [ '8.8.8.8' ] }
  end

  def route(network, comment) = { network: network, comment: comment, nat: true }
end
