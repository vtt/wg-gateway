require 'test_helper'
require 'bson'

# A Pritunl mongodump (made here, a few documents per collection) imported:
# organizations as groups, servers as teams, route addresses as servers in
# every team routing to them, an organization on a server as an access route.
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

    assert_equal %w[Dev Ops], Team.order(:name).pluck(:name)
    assert_not Team.find_by!(name: 'Dev').enabled, 'offline in Pritunl'
    web = Server.find_by!(ipv4: '198.51.100.2')
    assert_equal 'web1.example.org', web.name, 'its longest comment'
    assert_equal 'web1.example.org / web1', web.description
    assert_equal %w[Dev Ops], web.teams.order(:name).pluck(:name), 'one server, in both teams'
    assert_equal '10.0.0.0/16', Server.find_by!(name: '10.0.0.0/16').ipv4.then { "#{it}/#{it.prefix}" }
    assert_equal 3, Server.count, 'neither the client-to-client nor the full-tunnel route'

    jane = VueScaffold::User.find_by!(login: 'jane.doe')
    assert_equal [ 'Jane Doe', 'jane@example.invalid', nil ], [ jane.name, jane.email, jane.password_digest ]
    assert_equal [ 'Pritunl: Dev', 'Pritunl: Ops' ], jane.memberships.joins(:group).where('groups.name LIKE ?', 'Pritunl:%').pluck('groups.name').sort
    assert_equal %w[gw web1.example.org], jane.accessible_servers.order(:name).pluck(:name), 'through Ops (Dev is offline)'

    old = VueScaffold::User.find_by!(login: 'old.timer')
    assert_not old.enabled
    assert_not old.memberships.joins(:group).find_by!(groups: { name: 'Pritunl: Dev' }).enabled
    assert_nil VueScaffold::User.find_by(login: 'nomail')
    assert_nil VueScaffold::User.find_by(login: 'twin')
    assert_nil VueScaffold::User.find_by(login: 'cert'), 'Pritunl\'s own certificates aren\'t users'

    assert_equal 2, AccessRoute.where(grantee_type: 'VueScaffold::Group').count
    assert_equal 'Team: Ops', Team.find_by!(name: 'Ops').group.name
    assert_equal %w[Dev Ops], Team.authorized_query(jane, 'read').pluck(:name).sort, 'her groups read their teams'
    assert_equal [ '10.0.0.0/16', 'gw', 'web1.example.org' ], Server.authorized_query(jane, 'read').pluck(:name).sort, 'and their servers'
    assert_equal 2, AccessRoute.authorized_query(jane, 'read').where(grantee_type: 'VueScaffold::Group').count
    assert_equal 'VPN: Administrators', VueScaffold::Group.find_by!(name: 'Pritunl: Ops').parent.name
  end

  test 'the report lists what wasn\'t imported, and the hosts' do
    out = run_import.string
    assert_match(/user nomail: Pritunl: Ops: no email/, out)
    assert_match(/user twin: twin1@example\.invalid: another user named twin/, out)
    assert_match(/route virtual: Ops: client-to-client network/, out)
    assert_match(%r{route 0\.0\.0\.0/0: Dev: full tunnel}, out)
    assert_match(/host h1 \(online, h1\.example\.org\)/, out)
  end

  test 'run again, it adds nothing; what was there is used, not changed' do
    team = Team.create!(name: 'Ops', description: 'mine')
    jane = VueScaffold::User.create!(login: 'jdoe', name: 'J', email: 'JANE@example.invalid', password: 'Secret-pass-123')
    run_import
    assert_equal 'mine', team.reload.description
    assert_nil VueScaffold::User.find_by(login: 'jane.doe'), 'found by email'
    assert_equal 2, jane.memberships.joins(:group).where('groups.name LIKE ?', 'Pritunl:%').count

    before = counts
    run_import
    assert_equal before, counts
  end

  test 'a login taken by someone else is not merged into them' do
    VueScaffold::User.create!(login: 'old.timer', name: 'Other', email: 'other@example.invalid', password: 'Secret-pass-123')
    out = run_import.string
    assert_match(/user old\.timer: old@example\.invalid: the login is taken/, out)
    assert_empty VueScaffold::User.find_by!(login: 'old.timer').memberships.joins(:group).where('groups.name LIKE ?', 'Pritunl:%')
  end

  test 'a missing dump says so' do
    assert_raises(PritunlImport::DumpMissing) { PritunlImport.new(File.join(@dir, 'nope'), out: StringIO.new).run }
  end

  private

  def counts = [ VueScaffold::Group, VueScaffold::User, VueScaffold::Membership, VueScaffold::Permission, Team, Server, TeamServer, AccessRoute ].map(&:count)

  def run_import = StringIO.new.tap { PritunlImport.new(@dir, apply: true, out: it).run }

  def write(collection, documents)
    File.binwrite(File.join(@dir, "#{collection}.bson"), documents.map { it.to_bson.to_s }.join)
  end

  def client(org, name, email, disabled: false) = { _id: BSON::ObjectId.new, org_id: org, type: 'client', name: name, email: email, disabled: disabled, groups: [] }

  def server(name, status, organizations, routes)
    { _id: BSON::ObjectId.new, name: name, status: status, organizations: organizations, routes: routes, groups: [], dns_servers: [ '8.8.8.8' ] }
  end

  def route(network, comment) = { network: network, comment: comment, nat: true }
end
