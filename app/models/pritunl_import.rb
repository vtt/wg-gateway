# Imports a Pritunl server's data from its mongodump (the folder of .bson
# files mongodump writes for its database), never its keys, certificates,
# PINs or OTP secrets: users set a password (a reset) and add their devices.
#
#   organization         a group, "Pritunl: <name>" (under VPN: Administrators,
#                        whose group admins manage its members), its client
#                        users as members (a disabled user, a disabled membership)
#   user (client)        a user: login its Pritunl name, found again by login,
#                        else by email (one person in two organizations: one
#                        user in two groups). No password: a reset sets one
#   server               a team named after it, enabled while it's online
#   route                a server per distinct address, in the team of every
#                        Pritunl server routing to it (named after the route's
#                        comment; every comment, when they differ, in its
#                        description)
#   organization on a    an access route: the organization's group to the
#   server               team (Pritunl's own rule: an organization attached to
#                        a server reaches every route of it), and the group's
#                        read on the team and below it (its servers and their
#                        routes, as the team's own group holds)
#
# Not imported, and listed in the report: client-to-client ("virtual") and
# full-tunnel (0.0.0.0/0, ::/0) routes, which this app doesn't route; users
# without an email (the app requires one) or whose name another user with a
# different email has too (the login is unique): added by hand. Pritunl's
# hosts aren't exit nodes: the report lists them and the DNS its servers push.
#
# A dry run unless applied: everything is written in one transaction, and
# rolled back, so the report is what applying would do. Run again, it adds
# only what's missing (records are found by name, a server by its address, a
# user by login or email) and changes nothing that exists.
class PritunlImport
  PREFIX = 'Pritunl: '
  class DumpMissing < StandardError; end

  # the report's rows, in this order
  KINDS = %i[groups users memberships teams permissions servers team_servers access_routes routes].freeze

  NOT_ROUTED = { 'virtual' => 'client-to-client network', '0.0.0.0/0' => 'full tunnel', '::/0' => 'full tunnel' }.freeze

  Result = Struct.new(:created, :existing, :skipped, :notes) do
    def count(kind, how) = self[how][kind] += 1
  end

  def initialize(dump, apply: false, out: $stdout)
    @dump = Pathname(dump)
    @apply = apply
    @out = out
    @result = Result.new(Hash.new(0), Hash.new(0), [], [])
  end

  attr_reader :result

  def run
    organizations = documents('organizations').reject { it['type'] == 'pool' }.index_by { it['_id'].to_s }
    clients = documents('users').select { it['type'] == 'client' }
    servers = documents('servers')
    hosts = @dump.join('hosts.bson').exist? ? documents('hosts') : []

    ActiveRecord::Base.transaction(requires_new: true) do
      groups = organizations.transform_values { import_group(it) }
      import_users(clients, groups)
      teams = servers.to_h { [ it['_id'].to_s, import_team(it) ] }
      import_servers(servers, teams)
      import_access_routes(servers, teams, groups)
      raise ActiveRecord::Rollback unless @apply
    end
    note_hosts(hosts, servers)
    report
    result
  end

  private

  # each document of a collection's .bson file, in order
  def documents(collection)
    path = @dump.join("#{collection}.bson")
    raise DumpMissing, "#{path}: not found (DUMP is the folder of the database's .bson files)" unless path.exist?

    require 'bson'
    buffer = BSON::ByteBuffer.new(path.binread)
    [].tap { |all| all << Hash.from_bson(buffer) while buffer.length.positive? }
  end

  def import_group(organization)
    name = "#{PREFIX}#{organization['name']}"
    found = VueScaffold::Group.find_by(name: name)
    return found.tap { result.count(:groups, :existing) } if found

    created(:groups, VueScaffold::Group.new(name: name, parent_id: Team.administrators_group!.id,
                                            description: "Imported from Pritunl: the organization #{organization['name']}'s users"))
  end

  # one user per person (their records in each organization share an email),
  # and a membership per organization
  def import_users(clients, groups)
    without_email, with_email = clients.partition { it['email'].blank? }
    without_email.each { skip(:users, it['name'], "#{organization_name(it, groups)}: no email (the app requires one)") }

    people = with_email.group_by { it['email'].downcase }
    clashing = people.group_by { |_, records| records.first['name'].downcase }.select { |_, same_name| same_name.size > 1 }
    clashing.each do |name, same_name|
      same_name.each { |email, _| skip(:users, name, "#{email}: another user named #{name} has a different email (the login is unique)") }
      same_name.each { |email, _| people.delete(email) }
    end

    people.each do |email, records|
      # (named differently in two organizations: the first.last one)
      records = records.sort_by { |record| [ -record['name'].count('._-'), -record['name'].length ] }
      user = find_or_create_user(records, email) or next
      records.each do |record|
        group = groups[record['org_id'].to_s] or next
        next result.count(:memberships, :existing) if VueScaffold::Membership.exists?(group: group, user: user)

        created(:memberships, VueScaffold::Membership.new(group: group, user: user, enabled: !record['disabled']))
      end
      record_names = records.map { it['name'] }.uniq
      note("#{email}: named #{record_names.join(', ')} in Pritunl; imported as #{user.login}") if record_names.size > 1
    end
    clients.flat_map { |record| Array(record['groups']).map { [ it, record['name'] ] } }.group_by(&:first).each do |name, members|
      note("Pritunl user group #{name} (#{members.map(&:last).uniq.join(', ')}): not imported")
    end
  end

  def find_or_create_user(records, email)
    login = records.first['name'].downcase
    by_login = VueScaffold::User.find_by(login: login)
    if by_login
      return by_login.tap { result.count(:users, :existing) } if by_login.email.casecmp?(email)

      return skip(:users, login, "#{email}: the login is taken by a user with another email")
    end

    by_email = VueScaffold::User.where('lower(email) = ?', email).to_a
    return skip(:users, login, "#{email}: #{by_email.size} users have this email") if by_email.size > 1
    return by_email.first.tap { result.count(:users, :existing) } if by_email.one?

    created(:users, VueScaffold::User.new(login: login, name: display_name(records.first['name']), email: email,
                                          enabled: records.any? { !it['disabled'] }))
  end

  # first.last → First Last; any other name as it is
  def display_name(name) = name.match?(/\A[[:alpha:]]+([._-][[:alpha:]]+)+\z/) ? name.split(/[._-]/).map(&:capitalize).join(' ') : name

  def import_team(server)
    found = Team.find_by(name: server['name'])
    return found.tap { result.count(:teams, :existing) } if found

    created(:teams, Team.new(name: server['name'], enabled: server['status'] == 'online', description: 'Imported from Pritunl'))
  end

  # a server per distinct address, in the team of each Pritunl server
  # routing to it
  def import_servers(servers, teams)
    routes = servers.flat_map { |server| server['routes'].map { [ it['network'], server, it['comment'].presence ] } }
    routes.group_by(&:first).each do |network, uses|
      reason = NOT_ROUTED[network]
      address = !reason && parse(network)
      unless address
        uses.each { |_, server, _| skip(:routes, network, "#{server['name']}: #{reason || 'not an address'}, not imported") }
        next
      end

      record = import_server(address, uses.filter_map(&:last).uniq) or next
      uses.map { teams[it[1]['_id'].to_s] }.compact.uniq.each do |team|
        next result.count(:team_servers, :existing) if TeamServer.exists?(team: team, server: record)

        created(:team_servers, TeamServer.new(team: team, server: record))
      end
    end
  end

  def import_server(address, comments)
    column = address.ipv4? ? :ipv4 : :ipv6
    value = address.prefix == (address.ipv4? ? 32 : 128) ? address.to_s : "#{address}/#{address.prefix}"
    found = Server.find_by(column => value)
    return found.tap { result.count(:servers, :existing) } if found

    name = comments.max_by(&:length) || value
    name = "#{name} (#{value})" if Server.exists?(name: name)
    created(:servers, Server.new(name: name, column => value, description: (comments.join(' / ') if comments.size > 1)))
  end

  def parse(network)
    IPAddr.new(network)
  rescue IPAddr::Error
    nil
  end

  def import_access_routes(servers, teams, groups)
    servers.each do |server|
      team = teams[server['_id'].to_s] or next
      note("#{server['name']}: no organization attached, so no access route") if server['organizations'].empty?
      note("#{server['name']}: Pritunl server groups #{server['groups'].join(', ')} not imported") if server['groups'].present?
      server['organizations'].each do |id|
        group = groups[id.to_s] or next
        import_permission(group, team)
        next result.count(:access_routes, :existing) if AccessRoute.exists?(target: team, grantee: group)

        created(:access_routes, AccessRoute.new(target: team, grantee: group, enabled: true))
      end
    end
  end

  # read on the team, itself and below it (its servers and their access
  # routes), as its own "Team: <name>" group holds: the members see what
  # they reach
  def import_permission(group, team)
    attributes = { name: 'read', item_type: 'Team', item_id: team.id }
    return result.count(:permissions, :existing) if group.permissions.exists?(attributes)

    created(:permissions, group.permissions.build(attributes.merge(permissible_self: true, permissible_descendants: true,
                                                                   description: 'Imported from Pritunl: the team its organization was on')))
  end

  def note_hosts(hosts, servers)
    hosts.each do |host|
      note("host #{host['name']} (#{host['status']}, #{host['public_address'].presence || 'no address'}): not an exit node; " \
           "its local networks: #{Array(host['local_networks']).join(', ')}")
    end
    dns = servers.flat_map { Array(it['dns_servers']) }.uniq
    note("DNS the Pritunl servers push: #{dns.join(', ')} (set each exit node's own)") if dns.any?
  end

  def organization_name(record, groups) = groups[record['org_id'].to_s]&.name || 'no organization'

  # saved, or listed with its errors (the rest goes on)
  def created(kind, record)
    if record.save
      result.count(kind, :created)
      record
    else
      skip(kind, record.try(:to_label) || record.try(:name), record.errors.full_messages.to_sentence)
    end
  end

  def skip(kind, what, why)
    result.skipped << [ kind, what, why ]
    nil
  end

  def note(text) = result.notes << text

  def report
    @out.puts @apply ? 'Pritunl import: applied' : 'Pritunl import: dry run, nothing written (APPLY=1 writes it)'
    kinds = (KINDS & (result.created.keys + result.existing.keys + result.skipped.map(&:first)))
    kinds.each do |kind|
      skipped = result.skipped.count { it.first == kind }
      @out.puts format('  %-14s %4d %s, %4d existing, %4d skipped', kind, result.created[kind], @apply ? 'created' : 'to create', result.existing[kind], skipped)
    end
    if result.skipped.any?
      @out.puts "\nNot imported:"
      result.skipped.each { |kind, what, why| @out.puts "  #{kind.to_s.singularize} #{what}: #{why}" }
    end
    return if result.notes.empty?

    @out.puts "\nNotes:"
    result.notes.each { @out.puts "  #{it}" }
  end
end
