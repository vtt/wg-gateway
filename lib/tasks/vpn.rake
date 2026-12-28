namespace :vpn do
  desc "Print the sudo rules this exit node's sync needs (sudo-rs: exact commands, no wildcards). USER=deploy by default"
  task sudoers: :environment do
    node = Node.local or abort "This instance runs on no node: set VPN_NODE (or replication's node name) to the key its node runs as, or to a node's name not yet claimed"
    user = ENV.fetch('USER', 'deploy')
    commands = NodeSync.new(node).privileged_commands.map do |command|
      next command.join(' ') if command.first.start_with?('/') # (the route helper: installed there, root-owned)

      path = ENV['PATH'].split(':').map { File.join(it, command.first) }.find { File.executable?(it) } ||
             %w[/usr/sbin /usr/bin /sbin /bin].map { File.join(it, command.first) }.find { File.executable?(it) } or
             abort "#{command.first}: not installed"
      [ path, *command.drop(1) ].join(' ')
    end
    puts "# /etc/sudoers.d/vpn: node #{node.name}, for NodeSyncJob (check with visudo -cf)"
    puts '# Made from the node\'s subnets, MTU and the app\'s paths: run again after changing them.'
    commands.each { puts "#{user} ALL=(root) NOPASSWD: #{it}" }
    unless File.executable?(NodeSync::ROUTE_HELPER)
      warn "#{NodeSync::ROUTE_HELPER}: not installed: sudo install -o root -g root -m 0755 lib/sbin/vpn-routes #{NodeSync::ROUTE_HELPER}"
    end
  end

  desc "The monthly access review (AccessReview) as it would be emailed now, printed; SEND=1 emails it to site_email now"
  task access_review: :environment do
    if ENV['SEND'] == '1'
      abort 'No site_email setting: set it on the Configurations screen' unless VueScaffold.site_admin_email
      AccessMailer.review.deliver_now
      puts 'Sent to the site_email setting'
    else
      mail = AccessMailer.review(Time.current, to: VueScaffold.site_admin_email || '(no site_email setting: not sent)')
      puts "To: #{mail[:to]}", "Subject: #{mail.subject}", '', mail.text_part.body.decoded
    end
  end

  # (one-off, for the release that took teams away: idempotent, and nothing
  # once the old tables are dropped. Run by the deploy on the first node
  # before Puma restarts, so the new release finds the grants in place)
  desc 'Copy the old team access (access routes, team servers) into access grants on each server (VPNPermission); the team permissions, menus and help pages removed'
  task access_grants_from_teams: :environment do
    connection = ActiveRecord::Base.connection
    next puts('No team tables: nothing to copy') unless connection.table_exists?(:team_servers) && connection.table_exists?(:access_routes)

    pairs = connection.select_rows(<<~SQL)
      SELECT DISTINCT r.group_id, ts.server_id, bool_or(r.enabled AND t.enabled) OVER (PARTITION BY r.group_id, ts.server_id)
      FROM access_routes r JOIN teams t ON t.id = r.team_id JOIN team_servers ts ON ts.team_id = r.team_id
    SQL
    names = Server.unscoped.pluck(:id, :name).to_h
    made = 0
    VueScaffold.trusted_write do
      ActiveRecord::Base.transaction do
        pairs.each do |group_id, server_id, enabled|
          next unless names.key?(server_id)
          next if VueScaffold::Permission.unscoped.exists?(group_id:, name: VPNPermission::ACCESS, item_type: 'Server', item_id: server_id)

          VueScaffold::Permission.create!(group_id:, name: VPNPermission::ACCESS, item_type: 'Server', item_id: server_id, permissible_self: true,
                                          enabled: ActiveModel::Type::Boolean.new.cast(enabled), description: "Reaches #{names[server_id]}")
          made += 1
        end
        gone = VueScaffold::Permission.unscoped.where(item_type: %w[Team TeamServer AccessRoute]).destroy_all.size
        VPNGroup.administrators!
        # (the Teams and Access routes menus and help pages: the gem's syncs add and update, never remove)
        menus = VueScaffold::Menu.unscoped.where(link: %w[Team TeamServer AccessRoute]).destroy_all.size
        helps = VueScaffold::Help.unscoped.where(name: %w[vpn.teams vpn.access_routes]).destroy_all.size
        puts "Access grants: #{made} made (#{pairs.size} group and server pairs); team permissions removed: #{gone}; menus: #{menus}, help pages: #{helps}"
      end
    end
  end

  namespace :import do
    desc 'Import a Pritunl mongodump (PritunlImport): DUMP=its folder of .bson files (tmp/pritunl by default); a dry run unless APPLY=1'
    task pritunl: :environment do
      PritunlImport.new(ENV.fetch('DUMP', 'tmp/pritunl'), apply: ENV['APPLY'] == '1').run
    rescue PritunlImport::DumpMissing => e
      abort e.message
    end
  end
end
