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

  namespace :import do
    desc 'Import a Pritunl mongodump (PritunlImport): DUMP=its folder of .bson files (tmp/pritunl by default); a dry run unless APPLY=1'
    task pritunl: :environment do
      PritunlImport.new(ENV.fetch('DUMP', 'tmp/pritunl'), apply: ENV['APPLY'] == '1').run
    rescue PritunlImport::DumpMissing => e
      abort e.message
    end
  end
end
