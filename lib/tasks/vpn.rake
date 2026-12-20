namespace :vpn do
  desc "Print the sudo rules this exit node's sync needs (sudo-rs: exact commands, no wildcards). USER=deploy by default"
  task sudoers: :environment do
    node = Node.local or abort "This instance runs on no node: set config/replication.yml's node: (or VPN_NODE) to a node's replication_node"
    user = ENV.fetch('USER', 'deploy')
    commands = NodeSync.new(node).privileged_commands.map do |command|
      path = ENV['PATH'].split(':').map { File.join(it, command.first) }.find { File.executable?(it) } ||
             %w[/usr/sbin /usr/bin /sbin /bin].map { File.join(it, command.first) }.find { File.executable?(it) } or
             abort "#{command.first}: not installed"
      [ path, *command.drop(1) ].join(' ')
    end
    puts "# /etc/sudoers.d/vpn: node #{node.name}, for NodeSyncJob (check with visudo -cf)"
    puts '# Made from the node\'s subnets, MTU and the app\'s paths: run again after changing them.'
    commands.each { puts "#{user} ALL=(root) NOPASSWD: #{it}" }
  end
end
