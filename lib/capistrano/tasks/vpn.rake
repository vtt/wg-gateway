require 'shellwords'
require 'json'

# What an exit node needs beyond a Rails app (NodeSync: app/models/node_sync.rb):
#
#   vpn:system    WireGuard (wireguard-tools from the distribution, built from
#                 source where it has none; the kernel's module checked),
#                 iproute2, iptables, nftables (the access list's set), IP
#                 forwarding, the firewall (ufw, when on)
#   vpn:node      the server's exit node in the app, from its vpn: settings in
#                 config/deploy/<stage>.rb, the first time (the app's after)
#   vpn:sudoers   NodeSync's sudo rules (bin/rails vpn:sudoers: exact
#                 commands, made from the node's subnets and the app's paths),
#                 and its route helper, /usr/local/sbin/vpn-routes
#
# And, while vue_scaffold's Capistrano tasks know only the gem's default
# replication role (vs_peer), this app's (config.replication_role, in
# config/initializers/vue_scaffold.rb) made and allowed beside it.
namespace :vpn do
  def vpn_node_settings(server) = (server.properties.fetch(:vpn) || {}).transform_keys(&:to_sym)

  # the UDP port its devices dial (vpn: { port: }; the app's default; never
  # the replication mesh's (:mesh_port) on a server in the mesh)
  def vpn_port(server)
    port = vpn_node_settings(server).fetch(:port, 51_821)
    port = Integer(port, exception: false)
    abort("#{server.hostname}: vpn: { port: } must be a UDP port, 1 to 65535") unless port&.between?(1, 65_535)
    abort("#{server.hostname}: vpn: { port: #{port} } is the replication mesh's (wg0): pick another") if port == fetch(:mesh_port, 51_820).to_i && server.properties.fetch(:mesh)
    port
  end

  # the replication role the app logs its peers in as
  def vpn_replication_role
    File.read('config/initializers/vue_scaffold.rb')[/^\s*VueScaffold\.config\.replication_role\s*=\s*'(\w+)'/, 1] || 'vs_peer'
  end

  desc 'WireGuard, iproute2, iptables, nftables, IP forwarding and the firewall on each exit node'
  task :system do
    on roles(:app) do |server|
      settings = vpn_node_settings(server)
      packages = %w[iproute2 iptables nftables].reject { |name| test("dpkg -s #{name} >/dev/null 2>&1") }
      sudo "DEBIAN_FRONTEND=noninteractive apt-get -y install #{packages.join(' ')}" if packages.any?
      # wireguard-tools: the distribution's (Debian 11, Ubuntu 20.04 on), else built from source
      unless test('command -v wg')
        sudo 'apt-get update'
        if test("apt-cache policy wireguard-tools | grep -q 'Candidate: [0-9]'")
          info "#{server.hostname}: installing wireguard-tools ..."
          sudo 'DEBIAN_FRONTEND=noninteractive apt-get -y install wireguard-tools'
        else
          version = fetch(:wireguard_tools_version)
          info "#{server.hostname}: no wireguard-tools package: building #{version} from source ..."
          sudo 'DEBIAN_FRONTEND=noninteractive apt-get -y install build-essential pkg-config curl xz-utils'
          sudo "cd /usr/local/src && curl -fsSL https://git.zx2c4.com/wireguard-tools/snapshot/wireguard-tools-#{version}.tar.xz | tar xJ && " \
               "make -C wireguard-tools-#{version}/src && make -C wireguard-tools-#{version}/src install WITH_WGQUICK=yes WITH_SYSTEMDUNITS=yes WITH_BASHCOMPLETION=no"
        end
        abort "#{server.hostname}: wg isn't there after installing wireguard-tools" unless test('command -v wg')
      end
      # the kernel's WireGuard (Linux 5.6 on; a container: its host's): an
      # interface made and removed, password-less (setup:prepare's rules);
      # asking for the password only when that fails (no rule yet, no module)
      probe = test(:sudo, '-n', 'ip', 'link', 'add', 'vpn-probe0', 'type', 'wireguard') && test(:sudo, '-n', 'ip', 'link', 'del', 'vpn-probe0')
      unless probe || test(:sudo, *VueScaffold::CapistranoSudo.args('ip link add vpn-probe0 type wireguard && ip link del vpn-probe0'))
        test(:sudo, *VueScaffold::CapistranoSudo.args('modprobe wireguard'))
        unless test(:sudo, *VueScaffold::CapistranoSudo.args('ip link add vpn-probe0 type wireguard && ip link del vpn-probe0'))
          abort "#{server.hostname}: the kernel can't make a WireGuard interface (#{capture(:uname, '-r').strip}): " \
                'Linux 5.6 or later has it built in; in a container, load the module on its host (modprobe wireguard)'
        end
      end
      # forwarding (NodeSync refuses to sync without it): IPv6's only with a tunnel_ipv6
      # (a host taking its IPv6 route from router advertisements keeps it: accept_ra 2)
      sysctl = "# the exit node forwards its devices' traffic (cap #{fetch :stage} vpn:system)\nnet.ipv4.ip_forward = 1\n"
      sysctl += "net.ipv6.conf.all.forwarding = 1\nnet.ipv6.conf.default.accept_ra = 2\nnet.ipv6.conf.all.accept_ra = 2\n" if settings[:tunnel_ipv6]
      sudo 'sysctl -q -p /etc/sysctl.d/90-vpn.conf' if root_file!('/etc/sysctl.d/90-vpn.conf', sysctl)
      # ufw, when it's on: the site and the node's WireGuard port, allowed
      # where they aren't yet (its status read password-less: setup:prepare's
      # rules; with no rule yet, through the password)
      port = vpn_port(server)
      if test('command -v ufw >/dev/null')
        status = capture(:sudo, '-n', 'ufw', 'status', raise_on_non_zero_exit: false)
        unless status.include?('Status:')
          asked = VueScaffold::CapistranoSudo.args('ufw status')
          asked.last[:raise_on_non_zero_exit] = false # (SSHKit's options: one hash, last)
          status = capture(:sudo, *asked)
        end
        if status.include?('Status: active')
          missing = [ '80/tcp', '443/tcp', "#{port}/udp" ].reject { |rule| status.match?(%r{^#{Regexp.escape(rule)}\s+ALLOW\b}) }
          sudo missing.map { "ufw allow #{it}" }.join(' && ') if missing.any?
        end
      end
      warn "#{server.hostname}: open TCP 80, 443 and UDP #{port} (the exit node's WireGuard) in the provider's firewall, if it has one"
    end
  end

  desc "Each server's exit node in the app, from its vpn: settings (made once; the app's to change after, its name too)"
  task :node do
    on roles(:app) do |server|
      settings = vpn_node_settings(server)
      next warn("#{server.hostname}: no vpn: settings (config/deploy/#{fetch :stage}.rb): add its exit node in the app (VPN → Exit nodes)") if settings.empty?
      allowed = %i[name endpoint port ipv4 ipv6 tunnel_ipv4 tunnel_ipv6 dns mtu description]
      abort "#{server.hostname}: vpn: #{(settings.keys - allowed).join(', ')}? (#{allowed.join(', ')})" if (settings.keys - allowed).any?
      attributes = settings.except(:name, :port).merge(name: vpn_node_name(server), listen_port: vpn_port(server), instance: vpn_instance(server))
      # This machine's node is the one it runs as (instance), whatever its
      # name now. None yet: one not claimed by another machine with the
      # deploy's name, endpoint or subnet is this machine's (made by an
      # earlier deploy or in the app), and is claimed; none of those: made.
      script = <<~RUBY
        attributes = JSON.parse(ENV.fetch('VPN_NODE_ATTRIBUTES'))
        if (node = Node.find_by(instance: attributes['instance']))
          puts "exists: \#{node.name}"
        elsif (node = Node.where(instance: nil).merge(Node.where(name: attributes['name']).or(Node.where(endpoint: attributes['endpoint'], listen_port: attributes['listen_port']))
                                                          .or(Node.overlapping(attributes['tunnel_ipv4'] || attributes['tunnel_ipv6']))).first)
          node.claim!(attributes['instance'])
          NodeSyncJob.request
          puts "claimed: \#{node.name}"
        else
          node = Node.create!(attributes)
          NodeSyncJob.request
          puts "created: \#{node.name} \#{node.endpoint}:\#{node.listen_port}, tunnel \#{[ node.tunnel_ipv4, node.tunnel_ipv6 ].compact.join(', ')}"
        end
      RUBY
      within current_path do
        with({ rails_env: fetch(:stage), vpn_node_attributes: attributes.to_json }.merge(vpn_env(server))) do
          result = capture(:bundle, :exec, :rails, :runner, Shellwords.escape(script)).lines.last.to_s.strip
          info "#{server.hostname}: exit node (runs as #{attributes[:instance]}) #{result}"
        end
      end
    end
  end

  desc "NodeSync's sudo rules on each exit node (bin/rails vpn:sudoers: exact commands; again after a node's subnets change)"
  task :sudoers do
    on roles(:app) do |server|
      # the route helper its rules name: root-owned, outside the app (whose user mustn't change it)
      helper = '/usr/local/sbin/vpn-routes'
      sudo "install -o root -g root -m 0755 #{current_path}/lib/sbin/vpn-routes #{helper}" unless test("cmp -s #{current_path}/lib/sbin/vpn-routes #{helper}")
      rules = within(current_path) do
        # (sbin on the PATH: the rules name each command's full path, as sudo finds it)
        with({ rails_env: fetch(:stage), user: server.user, path: "#{fetch :ruby_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" }.merge(vpn_env(server))) do
          capture(:bundle, :exec, :rails, 'vpn:sudoers', raise_on_non_zero_exit: false)
        end
      end
      commands = rules.lines.filter_map { |line| line[/NOPASSWD:\s*(.+)$/, 1]&.strip }
      next warn("#{server.hostname}: no sudo rules for NodeSync: the app has no exit node running as #{vpn_instance(server)} yet (vpn: in config/deploy/#{fetch :stage}.rb, or VPN → Exit nodes; then cap #{fetch :stage} vpn:sudoers)") if commands.empty?
      sudoers!(server, "#{server.user}-#{fetch :stage}-nodesync", commands)
    end
  end

  # The last step: each node syncs now, with its rules in place. Skiplock
  # registers its crons (NodeSyncJob's every minute) once, as puma boots, and
  # gives up silently when it can't: a new copy boots before it has joined,
  # its database refusing the writes. Missing there: puma restarted, which
  # registers them; otherwise a sync is requested.
  desc "Each exit node syncs now (puma restarted where skiplock's crons are missing: its sync every minute)"
  task :sync do
    on roles(:app) do |server|
      script = "puts Skiplock::Job.where(job_class: 'NodeSyncJob').where.not(cron: nil).exists? ? (NodeSyncJob.request; 'requested') : 'no cron'"
      result = within(current_path) do
        with({ rails_env: fetch(:stage) }.merge(vpn_env(server))) { capture(:bundle, :exec, :rails, :runner, Shellwords.escape(script)).lines.last.to_s.strip }
      end
      if result == 'no cron'
        execute :sudo, "service puma-#{fetch :stage} restart"
        info "#{server.hostname}: puma restarted: skiplock's crons weren't registered (it booted before the node joined)"
      else
        info "#{server.hostname}: sync #{result}"
      end
    end
  end

  # (vue_scaffold's tasks make vs_peer and allow it; the app's role too)
  task :replication_role do
    role = vpn_replication_role
    next if role == 'vs_peer'
    on VueScaffold::CapistranoNodes.all do |host|
      sql = "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '#{role}') THEN CREATE ROLE #{role}; END IF; END $$"
      execute :psql, 'postgres', '-XAtq', '-c', Shellwords.escape(sql) # (as the app's user: a superuser of its own PostgreSQL)
      database = VueScaffold::CapistranoNodes.database(self)[:database]
      hba = capture(:psql, 'postgres', '-XAtc', Shellwords.escape('SHOW hba_file')).strip
      line = "host  #{database}  #{role}  #{fetch :mesh_network}  scram-sha-256"
      # (its rules read through PostgreSQL, as the superuser it is: no sudo)
      allowed = "SELECT 1 FROM pg_hba_file_rules WHERE type = 'host' AND '#{database}' = ANY(database) AND '#{role}' = ANY(user_name)"
      next if capture(:psql, 'postgres', '-XAtc', Shellwords.escape(allowed)).strip == '1'
      sudo "printf '%s\\n' #{Shellwords.escape("# replication peers (the app's role), over the WireGuard mesh only (cap #{fetch :stage} vpn:replication_role)")} #{Shellwords.escape(line)} >> #{hba}"
      execute :psql, 'postgres', '-XAtqc', Shellwords.escape('SELECT pg_reload_conf()')
      info "#{VueScaffold::CapistranoNodes.name(host)}: #{line}"
    end
  end
end

before 'replication:nodes:prepare', 'vpn:replication_role'
after 'replication:pgsql', 'vpn:replication_role'
