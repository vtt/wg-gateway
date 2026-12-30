# config valid for current version and patch releases of Capistrano
lock '~> 3.20'

# Each server is an exit node: the app (Puma behind nginx), its own
# PostgreSQL, its WireGuard interface (wg-vpn, NodeSync) and, with several
# nodes, vue_scaffold's replication between them over their own WireGuard
# mesh (wg0). A brand new Debian or Ubuntu server with a sudo user is enough:
# the first deploy installs the rest (lib/capistrano/tasks: setup.rake,
# ruby.rake, vpn.rake; the mesh and the replicator: vue_scaffold's tasks).
#
#   cap production deploy                 everything a server lacks, then the release
#   cap production setup:prepare          the system alone (packages, Ruby, WireGuard, units)
#   cap production vpn:sudoers            NodeSync's sudo rules again (after a node's subnets change)
#   cap production replication:nodes      what a deploy would do with each node (touches nothing)
set :format, :airbrussh
set :format_options, command_output: false, log_file: 'log/capistrano.log', color: :auto, truncate: :auto
set :keep_releases, 5
set :application, 'vpn'
# the repository the servers clone, by ssh with the forwarded agent
# (VPN_REPO_URL: another one, a fork)
set :repo_url, -> { ENV['VPN_REPO_URL'] || 'git@github.com:vtt/wg-gateway.git' }
set :branch, ENV.fetch('BRANCH', 'main')
# Bundler's git gems (vue_scaffold: private, by ssh like the app) through
# Capistrano's git wrapper: the forwarded agent, GitHub's host key not asked
set :bundle_env_variables, -> { { git_ssh: fetch(:git_wrapper_path) } }
set :deploy_to, -> { "/home/#{fetch :application}/#{fetch :stage}" }
# Ruby: built by ruby-build into /opt/rubies/<version>, `current` linking the
# one in use (cap <stage> ruby:install VERSION=4.0.10: lib/capistrano/tasks/ruby.rake).
# The systemd units name it in full; Capistrano's commands find it on the PATH.
set :rubies, '/opt/rubies'
set :ruby_bin, -> { "#{fetch :rubies}/current/bin" }
set :default_env, -> { { path: "#{fetch :ruby_bin}:$PATH" } }
# PostgreSQL (18 or later: the schema's uuidv7()) and Node.js (vite build on each server)
set :postgresql_version, 18
set :node_version, 24
# Redis, each node's own: Rails' cache and Action Cable (setup.rake)
set :redis_maxmemory, '256mb'
# wireguard-tools built from source where the distribution has no package
# (https://git.zx2c4.com/wireguard-tools/refs/tags)
set :wireguard_tools_version, '1.0.20250521'
# The exit node's interface and the directory NodeSync writes its config and
# rules to (private keys: the app user's alone), the same for Puma, the
# replicator and the tasks run here (config/initializers/vpn.rb).
set :vpn_interface, 'wg-vpn'
set :vpn_dir, -> { "#{shared_path}/wireguard" }
# the zone of the servers' names, answered by each node's resolver (VPN
# names: the vpn-dns unit) for the devices that ask it
set :vpn_dns_zone, 'vpn'
set :linked_dirs, %w[log tmp/pids tmp/cache tmp/sockets storage public/vite]
# (each server's own; replication.yml written by vue_scaffold's replication:nodes from the stage file;
# sso.yml its single sign-on providers, written commented out the first time: config/sso.yml.example;
# skiplock.yml its job settings, config/skiplock.yml.example the first time)
set :linked_files, %w[config/database.yml config/master.key config/replication.yml config/sso.yml config/skiplock.yml]
# with replication, every node migrates its own database (schema changes don't replicate)
set :migration_servers, -> { release_roles(fetch(:migration_role)) }
# replication: a new cluster's first node seeded by the deploy (vue_scaffold's
# replication:nodes), the copies not seeded: setup:seed's marker on both; the
# once-for-the-cluster jobs run on the first node of the stage
set :vs_seeded_marker, -> { "#{shared_path}/seeded" }
set :vs_replication_settings, ->(first) { { jobs: { owner: first } } }
# the job workers, restarted on a node once it joins (replication:nodes:join),
# so skiplock makes its cron schedules again in the joined database: Puma's
# own unit, as skiplock runs inside it
set :vs_job_services, -> { [ "puma-#{fetch :stage}" ] }
set :log_level, :info
set :puma_threads, [ 5, 5 ]
set :puma_workers, 0 # (one process: skiplock runs the jobs in it, NodeSyncJob's cron included)

before 'git:check', :ensure_ssh_agent do
  unless ENV['SSH_AUTH_SOCK']
    output = `ssh-agent`
    ENV['SSH_AUTH_SOCK'] = output.match(/SSH_AUTH_SOCK=(.+?);/)[1]
    ENV['SSH_AGENT_PID'] = output.match(/PID=(\d+);/)[1]
    ENV['SSH_AGENT_SHUTDOWN'] = '1'
    `ssh-add 2>&1`
  end
end
before 'deploy:starting', 'setup:prepare'
before 'deploy:check', 'setup:check'
before 'setup:check', 'setup:prepare' # (once a run: in a deploy, already done)
after 'setup:prepare', 'ruby:ensure' # (.ruby-version's Ruby on every node, built if missing: before bundler needs it)
after 'setup:prepare', 'vpn:system' # (WireGuard, iptables, forwarding, the firewall)
after 'deploy:updated', 'vite:build' # (bundled by then: vue_scaffold's client from the gem; before the release goes live)
after 'deploy:migrate', 'setup:seed'
after 'deploy:finishing', 'puma:restart'
before 'puma:restart', 'vpn:sudoers' # (an existing node's rules before the new release syncs: a command it adds, nft's say)
before 'puma:restart', 'vpn:ping' # (the servers' Monitor pings: once, nothing asked after)
after 'replication:nodes:join', 'vpn:node' # (a new copy writes once it has joined: vue_scaffold's hook for first writes)
after 'vpn:node', :vpn_sudoers_again do # (a new node's: its exit node exists only now; once more, a Rake task runs once otherwise)
  Rake::Task['vpn:sudoers'].reenable
  invoke 'vpn:sudoers'
end
after :vpn_sudoers_again, 'vpn:sync'

SSHKit::Backend::Netssh.configure do |ssh|
  ssh.connection_timeout = 30
  ssh.ssh_options = { forward_agent: true, verify_host_key: :never }
end

trap 'INT' do
  puts "\n\e[31mERROR\e[0m Deployment interrupted!!!"
  exit 1
end

at_exit do
  `ssh-agent -k` if ENV['SSH_AGENT_SHUTDOWN']
end
