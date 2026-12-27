require 'shellwords'
require 'openssl'
require 'securerandom'
require 'yaml'

# A brand new Debian or Ubuntu server made an exit node's host (after
# postgrid's setup.rake): each step checks first and changes only what's
# missing or differs, so it's run by every deploy. Root commands through
# vue_scaffold's sudo (the deploy user's password asked once a run).
#
#   setup:prepare  packages (git, nginx, Redis, PostgreSQL's client, Node.js), sudo
#                  rules for the services, systemd units (Puma, the replicator)
#   setup:check    the database (PostgreSQL's server, when database.yml names
#                  no host), the app's files in shared/, nginx's site
#   setup:seed     db:seed once (the first node of a cluster: replication's)
namespace :setup do
  def sudo(cmd)
    execute :sudo, *VueScaffold::CapistranoSudo.args(cmd)
  end

  # Redis's setting now, as CONFIG GET gives it (nil: Redis not answering)
  def redis_setting(key)
    out = capture(:'redis-cli', '--raw', 'config', 'get', key, raise_on_non_zero_exit: false).lines.map(&:strip)
    out.first == key ? out[1] : nil
  end

  # a redis.conf value as CONFIG GET gives it: a memory size in bytes (Redis's
  # units: k 1000, kb 1024, m, mb, g, gb), anything else as it is
  def redis_value(value)
    number, unit = value.to_s.downcase.match(/\A(\d+)(k|kb|m|mb|g|gb)?\z/)&.captures
    return value.to_s unless number
    factor = { nil => 1, 'k' => 1000, 'kb' => 1024, 'm' => 1000**2, 'mb' => 1024**2, 'g' => 1000**3, 'gb' => 1024**3 }.fetch(unit)
    (number.to_i * factor).to_s
  end

  # an sso.yml with no provider: none, or only comments (the example as the
  # deploy writes it)
  def sso_unset?(text) = text.nil? || text.lines.all? { |line| line.strip.empty? || line.lstrip.start_with?('#') }

  # A SCRAM-SHA-256 verifier of password, as PostgreSQL stores it
  # (pg_authid.rolpassword): ALTER ROLE ... PASSWORD '<verifier>' sets it
  # without the password itself in a command or PostgreSQL's log
  def scram_verifier(password, salt: SecureRandom.random_bytes(16), iterations: 4096)
    salted = OpenSSL::KDF.pbkdf2_hmac(password.to_s, salt: salt, iterations: iterations, length: 32, hash: 'sha256')
    client = OpenSSL::HMAC.digest('sha256', salted, 'Client Key')
    server = OpenSSL::HMAC.digest('sha256', salted, 'Server Key')
    base64 = ->(bytes) { [ bytes ].pack('m0') }
    "SCRAM-SHA-256$#{iterations}:#{base64.(salt)}$#{base64.(OpenSSL::Digest::SHA256.digest(client))}:#{base64.(server)}"
  end

  # does a stored verifier take this password? (false: none, md5, another's)
  def scram_matches?(verifier, password)
    match = verifier.to_s.match(/\ASCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):(.+)\z/) or return false
    scram_verifier(password, salt: match[2].unpack1('m0'), iterations: match[1].to_i) == verifier
  end

  # a file on the server as text, with its last newline; nil when it isn't there
  def remote_text(path)
    return nil unless test("[ -f #{path} ]")
    (capture(:cat, path) + "\n").force_encoding(Encoding::UTF_8)
  end

  # a root-owned file (mode) written through /tmp when it differs: whether it changed
  def root_file!(path, content, mode: 644)
    return false if remote_text(path).to_s.strip == content.strip
    tmp = "/tmp/#{File.basename(path)}.#{SecureRandom.hex(4)}"
    upload!(StringIO.new(content), tmp)
    sudo "install -d #{File.dirname(path)} && install -o root -g root -m #{mode} #{tmp} #{path}; rm -f #{tmp}"
    info "#{host.hostname}: #{path}"
    true
  end

  # Password-less sudo for exactly these commands, in /etc/sudoers.d/<name>:
  # no wildcards (sudo-rs refuses them, and a file it can't read stops sudo).
  # Rewritten only when a command isn't granted yet (sudo -n -l: no password
  # needed to list NOPASSWD rules), checked by visudo before it's in place.
  def sudoers!(server, name, commands)
    granted = capture(:sudo, '-n', '-l', raise_on_non_zero_exit: false).lines.grep(/NOPASSWD:/).flat_map { |line| line.split('NOPASSWD:', 2).last.split(',').map(&:strip) }
    return if (commands - granted).empty?
    file = "/etc/sudoers.d/#{name}"
    content = "# #{name}: written by cap (lib/capistrano/tasks); edits here are overwritten\n" \
              "#{server.user} ALL=(root) NOPASSWD: #{commands.join(', ')}\n"
    upload!(StringIO.new(content), "/tmp/#{name}.sudoers")
    sudo "visudo -cf /tmp/#{name}.sudoers && install -m 0440 -o root -g root /tmp/#{name}.sudoers #{file}; rm -f /tmp/#{name}.sudoers"
    info "#{server.hostname}: #{file}"
  end

  def service_commands(units_actions) = units_actions.flat_map { |unit, actions| actions.map { |action| "/usr/sbin/service #{unit} #{action}" } }

  # a command's full path as sudo finds it (its secure_path's order: ip is
  # /usr/sbin/ip on some systems, /usr/bin/ip on others); nil when not there
  SUDO_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
  def sudo_path(name)
    path = capture("PATH=#{SUDO_PATH} command -v #{name}", raise_on_non_zero_exit: false).strip
    path.empty? ? nil : path
  end

  # the checks every deploy makes as root, password-less (only a change asks
  # for the password): the kernel's WireGuard (an interface made and removed),
  # and ufw's state
  def check_commands
    ip = sudo_path('ip') || '/usr/sbin/ip'
    [ "#{ip} link add vpn-probe0 type wireguard", "#{ip} link del vpn-probe0", "#{sudo_path('ufw') || '/usr/sbin/ufw'} status" ]
  end

  # this server's exit node name when the deploy first makes it: vpn: {
  # name: }, else vs_node: (the app's to change afterwards)
  def vpn_node_name(server)
    vpn = server.properties.fetch(:vpn) || {}
    name = (vpn[:name] || vpn['name'] || server.properties.fetch(:vs_node)).to_s
    abort("#{server.hostname}: no exit node name: vpn: { name: } or vs_node: on its server line (config/deploy/#{fetch :stage}.rb)") if name.empty?
    name
  end

  # the machine's own key, the app's VPN_NODE: its node is found by it (the
  # node's instance), never by its name, so the node may be renamed in the
  # app. vs_node: (replication's node name), else vpn: { name: } for a
  # server without one; keep it as it is once deployed
  def vpn_instance(server)
    vpn = server.properties.fetch(:vpn) || {}
    key = (server.properties.fetch(:vs_node) || vpn[:name] || vpn['name']).to_s
    abort("#{server.hostname}: no exit node key: vs_node: or vpn: { name: } on its server line (config/deploy/#{fetch :stage}.rb)") if key.empty?
    key
  end

  # what the app reads to find its node, interface and files (config/initializers/vpn.rb)
  def vpn_env(server) = { 'VPN_NODE' => vpn_instance(server), 'VPN_INTERFACE' => fetch(:vpn_interface), 'VPN_DIR' => fetch(:vpn_dir), 'VPN_DNS_ZONE' => fetch(:vpn_dns_zone) }

  # PostgreSQL's own apt repository (already there in any form: left as it is)
  def pgdg_repository!
    return if test('grep -rqs apt.postgresql.org /etc/apt/sources.list /etc/apt/sources.list.d/')
    info 'Adding the PostgreSQL apt repository ...'
    sudo 'apt-get update && apt-get -y install curl ca-certificates lsb-release'
    sudo 'install -d /usr/share/postgresql-common/pgdg'
    sudo 'curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc'
    sudo %(echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" > /etc/apt/sources.list.d/pgdg.list)
    sudo 'apt-get update'
  end

  # the app's nginx site (shared/nginx/vpn.conf, which
  # /etc/nginx/sites-enabled/vpn.conf includes): Puma behind it, Vite's
  # fingerprinted assets cached for good, TLS 1.2 and 1.3, the websocket.
  #
  # Where puma doesn't answer here (crashed, stopped, starting cold), the
  # request goes over the mesh to another node's puma (the backups: the
  # stage's other servers with a mesh:), through a listener every node has
  # on :nginx_mesh_port for them alone (allowed only from their mesh
  # addresses; its own puma, no backups of its own: no loops). Only what
  # never reached puma, or what it refused (502, 503), moves; a POST puma
  # has had is never sent again (nginx's default). The listener passes on the
  # first node's headers as it had them (https, the visitor's address).
  def nginx_site(server)
    deploy_to = fetch(:deploy_to)
    port = fetch(:nginx_mesh_port, 8080)
    mesh = server.properties.fetch(:mesh)
    peers = mesh ? roles(:app).reject { it.hostname == server.hostname }.filter_map { it.properties.fetch(:mesh) } : []
    socket = "unix://#{deploy_to}/shared/tmp/sockets/puma.sock"
    files = <<~FILES.chomp
      # the gem's file cache, sent by nginx once Rails has authorized a
      # download (X-Accel-Redirect): never a page of the site
      location /_vs_files/ {
        internal;
        alias #{deploy_to}/shared/tmp/cache/vue_scaffold_files/;
        default_type application/octet-stream;
        add_header X-Content-Type-Options nosniff;
      }
    FILES
    fallback = <<~MESH if mesh
      # the other nodes' fallback: this node's puma, for them alone
      upstream puma_#{fetch :stage}_local {
        server #{socket};
      }
      server {
        listen #{port};
        #{(peers.map { "allow #{it};" } + [ 'deny all;' ]).join("\n  ")}
        access_log /var/log/nginx/vpn.mesh.log;
        error_log /var/log/nginx/vpn.error.log;
        root #{deploy_to}/current/public;
        client_max_body_size 16m;
        location / {
          try_files $uri @puma;
        }
        #{files.gsub("\n", "\n  ")}
        location @puma {
          proxy_http_version 1.1;
          proxy_read_timeout 300;
          proxy_set_header X-Real-IP $http_x_real_ip;
          proxy_set_header X-Forwarded-For $http_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
          proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
          proxy_set_header Host $host;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection $connection_upgrade;
          proxy_set_header X-Accel-Mapping #{deploy_to}/shared/tmp/cache/vue_scaffold_files/=/_vs_files/;
          proxy_pass http://puma_#{fetch :stage}_local;
        }
      }
    MESH
    backups = peers.map { "\n  server #{it}:#{port} backup max_fails=1 fail_timeout=10s;" }.join
    <<~NGINX
      upstream puma_#{fetch :stage} {
        server #{socket}#{' max_fails=1 fail_timeout=5s' if peers.any?};#{backups}
      }
      server {
        listen 80;
        listen [::]:80;
        return 301 https://$host$request_uri;
      }
      server {
        listen 443 ssl;
        listen [::]:443 ssl;
        access_log /var/log/nginx/vpn.access.log;
        error_log /var/log/nginx/vpn.error.log;
        error_page 502 503 504 /502.html;
        root #{deploy_to}/current/public;
        client_max_body_size 16m;
        ssl_certificate #{deploy_to}/shared/nginx/vpn/fullchain.pem;
        ssl_certificate_key #{deploy_to}/shared/nginx/vpn/private.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
        ssl_prefer_server_ciphers off;
        ssl_session_timeout 1d;
        ssl_session_cache shared:SSL:10m;
        ssl_session_tickets off;
        add_header Strict-Transport-Security "max-age=63072000; includeSubdomains" always;
        # the error page closes the connection: Cloudflare's next request
        # opens a new one, which may reach another node (its connections are
        # kept open and reused, so one to a node whose puma and fallbacks all
        # failed would keep getting this page)
        location = /502.html {
          keepalive_timeout 0;
        }
        # Vite's build: names carry their content's hash, so never stale
        location ^~ /vite/assets/ {
          add_header Cache-Control "public, max-age=31536000, immutable";
          try_files $uri =404;
        }
        location / {
          try_files $uri @puma;
        }
        #{files.gsub("\n", "\n  ")}
        location @puma {
          proxy_http_version 1.1;
          proxy_read_timeout 300;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto $scheme;
          proxy_set_header X-Forwarded-Host $host;
          proxy_set_header Host $host;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection $connection_upgrade;
          proxy_set_header X-Accel-Mapping #{deploy_to}/shared/tmp/cache/vue_scaffold_files/=/_vs_files/;#{"\n    proxy_connect_timeout 2s;\n    proxy_next_upstream error timeout http_502 http_503;\n    proxy_next_upstream_tries 3;\n    proxy_next_upstream_timeout 15s;" if peers.any?}
          proxy_pass http://puma_#{fetch :stage};
        }
      }
      #{fallback}
    NGINX
  end

  # a self-signed certificate for the server's name (replace
  # shared/nginx/vpn/fullchain.pem and private.pem with a real one)
  def self_signed(name)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = Time.now.to_i
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/O=self-signed/CN=#{name}")
    cert.public_key = key.public_key
    cert.not_before = Time.now
    cert.not_after = Time.now + (10 * 365 * 24 * 3600)
    ef = OpenSSL::X509::ExtensionFactory.new(cert, cert)
    cert.add_extension(ef.create_extension('basicConstraints', 'CA:FALSE'))
    cert.add_extension(ef.create_extension('subjectAltName', "DNS:#{name}"))
    cert.sign(key, OpenSSL::Digest.new('SHA256'))
    [ key.to_pem, cert.to_pem ]
  end

  # Puma's config (shared/puma.rb): one process (skiplock's jobs in it), its
  # socket for nginx, and hot restarts (pumactl restart: re-executed as
  # `bundle exec puma` from current, the new release's bundle)
  def puma_config
    deploy_to = fetch(:deploy_to)
    <<~PUMA
      #!/usr/bin/env puma
      directory '#{deploy_to}/current'
      rackup '#{deploy_to}/current/config.ru'
      environment '#{fetch :stage}'
      pidfile '#{deploy_to}/shared/tmp/pids/puma.pid'
      state_path '#{deploy_to}/shared/tmp/pids/puma.state'
      stdout_redirect '#{deploy_to}/shared/log/puma.access.log', '#{deploy_to}/shared/log/puma.error.log', true
      threads #{fetch(:puma_threads).join(',')}
      bind 'unix://#{deploy_to}/shared/tmp/sockets/puma.sock'
      workers #{fetch(:puma_workers)}
      restart_command 'bundle exec puma'
      prune_bundler
      before_restart do
        ENV['BUNDLE_GEMFILE'] = ''
      end
      # this node's WireGuard interface and rules as soon as it's up (config/puma.rb's)
      after_booted do
        Rails.application.executor.wrap { NodeSyncJob.request }
      rescue StandardError => e
        Rails.logger.error("Boot sync not requested: \#{e.class}: \#{e.message}")
      end
    PUMA
  end

  # what older templates wrote, replaced as they are (only before_restart's
  # old name, on_restart, differs)
  PUMA_CONFIG_OLD = ->(config) { [ config.sub('before_restart do', 'on_restart do').strip ] }

  # systemd units: Puma, the replicator (started only where
  # replication.yml has a section for the stage: vue_scaffold's
  # replicator.cap), and the resolver for the tunnels (VPN names); written
  # when they differ (enabled when new)
  def units(server)
    deploy_to = fetch(:deploy_to)
    ruby_bin = fetch(:ruby_bin)
    env = { 'PATH' => "#{ruby_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 'RAILS_ENV' => fetch(:stage).to_s }.merge(vpn_env(server))
              .map { |key, value| "Environment=#{key}=#{value}" }.join("\n")
    {
      "puma-#{fetch :stage}" => <<~UNIT,
        [Unit]
        Description=VPN app (Puma, #{fetch :stage})
        After=network.target postgresql.service redis-server.service
        Wants=redis-server.service

        [Service]
        Type=simple
        User=#{server.user}
        WorkingDirectory=#{deploy_to}/current
        #{env}
        ExecStart=#{ruby_bin}/bundle exec puma -C #{deploy_to}/shared/puma.rb
        ExecReload=#{ruby_bin}/bundle exec pumactl -S #{deploy_to}/shared/tmp/pids/puma.state restart
        TimeoutSec=15
        RestartSec=1
        Restart=on-failure

        [Install]
        WantedBy=multi-user.target
      UNIT
      fetch(:vs_replicate_service, "vs-replicate-#{fetch :stage}") => <<~UNIT,
        [Unit]
        Description=vue_scaffold replicator (VPN app, #{fetch :stage})
        After=network.target postgresql.service wg-quick@wg0.service

        [Service]
        Type=simple
        User=#{server.user}
        Group=#{server.user}
        WorkingDirectory=#{deploy_to}/current
        #{env}
        ExecStart=#{ruby_bin}/bundle exec rails vue_scaffold:replication:run
        TimeoutStopSec=30
        UMask=0002
        RestartSec=5
        Restart=on-failure
        StandardOutput=append:#{deploy_to}/shared/log/replication.stdout
        StandardError=append:#{deploy_to}/shared/log/replication.error

        [Install]
        WantedBy=multi-user.target
      UNIT
      # dnsmasq on the tunnels' interface alone (its addresses as they come:
      # bind-dynamic), as the app's user: the servers' names from the hosts
      # files NodeSync writes in its dns/ (read again at each change), every
      # other name passed to the machine's own DNS (/etc/resolv.conf); the
      # zone never asked further. No file of its own, nor the node's /etc/hosts
      vpn_dns_unit => <<~UNIT
        [Unit]
        Description=VPN names (dnsmasq, #{fetch :stage}): the servers' names for the tunnels
        After=network.target

        [Service]
        Type=simple
        ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --pid-file= --user=#{server.user} --group=#{server.user} --interface=#{fetch :vpn_interface} --except-interface=lo --bind-dynamic --no-hosts --domain-needed --bogus-priv --local=/#{fetch :vpn_dns_zone}/ --hostsdir=#{fetch :vpn_dir}/dns --cache-size=10000
        RestartSec=2
        Restart=always

        [Install]
        WantedBy=multi-user.target
      UNIT
    }
  end

  def vpn_dns_unit = "vpn-dns-#{fetch :stage}"

  desc 'Prepare the system for deployment: packages, sudo rules, systemd units'
  task :prepare do
    on roles(:app) do |server|
      unless test("[ -f /home/#{server.user}/.ssh/authorized_keys ]")
        info 'Setup authorized keys ...'
        execute :mkdir, "-p -m 700 /home/#{server.user}/.ssh"
        key_file = %w[id_ed25519.pub id_ecdsa.pub id_rsa.pub].map { |name| "#{ENV['HOME']}/.ssh/#{name}" }.find { |path| File.exist?(path) } or abort 'no public key in ~/.ssh (id_ed25519.pub, id_ecdsa.pub, id_rsa.pub)'
        upload!(StringIO.new(File.read(key_file)), "/home/#{server.user}/.ssh/authorized_keys")
      end
      # (unzip: UpdateGeoIPJob unpacks IP2Location's database)
      unless %w[/usr/bin/git /usr/bin/lsb_release /usr/bin/curl /usr/bin/gpg /usr/bin/unzip].all? { |file| test("[ -x #{file} ]") }
        info 'Installing Git and system tools ...'
        sudo 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y install git lsb-release curl gnupg ca-certificates unzip'
      end
      pgdg_repository!
      unless test("[ -x /usr/lib/postgresql/#{fetch :postgresql_version}/bin/psql ]")
        info "Installing PostgreSQL #{fetch :postgresql_version} client ..."
        sudo "DEBIAN_FRONTEND=noninteractive apt-get -y install postgresql-client-#{fetch :postgresql_version}"
      end
      # Redis: Rails' cache (config/application.rb) and Action Cable's
      # pub/sub (config/cable.yml), each node its own (caches don't replicate:
      # the gem's replication hooks refresh them). Debian's listens on
      # localhost only; a cache, so bounded, the least recently used evicted
      unless test('[ -x /usr/bin/redis-server ]')
        info 'Installing Redis ...'
        sudo 'DEBIAN_FRONTEND=noninteractive apt-get -y install redis-server'
      end
      redis = { 'maxmemory' => fetch(:redis_maxmemory), 'maxmemory-policy' => 'allkeys-lru' }
      # (asked of Redis itself: its redis.conf is the redis user's alone, so
      # a grep as the deploy user never found them, and every deploy rewrote
      # it through sudo, the password asked, Redis restarted)
      unless redis.all? { |key, value| redis_setting(key) == redis_value(value) }
        sudo redis.map { |key, value| "sed -i '/^#{key} /d' /etc/redis/redis.conf && echo '#{key} #{value}' >> /etc/redis/redis.conf" }.join(' && ') +
             ' && systemctl restart redis-server'
        info "#{server.hostname}: Redis #{redis.map { |key, value| "#{key} #{value}" }.join(', ')}"
      end
      sudo 'systemctl enable --now redis-server' unless test('systemctl is-active --quiet redis-server')
      unless test('[ -x /usr/sbin/nginx ]')
        info 'Installing nginx ...'
        sudo 'DEBIAN_FRONTEND=noninteractive apt-get -y install nginx'
      end
      # nginx: the app's site from shared/nginx/*.conf (setup:check writes it)
      sudo 'rm -f /etc/nginx/sites-enabled/default' if test('[ -e /etc/nginx/sites-enabled/default ]')
      reload_nginx = root_file!('/etc/nginx/sites-enabled/vpn.conf',
                                "map $http_upgrade $connection_upgrade {\n  default upgrade;\n  '' close;\n}\n\ninclude #{fetch :deploy_to}/shared/nginx/*.conf;\n")
      # nginx (www-data) through the app's home: in its group, and the group
      # may pass through it (Ubuntu makes homes drwxr-x---, Debian 12 on drwx------)
      unless test("id -nG www-data | tr ' ' '\\n' | grep -qx #{server.user}")
        sudo "usermod -aG #{server.user} www-data"
        reload_nginx = true
      end
      execute :chmod, 'g+x', "/home/#{server.user}" unless test("[ \"$(stat -c %A /home/#{server.user} | cut -c7)\" = x ]")
      # the group reads nothing secret: owner-only
      %w[config/database.yml config/master.key config/replication.yml config/sso.yml nginx/vpn/private.pem].each do |file|
        path = "#{fetch :deploy_to}/shared/#{file}"
        execute :chmod, '600', path if test("[ -f #{path} ] && [ \"$(stat -c %a #{path})\" != 600 ]")
      end
      sudo 'nginx -t -q && service nginx reload' if reload_nginx && test("ls #{fetch :deploy_to}/shared/nginx/*.conf >/dev/null 2>&1")
      # password-less sudo for the services the deploy controls (NodeSync's
      # own rules: vpn:sudoers)
      sudoers!(server, "#{server.user}-#{fetch :stage}", service_commands(
        'nginx' => %w[reload],
        "puma-#{fetch :stage}" => %w[start stop restart reload],
        fetch(:vs_replicate_service, "vs-replicate-#{fetch :stage}") => %w[start stop restart],
        vpn_dns_unit => %w[start stop restart]
      ) + check_commands)
      # Ruby for login shells (consoles); the units name it in full
      root_file!('/etc/profile.d/rubies.sh', "# Ruby for login shells (/opt/rubies/current: cap ruby:install)\nexport PATH=#{fetch :ruby_bin}:$PATH\n")
      # Node.js (vite build), NodeSource's repository for :node_version
      node = fetch(:node_version)
      unless test("grep -qs 'node_#{node}.x' /etc/apt/sources.list.d/nodesource.list")
        info "Installing Node.js #{node} ..."
        sudo 'install -d -m 755 /etc/apt/keyrings'
        sudo 'curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg'
        sudo %(echo 'deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_#{node}.x nodistro main' > /etc/apt/sources.list.d/nodesource.list)
        sudo 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y install nodejs'
      end
      # (the resolver's program: dnsmasq-base, without the distribution's own
      # dnsmasq service, which would answer on every interface)
      sudo 'DEBIAN_FRONTEND=noninteractive apt-get -y install dnsmasq-base' unless test('[ -x /usr/sbin/dnsmasq ]')
      # NodeSync's files: its config and rules hold private keys; dns/ the
      # resolver reads (as the app's user), there before it starts
      execute :mkdir, '-p', '-m', '700', fetch(:vpn_dir), "#{fetch :vpn_dir}/dns"
      units(server).each do |name, content|
        path = "/etc/systemd/system/#{name}.service"
        fresh = !test("[ -f #{path} ]")
        next unless root_file!(path, content)
        server.set(:puma_unit_changed, true) if name.start_with?('puma-') # (puma:restart: a full one, its environment new)
        sudo 'systemctl daemon-reload'
        sudo "systemctl enable #{name}" if fresh && (name.start_with?('puma-') || name == vpn_dns_unit) # (the replicator: replicator.cap starts it where replication is on)
        sudo "service #{name} restart" if name == vpn_dns_unit # (new or changed: running as written)
      end
    end
  end

  desc "Check the app's files on each server: the database, nginx's site, master.key, puma.rb"
  task :check do
    # The app role's password, the same on every node: vue_scaffold's
    # on_primary signs in to the primary's database over the mesh with this
    # node's database.yml (its replication-routing.md §4.1). A node's own
    # PostgreSQL is reached over the socket without it, so it's only for
    # that. The one a node has already, else a new one.
    stage = fetch(:stage).to_s
    password = nil
    on roles(:app), in: :sequence do
      path = "#{fetch :deploy_to}/shared/config/database.yml"
      next unless test("[ -f #{path} ]")
      db = YAML.safe_load(capture(:cat, path), aliases: true).to_h[stage] || {}
      password ||= db['password'] unless db['host'] || db['password'].to_s.empty?
    end
    password ||= SecureRandom.hex(24)

    on roles(:app) do |server|
      shared = "#{fetch :deploy_to}/shared"
      execute :mkdir, '-p', "#{shared}/config", "#{shared}/nginx/vpn"
      unless test("[ -f #{shared}/config/database.yml ]")
        ask(:'database host', nil)
        ask(:'database name', "#{fetch :application}_#{fetch :stage}")
        ask(:'database username', fetch(:application))
        config = { 'database' => fetch(:'database name'), 'adapter' => 'postgresql', 'encoding' => 'utf8', 'pool' => 20, 'timeout' => 5000 }
        if fetch(:'database host')
          ask(:'database password', SecureRandom.hex(16), echo: false)
          config.merge!('host' => fetch(:'database host'), 'username' => fetch(:'database username'), 'password' => fetch(:'database password'))
        else
          config['password'] = password # (the cluster's: set on the role below)
        end
        info "Creating #{shared}/config/database.yml ..."
        upload!(StringIO.new({ stage => config }.to_yaml), "#{shared}/config/database.yml")
        execute :chmod, '600', "#{shared}/config/database.yml"
      end
      db = YAML.safe_load(capture(:cat, "#{shared}/config/database.yml"), aliases: true)[stage]
      # its own PostgreSQL and no password yet (a node set up before): the
      # cluster's added, the file as it was kept beside it
      if !db['host'] && db['password'].to_s.empty?
        path = "#{shared}/config/database.yml"
        execute :cp, '-p', path, "#{path}.#{Time.now.strftime('%Y%m%d%H%M%S')}"
        all = YAML.safe_load(capture(:cat, path), aliases: true)
        all[stage]['password'] = password
        upload!(StringIO.new(all.to_yaml), path)
        execute :chmod, '600', path
        db = all[stage]
        info "#{server.hostname}: the app role's password added to #{path}"
      elsif !db['host'] && db['password'] != password
        warn "#{server.hostname}: database.yml's password differs from another node's: on_primary can't sign in to the primary from every node. Make them the same."
      end
      pg = fetch(:postgresql_version)
      if db['host']
        psql = %(PGPASSWORD=#{Shellwords.escape(db['password'].to_s)} psql -h #{Shellwords.escape(db['host'])} -U #{Shellwords.escape(db['username'].to_s)})
      else
        # its own PostgreSQL, the app's user a superuser of it (replication's setup)
        unless test("[ -x /usr/lib/postgresql/#{pg}/bin/postgres ]")
          info "Installing PostgreSQL #{pg} server ..."
          sudo "DEBIAN_FRONTEND=noninteractive apt-get -y install postgresql-#{pg}"
        end
        unless test("psql postgres -XAtc ''")
          info "Creating the PostgreSQL role #{server.user} ..."
          execute :sudo, *VueScaffold::CapistranoSudo.args("createuser -s #{server.user}", user: 'postgres', shell: false)
        end
        psql = 'psql'
      end
      unless test("#{psql} -XAtc '' #{Shellwords.escape(db['database'])}")
        info "Creating the database #{db['database']} ..."
        sql = %(CREATE DATABASE "#{db['database']}" TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER icu ICU_LOCALE 'en-US' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8')
        execute "#{psql} -XAtc #{Shellwords.escape(sql)} postgres"
      end
      # its own PostgreSQL: the app role's password is database.yml's (SCRAM,
      # checked against the stored verifier here, never sent as it is)
      unless db['host']
        role = db['username'] || server.user
        quoted = "'#{role.to_s.gsub("'", "''")}'"
        stored = capture(:psql, 'postgres', '-XAtc', Shellwords.escape("SELECT coalesce(rolpassword, '') FROM pg_authid WHERE rolname = #{quoted}")).strip
        unless scram_matches?(stored, db['password'])
          sql = %(ALTER ROLE "#{role.to_s.gsub('"', '""')}" PASSWORD '#{scram_verifier(db['password'])}')
          execute :psql, 'postgres', '-XAtqc', Shellwords.escape(sql)
          info "#{server.hostname}: the PostgreSQL role #{role}'s password set (database.yml's)"
        end
      end
      # nginx: a self-signed certificate until a real one is put there
      unless test("[ -f #{shared}/nginx/vpn/private.pem ]")
        name = server.properties.fetch(:vpn)&.fetch(:endpoint, nil) || server.hostname
        key, cert = self_signed(name)
        upload!(StringIO.new(key), "#{shared}/nginx/vpn/private.pem")
        execute :chmod, '600', "#{shared}/nginx/vpn/private.pem"
        upload!(StringIO.new(cert), "#{shared}/nginx/vpn/fullchain.pem")
        warn "#{server.hostname}: a self-signed certificate for #{name}: replace #{shared}/nginx/vpn/fullchain.pem and private.pem with a real one, then sudo service nginx reload"
      end
      # the site: written when it differs (edited there: kept, the template
      # beside it as vpn.conf.new, unless FORCE=1), checked by nginx -t
      conf = "#{shared}/nginx/vpn.conf"
      previous = remote_text(conf)
      site = nginx_site(server)
      if previous && previous.strip != site.strip && ENV['FORCE'] != '1'
        upload!(StringIO.new(site), "#{conf}.new")
        warn "#{conf} differs from the template: kept as it is. The template's is #{conf}.new (diff them); FORCE=1 replaces it."
      elsif previous.to_s.strip != site.strip
        execute :cp, '-p', conf, "#{conf}.#{Time.now.strftime('%Y%m%d%H%M%S')}" if previous
        upload!(StringIO.new(site), conf)
        begin
          sudo 'nginx -t -q'
        rescue StandardError
          previous ? upload!(StringIO.new(previous), conf) : execute(:rm, '-f', conf)
          abort "#{server.hostname}: nginx -t refused #{conf}: the previous one put back"
        end
        execute :sudo, '-n', 'service nginx reload'
      end
      unless test("[ -f #{shared}/config/master.key ]")
        info 'Copying master.key ...'
        upload!('config/master.key', "#{shared}/config/master.key")
        execute :chmod, '600', "#{shared}/config/master.key"
      end
      # replication.yml (each node its own): the example, commented out
      # (replication off; vue_scaffold's replication:nodes writes a section
      # from the stage file on a server with mesh:)
      unless test("[ -f #{shared}/config/replication.yml ]")
        commented = File.read('config/replication.yml.example').lines.map { |line| line.start_with?('#') ? line : "# #{line}" }.join
        upload!(StringIO.new(commented), "#{shared}/config/replication.yml")
        execute :chmod, '600', "#{shared}/config/replication.yml"
      end
      # sso.yml (each server its own providers): on a server with none, or
      # only the commented-out example, another server's of the stage that
      # has providers (a new node: the same providers; its redirect URI is
      # %{host}, its secrets the credentials every node shares); a server's
      # own providers never touched. None anywhere: the example, commented
      # out (no single sign-on until filled in; a restart takes a change)
      sso = "#{shared}/config/sso.yml"
      if sso_unset?(remote_text(sso))
        source = nil
        (roles(:app) - [ server ]).each do |other|
          break if source
          VueScaffold::CapistranoNodes.on([ other ]) { text = remote_text(sso); source = [ other, text ] unless sso_unset?(text) } # (a nested connection, as the gem makes them)
        end
        if source
          upload!(StringIO.new(source.last), sso)
          execute :chmod, '600', sso
          info "#{server.hostname}: config/sso.yml copied from #{source.first.hostname} (its providers)"
        elsif !test("[ -f #{sso} ]")
          commented = File.read('config/sso.yml.example').lines.map { |line| line.start_with?('#') ? line : "# #{line}" }.join
          upload!(StringIO.new(commented), sso)
          execute :chmod, '600', sso
        end
      end
      # skiplock.yml (each server its own): the example as it is (workers: 0,
      # its jobs run inside puma)
      unless test("[ -f #{shared}/config/skiplock.yml ]")
        upload!('config/skiplock.yml.example', "#{shared}/config/skiplock.yml")
      end
      # puma.rb: the template's, written when it differs (the one an older
      # template wrote replaced; one edited there kept, the template's beside
      # it as puma.rb.new, unless FORCE=1); in use from the restart on
      puma_rb = "#{shared}/puma.rb"
      config = puma_config
      previous = remote_text(puma_rb)
      if previous && previous.strip != config.strip && !PUMA_CONFIG_OLD.call(config).include?(previous.strip) && ENV['FORCE'] != '1'
        upload!(StringIO.new(config), "#{puma_rb}.new")
        warn "#{puma_rb} differs from the template: kept as it is. The template's is #{puma_rb}.new (diff them); FORCE=1 replaces it."
      elsif previous.to_s.strip != config.strip
        execute :cp, '-p', puma_rb, "#{puma_rb}.#{Time.now.strftime('%Y%m%d%H%M%S')}" if previous
        info "#{previous ? 'Updating' : 'Creating'} #{puma_rb} ..."
        upload!(StringIO.new(config), puma_rb)
      end
    end
  end

  desc 'Seed the database (once)'
  task :seed do
    on roles(:app) do
      next if test("[ -f #{fetch :vs_seeded_marker} ]")
      within release_path do
        with rails_env: fetch(:stage) do
          info 'Seeding database ...'
          execute :bundle, :exec, 'rake db:seed'
          execute :touch, fetch(:vs_seeded_marker)
        end
      end
    end
  end
end
