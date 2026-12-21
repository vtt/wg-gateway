# Ruby on the servers, like the app's releases: each version built beside the
# others (ruby-build: /opt/rubies/<version>), /opt/rubies/current the one in
# use; switching it is the upgrade, switching it back the rollback. One node
# at a time, each serving on its own Ruby until its turn.
#
#   cap <stage> ruby:install VERSION=4.0.10  build it (jemalloc, YJIT), bundler, the release's gems for it, switch, restart
#   cap <stage> ruby:switch VERSION=3.4.8    point current at a version already there, restart (a rollback)
#   cap <stage> ruby:list                    the versions on each node, and the current one
#
# A deploy (and setup:check) runs ruby:ensure: each node on .ruby-version's
# Ruby, built and switched to where it isn't, the deploy's restart the rest.
#
# SWITCH=no: build only (switch later with ruby:switch). The systemd units and
# Capistrano use /opt/rubies/current/bin (deploy.rb :ruby_bin; setup.rake).
# (From postgrid's: the services restarted are Puma and the replicator.)
namespace :ruby do
  RUBY_BUILD_REPO = 'https://github.com/rbenv/ruby-build.git'
  RUBY_BUILD_DEPS = %w[build-essential autoconf git pkg-config rustc libssl-dev libyaml-dev zlib1g-dev libffi-dev libgmp-dev
                       libreadline-dev libjemalloc-dev libpq-dev].freeze # (rustc: YJIT; libpq-dev: the pg gem)

  def ruby_version!
    ENV['VERSION'].to_s.strip.tap { |v| abort 'VERSION=<ruby version> (e.g. VERSION=4.0.10)' unless v.match?(/\A\d+\.\d+\.\d+\z/) }
  end

  def ruby_dir(version) = "#{fetch :rubies}/#{version}"

  # the bundler the app's Gemfile.lock was made with
  def ruby_bundler_version = File.read('Gemfile.lock')[/^BUNDLED WITH\n\s+(\S+)/, 1]

  # this node's services that run Ruby, restarted on the new one (each only if installed)
  def ruby_restart_services
    [ "puma-#{fetch :stage}", fetch(:vs_replicate_service, "vs-replicate-#{fetch :stage}") ].each do |service|
      next unless test("[ -f /etc/systemd/system/#{service}.service ]")
      next info("#{service}: not running, left stopped") unless test("systemctl is-active --quiet #{service}")
      execute :sudo, "service #{service} restart"
      info "#{service}: restarted"
    end
  end

  def ruby_switch!(version)
    sudo "ln -sfn #{ruby_dir(version)} #{fetch :rubies}/current"
    info "#{fetch :rubies}/current -> #{version}"
  end

  # this node's Ruby <version>: built unless there (jemalloc, YJIT), bundler;
  # then, unless switch is false, the live release's gems for it (a new minor
  # version: its own gem folder, so a restart finds them) and current switched
  def ruby_install!(server, version, switch: true)
    dir = ruby_dir(version)
    if test("[ -x #{dir}/bin/ruby ]")
      info "#{server.hostname}: #{dir} already there"
    else
      sudo "DEBIAN_FRONTEND=noninteractive apt-get -y install #{RUBY_BUILD_DEPS.join(' ')}" unless test("dpkg -s #{RUBY_BUILD_DEPS.join(' ')} >/dev/null 2>&1")
      # ruby-build from git, brought up to date: it knows a release only once its definition is there
      if test('[ -d /usr/local/src/ruby-build/.git ]')
        sudo 'git -C /usr/local/src/ruby-build pull -q && /usr/local/src/ruby-build/install.sh'
      else
        sudo "git clone -q #{RUBY_BUILD_REPO} /usr/local/src/ruby-build && /usr/local/src/ruby-build/install.sh"
      end
      abort "ruby-build doesn't know Ruby #{version} (ruby-build --definitions)" unless test("ruby-build --definitions | grep -qx #{version}")
      info "#{server.hostname}: building Ruby #{version} into #{dir} (several minutes) ..."
      sudo "mkdir -p #{fetch :rubies} && RUBY_CONFIGURE_OPTS='--with-jemalloc --disable-install-doc' ruby-build #{version} #{dir}"
    end
    libs = capture("#{dir}/bin/ruby", '-e', %q('print RbConfig::CONFIG["MAINLIBS"]'))
    abort "#{server.hostname}: #{dir} isn't linked with jemalloc (#{libs}): remove it and build again" unless libs.include?('jemalloc')
    bundler = ruby_bundler_version
    unless test("#{dir}/bin/gem list -i bundler #{"-v #{bundler}" if bundler}")
      sudo "#{dir}/bin/gem install -N bundler #{"-v #{bundler}" if bundler}"
    end
    return info("#{server.hostname}: built; switch with cap #{fetch :stage} ruby:switch VERSION=#{version}") unless switch
    if test("[ -d #{current_path} ]")
      within current_path do
        with path: "#{dir}/bin:$PATH" do
          execute "#{dir}/bin/bundle", :install, '--quiet'
        end
      end
    end
    ruby_switch!(version)
  end

  desc 'Build a Ruby (VERSION=4.0.10) beside the others on each node in turn, then switch to it and restart (SWITCH=no: build only)'
  task :install do
    version = ruby_version!
    on release_roles(:all), in: :sequence do |server|
      ruby_install!(server, version, switch: ENV['SWITCH'] != 'no')
      ruby_restart_services unless ENV['SWITCH'] == 'no'
    end
  end

  # In every deploy (after setup:prepare): a node whose current Ruby isn't
  # .ruby-version's gets it (built if need be) and switched to, all at once;
  # nothing restarted here: the deploy restarts its services on the new
  # release, bundled for that Ruby.
  desc "Each node on .ruby-version's Ruby: built and switched to where it isn't (no restart; a deploy does it)"
  task :ensure do
    version = File.read('.ruby-version').strip.delete_prefix('ruby-')
    abort ".ruby-version: #{version.inspect} isn't a version" unless version.match?(/\A\d+\.\d+\.\d+\z/)
    on release_roles(:all) do |server|
      current = capture(:readlink, "#{fetch :rubies}/current", raise_on_non_zero_exit: false).strip.split('/').last
      next if current == version && test("[ -x #{ruby_dir(version)}/bin/ruby ]")
      info "#{server.hostname}: Ruby #{current || 'none'} -> #{version}"
      ruby_install!(server, version)
    end
  end

  desc 'Point /opt/rubies/current at a Ruby already built (VERSION=3.4.8), each node in turn, and restart: a rollback'
  task :switch do
    version = ruby_version!
    on release_roles(:all), in: :sequence do |server|
      abort "#{server.hostname}: no #{ruby_dir(version)} (cap #{fetch :stage} ruby:install VERSION=#{version})" unless test("[ -x #{ruby_dir(version)}/bin/ruby ]")
      ruby_switch!(version)
      ruby_restart_services
    end
  end

  desc 'The Rubies on each node, and the current one'
  task :list do
    on release_roles(:all) do |server|
      current = capture(:readlink, "#{fetch :rubies}/current", raise_on_non_zero_exit: false).split('/').last
      versions = capture(:ls, '-1', fetch(:rubies), raise_on_non_zero_exit: false).split - [ 'current' ]
      info "#{server.hostname}: #{versions.empty? ? 'none' : versions.map { |v| v == current ? "#{v} (current)" : v }.join(', ')}"
    end
  end
end
