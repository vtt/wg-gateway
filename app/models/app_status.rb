# Home's Version widget (config/initializers/vue_scaffold.rb), as postgrid's:
# what runs here, read when the widget refreshes.
#
# - the branch and commit from git: the checkout (development), else the
#   repository mirror Capistrano keeps two levels above a release
#   (releases/<time>/../../repo); the release's time from its folder's name;
# - Puma's workers: each one's title "puma: cluster worker <n>: <master pid>",
#   the running ones the master's children, each with its memory and its
#   threads (the operating system's: Puma's pool, Action Cable's, skiplock's
#   jobs...), and all of them added up; one process outside a cluster;
# - the server's memory.
module AppStatus
  module_function

  def values
    { 'Branch' => git('rev-parse', '--abbrev-ref', 'HEAD'), 'Commit' => git('log', '--pretty=format:%h, %ar', '-1'), 'Released' => released,
      'Rails' => Rails.version, 'Ruby' => RUBY_VERSION }
      .merge(processes).merge('Server memory' => server_memory).compact
  end

  def git(*args)
    [ [], [ '--git-dir', Rails.root.join('../../repo').to_s ] ].each do |dir|
      out, status = Open3.capture2e('git', '-C', Rails.root.to_s, *dir, *args)
      return out.strip if status.success? && out.strip.present?
    end
    nil
  rescue SystemCallError
    nil
  end

  # the release's folder name as a time (Capistrano's), nil elsewhere
  def released
    name = Rails.root.realpath.basename.to_s
    return nil unless name.match?(/\A\d{14}\z/)

    Time.utc(*name.unpack('a4a2a2a2a2a2').map(&:to_i)).in_time_zone.strftime('%Y-%m-%d %H:%M %Z')
  end

  def processes
    index, master = $PROGRAM_NAME.match(/cluster worker (\d+): (\d+)/)&.captures
    return { 'Workers' => 'none (one process)', 'Process' => shown(usage(Process.pid)) } unless master

    workers = Dir.glob('/proc/[0-9]*/stat').filter_map do |stat|
      pid = stat[/\d+/]
      next unless File.read(stat).rpartition(')').last.split[1] == master # (its parent: after the name, which may hold a ")")

      [ File.read("/proc/#{pid}/cmdline")[/cluster worker (\d+):/, 1].to_i, pid, usage(pid) ]
    rescue SystemCallError # (ended meanwhile)
      nil
    end.sort
    { 'Workers' => "#{workers.size} (this page from worker #{index})" }
      .merge(workers.to_h { |n, pid, use| [ "Worker #{n}", shown(use) + (pid == Process.pid.to_s ? ' (this one)' : '') ] })
      .merge('All workers' => shown(workers.map(&:last).transpose.map(&:sum)))
  end

  # [ resident memory in kB, threads ]
  def usage(pid)
    status = File.read("/proc/#{pid}/status")
    [ status[/VmRSS:\s*(\d+)/, 1].to_i, status[/Threads:\s*(\d+)/, 1].to_i ]
  end

  def size(kb) = kb >= 1024 * 1024 ? format('%.1f GB', kb / 1024.0 / 1024) : "#{kb / 1024} MB"
  def shown((kb, threads)) = "#{size(kb)}, #{threads} threads"

  # Home's Services widget, as postgrid's: each service on this server, a
  # green ✓ running or a red ✗ not (its state), and its version, an HTML
  # table laid out as a values widget (text marks in colour: an emoji needs
  # an emoji font). Those not on this server are left out (development: no
  # replicator); Puma by its unit, else by the process serving the page. PostgreSQL by its clusters' own units (postgresql.service
  # only starts them: always "exited"). Skiplock has no unit: it runs inside
  # Puma (skiplock.yml's workers: 0), seen running by its worker's row,
  # refreshed every minute.
  def services
    clusters = run('systemctl', 'list-units', '--all', '--plain', '--no-legend', 'postgresql@*').lines.filter_map { it.split.first&.delete_suffix('.service') }
    units = { puma: "puma-#{Rails.env}", replicator: "vs-replicate-#{Rails.env}", redis: 'redis-server', nginx: 'nginx', dns: "vpn-dns-#{Rails.env}" }
    states = unit_states([ *units.values, *clusters ])
    rows = [ puma_row(states[units[:puma]]), skiplock_row,
             unit_row('Replicator', "vue_scaffold #{Gem.loaded_specs['vue_scaffold']&.version}", states[units[:replicator]]),
             unit_row('Redis', run('/usr/bin/redis-server', '-v').split[2].to_s.split('=').last, states[units[:redis]]),
             unit_row('Nginx', run('/usr/sbin/nginx', '-v').split('/').last.to_s.strip, states[units[:nginx]]),
             unit_row('DNS (VPN names)', run('/usr/sbin/dnsmasq', '--version').lines.first.to_s[/version (\S+)/, 1], states[units[:dns]]),
             *clusters.map { unit_row('PostgreSQL', postgresql_version, states[it]) } ].compact
    %(<table class="vs-dashboard-values">#{rows.presence&.join || '<tr><td>systemd</td><td>not available here</td></tr>'}</table>)
  end

  # { unit => its ActiveState }, the units systemd knows
  def unit_states(units)
    run('systemctl', 'show', '-p', 'Id', '-p', 'LoadState', '-p', 'ActiveState', *units.map { "#{it}.service" }).split(/\n\n+/).filter_map do |block|
      props = block.lines.to_h { it.chomp.split('=', 2) }
      next if props['LoadState'] == 'not-found' || props['Id'].to_s.empty?

      [ props['Id'].delete_suffix('.service'), props['ActiveState'] ]
    end.to_h
  end

  def unit_row(label, version, state) = state && row(label, version, state == 'active', state)

  # its unit's state (the servers'); with none (development's rails server),
  # this process itself when it's Puma (it serves the page: running)
  def puma_row(state)
    version = (Puma::Const::PUMA_VERSION if defined?(Puma::Const))
    return unit_row('Puma', version, state) if state

    row('Puma', version, true, 'running') if version && File.read('/proc/self/cmdline').start_with?('puma') # (its title: $PROGRAM_NAME stays the executable's path)
  rescue SystemCallError
    nil
  end

  # its worker in this server's Puma, alive (a row refreshed within 3
  # minutes). Skiplock writes the time on its own connection, in the database
  # server's own time zone (not Rails' UTC): compared in that zone, in SQL
  def skiplock_row
    fresh = "updated_at > (now() AT TIME ZONE (SELECT reset_val FROM pg_settings WHERE name = 'TimeZone')) - interval '3 minutes'"
    alive = Skiplock::Worker.where('hostname LIKE ?', "#{Socket.gethostname}%").where(fresh).exists?
    row('Skiplock', Skiplock::VERSION, alive, 'not running')
  end

  def row(label, version, up, state)
    mark = up ? %(<span style="color:#2f9e44;font-weight:bold" title="running">&#x2713;</span>) : %(<span style="color:#e03131;font-weight:bold" title="#{ERB::Util.h(state)}">&#x2717; #{ERB::Util.h(state)}</span>)
    %(<tr><td>#{ERB::Util.h(label)}</td><td>#{"#{ERB::Util.h(version)} " if version.present?}#{mark}</td></tr>)
  end

  def postgresql_version
    ActiveRecord::Base.connection.select_value('SHOW server_version').split.first
  rescue ActiveRecord::ActiveRecordError
    nil
  end

  # a command's output (stderr too: nginx -v writes there); '' when it can't run
  def run(*command)
    out, _status = Open3.capture2e(*command)
    out
  rescue SystemCallError
    ''
  end

  # the job queue's failures not dealt with, for Failed jobs (the gem's
  # d.failed_jobs, beside its replicated ones), as postgrid's: dead jobs, all
  # of them until someone re-runs or deletes them, and those failing now (to
  # run again), [ time, job, state, error ] (skiplock keeps only the
  # exceptions' classes)
  def queue_failures
    exceptions = ->(job) { (job.exception_executions || {}).keys.reject { it == 'activejob_error' }.map { it.delete('[]') }.join(', ') }
    dead = Skiplock::Job.where.not(expired_at: nil).order(expired_at: :desc).limit(10).map do |job|
      [ job.expired_at, job.job_class, "dead after #{job.executions} tries", exceptions.call(job) ]
    end
    failing = Skiplock::Job.where(finished_at: nil, expired_at: nil).where('executions > 0').order(updated_at: :desc).limit(10).map do |job|
      [ job.updated_at, job.job_class, "failing, runs again (#{job.executions} tries so far)", exceptions.call(job) ]
    end
    dead + failing
  end

  # Home's Background jobs widget, as postgrid's: the queue now: waiting
  # (due, not started) and the oldest of them (a worker stuck or stopped),
  # running, failing (to run again), dead (given up); and today's finished
  # jobs, a pulse (none on a working day: the jobs aren't running; NodeSync's
  # runs every minute)
  def background_jobs
    pending = Skiplock::Job.where(finished_at: nil, expired_at: nil)
    waiting = pending.where(running: false).where('scheduled_at IS NULL OR scheduled_at <= now()')
    oldest = waiting.minimum(Arel.sql('coalesce(scheduled_at, created_at)'))
    { 'Waiting' => waiting.count, 'Oldest waiting' => oldest ? VueScaffold::Dashboard::BuiltIn.ago(oldest) : '-', 'Running' => pending.where(running: true).count,
      'Failing now' => pending.where('executions > 0').count, 'Dead' => Skiplock::Job.where.not(expired_at: nil).count,
      'Processed today' => Skiplock::Counter.where('day = CURRENT_DATE').sum(:completions) } # (the counters' day: the database's, as skiplock writes it)
  end

  def server_memory
    info = File.read('/proc/meminfo').scan(/^(\w+):\s+(\d+) kB/).to_h { |key, kb| [ key, kb.to_i ] }
    "#{size(info['MemTotal'] - info['MemAvailable'])} of #{size(info['MemTotal'])}" if info['MemTotal'] && info['MemAvailable']
  rescue SystemCallError
    nil
  end
end
