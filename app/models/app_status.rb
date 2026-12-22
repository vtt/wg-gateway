# Home's Version widget (config/initializers/vue_scaffold.rb): what runs here,
# read when the widget refreshes. The release: the deploy's REVISION and
# BRANCH files (Capistrano writes REVISION; config/deploy.rb, BRANCH), else
# git (development); the release's time from its folder's name
# (releases/20261222040612). Puma's processes from /proc: a cluster's
# workers are its master's children (Puma.stats, inside a worker, is the
# master's as it forked, not now), their memory resident memory summed
# (skiplock runs the jobs inside them).
module AppStatus
  module_function

  def values
    size = ->(bytes) { bytes ? ActiveSupport::NumberHelper.number_to_human_size(bytes) : '?' }
    memory = server_memory
    {
      'Branch' => branch || '?',
      'Commit' => commit ? commit[0, 7] : '?',
      'Released' => released,
      'Rails' => Rails.version,
      'Ruby' => RUBY_VERSION,
      'Environment' => Rails.env,
      'Puma workers' => puma_workers,
      'Memory (app)' => size.(app_memory),
      'Memory (server)' => memory && "#{size.(memory[:used])} of #{size.(memory[:total])}"
    }.compact
  end

  def commit = (@commit ||= release_file('REVISION') || git('rev-parse', 'HEAD'))
  def branch = (@branch ||= release_file('BRANCH') || git('rev-parse', '--abbrev-ref', 'HEAD'))

  # the release's folder name as a time (Capistrano's), nil elsewhere
  def released
    name = Rails.root.realpath.basename.to_s
    return nil unless name.match?(/\A\d{14}\z/)

    Time.utc(*name.unpack('a4a2a2a2a2a2').map(&:to_i)).in_time_zone.strftime('%Y-%m-%d %H:%M %Z')
  end

  def release_file(name)
    path = Rails.root.join(name)
    path.file? ? path.read.strip.presence : nil
  end

  def git(*args)
    out, status = Open3.capture2e('git', '-C', Rails.root.to_s, *args)
    status.success? ? out.strip.presence : nil
  rescue SystemCallError
    nil
  end

  # this process in a cluster worker: its master (puma: cluster worker 0: <master pid> ...)
  def master_pid = cmdline(Process.pid).start_with?('puma: cluster worker') ? Process.ppid : nil

  # a cluster's worker count; "single" for one process; nil outside Puma
  def puma_workers
    master = master_pid
    return workers_of(master).size.to_s if master
    return 'single process' if cmdline(Process.pid).start_with?('puma ')

    nil
  end

  def workers_of(master) = children(master).select { cmdline(it).start_with?('puma: cluster worker') }

  # Puma's processes' resident memory (the master and its workers), or this process's
  def app_memory
    master = master_pid
    pids = master ? [ master, *children(master) ] : [ Process.pid ]
    rss = pids.filter_map { rss_bytes(it) }
    rss.empty? ? nil : rss.sum
  end

  def server_memory
    info = File.read('/proc/meminfo').scan(/^(\w+):\s+(\d+) kB/).to_h { |key, kb| [ key, kb.to_i * 1024 ] }
    { total: info['MemTotal'], used: info['MemTotal'] - info['MemAvailable'] } if info['MemTotal'] && info['MemAvailable']
  rescue SystemCallError
    nil
  end

  def children(pid)
    Dir.glob("/proc/#{pid}/task/*/children").flat_map { File.read(it).split.map(&:to_i) }
  rescue SystemCallError
    []
  end

  def rss_bytes(pid)
    File.read("/proc/#{pid}/status")[/^VmRSS:\s+(\d+) kB/, 1]&.to_i&.*(1024)
  rescue SystemCallError
    nil
  end

  def cmdline(pid)
    File.read("/proc/#{pid}/cmdline").tr("\0", ' ').strip
  rescue SystemCallError
    ''
  end
end
