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
      'Rails' => Rails.version, 'Ruby' => RUBY_VERSION, 'Environment' => Rails.env }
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

  def server_memory
    info = File.read('/proc/meminfo').scan(/^(\w+):\s+(\d+) kB/).to_h { |key, kb| [ key, kb.to_i ] }
    "#{size(info['MemTotal'] - info['MemAvailable'])} of #{size(info['MemTotal'])}" if info['MemTotal'] && info['MemAvailable']
  rescue SystemCallError
    nil
  end
end
