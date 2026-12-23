namespace :puma do
  desc 'Start puma'
  task :start do
    on roles(:app) do
      if test("[ -f /etc/systemd/system/puma-#{fetch :stage}.service ]")
        execute :sudo, "service puma-#{fetch :stage} start"
      else
        warn "puma-#{fetch :stage} systemd service is not installed"
      end
    end
  end

  desc 'Stop puma'
  task :stop do
    on roles(:app) do
      if test("[ -f /etc/systemd/system/puma-#{fetch :stage}.service ]")
        execute :sudo, "service puma-#{fetch :stage} stop"
      else
        warn "puma-#{fetch :stage} systemd service is not installed"
      end
    end
  end

  # A deploy's restart: one node at a time, each serving its new release
  # before the next is touched, so the others serve meanwhile (and nginx's
  # fallback over the mesh has somewhere to go). Hot (pumactl restart, the
  # unit's reload): Puma execs itself again, its socket kept open, so the
  # requests that come while the release boots wait instead of failing. A
  # full restart where it isn't running, or where setup:prepare changed its
  # unit (the environment is read only as it starts). The new process is
  # serving once it has written its state file again and answers /up; not
  # within 2 minutes (or a 5xx): the deploy stops there, the next nodes
  # still on their running release.
  desc 'Restart puma, one node at a time (hot: its socket kept)'
  task :restart do
    on roles(:app), in: :sequence do |server|
      unit = "puma-#{fetch :stage}"
      next warn("#{unit} systemd service is not installed") unless test("[ -f /etc/systemd/system/#{unit}.service ]")

      state = "#{shared_path}/tmp/pids/puma.state"
      before = capture("date -r #{state} +%s%N 2>/dev/null || echo none").strip
      if server.properties.fetch(:puma_unit_changed) || before == 'none' || !test("systemctl is-active --quiet #{unit}")
        execute :sudo, "service #{unit} restart"
        how = 'restarted'
      else
        execute :sudo, "service #{unit} reload"
        how = 'hot-restarted'
      end
      booted = test(%(for i in $(seq 120); do [ "$(date -r #{state} +%s%N 2>/dev/null)" != "#{before}" ] && exit 0; sleep 1; done; exit 1))
      code = capture(%(curl -s -o /dev/null -w '%{http_code}' --max-time 120 --unix-socket #{shared_path}/tmp/sockets/puma.sock http://localhost/up || true)).strip
      abort "#{server.hostname}: #{unit} not serving after its restart (state #{booted ? 'written' : 'not written'}, /up #{code}): the next nodes left on their running release" unless booted && code.match?(/\A[1-4]\d\d\z/)
      info "#{server.hostname}: #{unit} #{how}, serving (/up #{code})"
    end
  end
end
