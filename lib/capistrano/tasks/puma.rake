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

  desc 'Restart puma'
  task :restart do
    on roles(:app) do
      if test("[ -f /etc/systemd/system/puma-#{fetch :stage}.service ]")
        execute :sudo, "service puma-#{fetch :stage} restart"
      else
        warn "puma-#{fetch :stage} systemd service is not installed"
      end
    end
  end
end
