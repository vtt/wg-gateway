namespace :vite do
  desc 'Install JS dependencies and build the frontend with Vite (in the release, before it goes live)'
  task :build do
    on roles(:app) do
      within release_path do
        # (vue_scaffold's client: from the gem Bundler installed for this
        # release, config/vite.rb passing its path to vite.config.mts)
        execute :npm, :ci, '--no-audit', '--no-fund'
        with rails_env: fetch(:stage) do
          execute :bundle, :exec, 'vite build'
        end
      end
    end
  end
end
