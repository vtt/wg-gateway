source 'https://rubygems.org'

ruby '~> 4.0'

gem 'rails', '~> 8.1.0'
gem 'rails-i18n'
gem 'pg', '~> 1.5'
gem 'puma', '>= 6.0'
gem 'vite_rails', '~> 3.0'
gem 'bcrypt', '~> 3.1.7'
gem 'exception_notification'
gem 'base32'
gem 'redis'
gem 'skiplock', '~> 1.2'
# a device's tunnels in one download (WireguardConfigsController)
gem 'rubyzip', '~> 3.0', require: 'zip'
gem 'vue_scaffold', git: 'git@github.com:vtt/vue_scaffold.git', branch: 'main' # dev: bundle config set --local local.vue_scaffold ../vue_scaffold
gem 'ip2location_ruby'
gem 'acme-client'
gem 'activerecord-import'

gem 'base64'
gem 'syslog'
gem 'csv' # needed by ip2location_ruby, which doesn't declare it

# Reduces boot times through caching; required in config/boot.rb
gem 'bootsnap', require: false

group :development, :test do
  gem 'debug', platforms: %i[mri windows], require: 'debug/prelude'
  gem 'brakeman', require: false       # CI: static analysis for security problems
  gem 'bundler-audit', require: false  # CI: gems with known vulnerabilities
end

group :test do
  gem 'webmock', require: false # blocks real HTTP (Cloudflare, O365) from tests
end

group :development do
  gem 'bullet'
  gem 'capistrano', require: false
  gem 'capistrano-rails',   require: false
  gem 'capistrano-bundler', require: false
  gem 'capistrano3-puma',   require: false
  gem 'sshkit-interactive', require: false
end

# reads a Pritunl mongodump (bin/rails vpn:import:pritunl)
gem 'bson', '~> 5.2', require: false
