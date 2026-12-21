require 'capistrano/setup'
require 'capistrano/deploy'
require 'vue_scaffold/capistrano' # replication: the WireGuard mesh, chrony, PostgreSQL, the replicator around deploys
require 'capistrano/scm/git'
install_plugin Capistrano::SCM::Git
require 'capistrano/bundler'
require 'capistrano/rails/migrations'
Dir.glob('lib/capistrano/tasks/*.rake').each { |r| import r }
