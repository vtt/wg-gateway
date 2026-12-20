# vite_ruby loads this before running Vite: VueScaffold's client from the gem,
# wherever Bundler installed it (vite.config: vueScaffold())
require 'vue_scaffold/vite'
VueScaffold::Vite.configure
