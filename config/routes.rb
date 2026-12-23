Rails.application.routes.draw do
  # the gem's screens under config.mount_path (/admin): dashboard, login/logout, SSO,
  # password reset, downloads; its WebSocket at config.cable_path (/admin/ws)
  vue_scaffold do
    # your own HTTP routes for your screens (uploads) go here
    get 'wireguard_peers/:id/download', to: 'wireguard_peers#download' # a tunnel's WireGuard config (WireguardPeer.vs_download_actions)
    get 'wireguard_configs/:id/download_all', to: 'wireguard_configs#download_all' # a device's tunnels in one zip (WireguardConfig.vs_download_actions)
  end
  # Define your application routes per the DSL in https://guides.rubyonrails.org/routing.html

  # Reveal health status on /up that returns 200 if the app boots with no exceptions, otherwise 500.
  # Can be used by load balancers and uptime monitors to verify that the app is live.
  get "up" => "rails/health#show", as: :rails_health_check

  # the site's front page: the app's, under the gem's mount path (/admin)
  root to: redirect(VueScaffold.config.mount_path)

  # Render dynamic PWA files from app/views/pwa/* (remember to link manifest in application.html.erb)
  # get "manifest" => "rails/pwa#manifest", as: :pwa_manifest
  # get "service-worker" => "rails/pwa#service_worker", as: :pwa_service_worker

  # Defines the root path route ("/")
  # root "posts#index"
end
