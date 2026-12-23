Rails.application.routes.draw do
  # Reveal health status on /up that returns 200 if the app boots with no exceptions, otherwise 500.
  # Can be used by load balancers and uptime monitors to verify that the app is live.
  get "up" => "rails/health#show", as: :rails_health_check

  # The gem's screens were under /admin: its links (bookmarks, the reminder
  # emails sent, SSO's redirect URI registered with a provider and named in
  # sso.yml) lead to the same place at the root, the query kept (SSO's code
  # and state: a GET). Before the gem's routes, which would take them.
  get '(:locale)/admin(/*rest)', format: false, constraints: { locale: VueScaffold::Routes::LOCALE },
                                 to: redirect { |params, request|
                                   path = "/#{[ params[:locale], params[:rest] ].compact.join('/')}"
                                   request.query_string.present? ? "#{path}?#{request.query_string}" : path
                                 }

  # the gem's screens at the site's root (config.mount_path): dashboard,
  # login/logout, SSO, password reset, downloads; its WebSocket at
  # config.cable_path (/ws)
  vue_scaffold do
    # your own HTTP routes for your screens (uploads) go here
    get 'wireguard_peers/:id/download', to: 'wireguard_peers#download' # a tunnel's WireGuard config (WireguardPeer.vs_download_actions)
    get 'wireguard_configs/:id/download_all', to: 'wireguard_configs#download_all' # a device's tunnels in one zip (WireguardConfig.vs_download_actions)
  end
  # Define your application routes per the DSL in https://guides.rubyonrails.org/routing.html

  # Render dynamic PWA files from app/views/pwa/* (remember to link manifest in application.html.erb)
  # get "manifest" => "rails/pwa#manifest", as: :pwa_manifest
  # get "service-worker" => "rails/pwa#service_worker", as: :pwa_service_worker

  # Defines the root path route ("/")
  # root "posts#index"
end
