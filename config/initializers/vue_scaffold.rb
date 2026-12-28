# Where the gem's screens live (default '/admin'; '/' for the site's root).
# Read when routes are drawn, so set here rather than in to_prepare. The
# site's root: everyone here uses it, not only admins (the old /admin links
# redirected: config/routes.rb).
VueScaffold.config.mount_path = '/'

# The PostgreSQL role replication peers log in as, the same on every node:
# this app's own, not the gem's default vs_peer that other apps on a shared
# PostgreSQL server may use (docs/design/replication.md §3.2).
VueScaffold.config.replication_role = 'vpn_peer'

# VueScaffold settings. App classes are reloadable, so configure after boot
# (and again on every reload in development).
Rails.application.config.to_prepare do
  VueScaffold.configure do |config|
    # layout of the page shell that boots the Vue client
    config.layout = 'scaffold'
    # the site's icon (tab, home screen, sign-in pages): a shield with a hub
    # and spokes, public/icon.png (512 px, rendered from public/icon.svg:
    # magick -background none -density 192 public/icon.svg -resize 512x512
    # -depth 8 -strip public/icon.png); admins can change it (site_icon)
    config.favicon = '/icon.png'
    # the site's logo (sign-in screens, the navbar's left, leading to Home):
    # the mark and "VPN" on a teal badge of its own, so it reads on every
    # theme; public/logo.svg (440x128, its letters drawn: no font needed);
    # admins can change it (site_logo)
    config.logo = '/logo.svg'
    # base class of the gem's mailers (login, password reset notices)
    config.parent_mailer = 'ApplicationMailer'

    # Where an IP address is, for the audit trail, sessions and security
    # emails: "City, Region (CC)", or nil when unknown: IP2Location's DB3 LITE
    # database, each node's own copy (UpdateGeoIPJob fetches it with the
    # credentials' ip2location_token; none yet: no places)
    config.ip2location = ->(ip) { GeoIP.location(ip) }

    # Single sign-on with any OpenID Connect provider (README: Single sign-on).
    # Register https://<your host>/sessions/authorize as the redirect URI
    # (the mount path, then sessions/authorize).
    # config.sso = VueScaffold::SSO::OpenIDConnect.new(
    #   issuer: 'https://login.example.com',
    #   client_id: Rails.application.credentials.dig(:sso, :client_id),
    #   client_secret: Rails.application.credentials.dig(:sso, :client_secret))
    # config.sso_email_claim = 'email' # the claim that matches users
    # config.sso_signup = false        # create users for unknown emails
    # A first single sign-on links the one enabled user with that email (the
    # users are made ahead: imported, or by an admin; never by signing in),
    # unless a provider in config/sso.yml sets its own link_email
    config.sso_link_email = 'email'

    # Origins besides this site allowed to make POST/PUT/DELETE requests.
    # config.allowed_origins = [ 'https://admin.example.com' ]

    # The dashboard at the root path (the Home menu): what the signed-in user
    # may reach and their tunnels; for site admins, the exit nodes, the
    # replication and sign-ins too. Shown to the groups holding the
    # site-wide `dashboard` permission: VPN: Administrators, each team's
    # security group ("VPN Team: <team>"), and site admins; a user in no such
    # group has no access, and no Home. Blocks get the user judged: the simulated
    # one while a site admin simulates.
    # (its tables striped by the gem: every other row shaded, as the lists)
    config.dashboard do |d|
      signed_in = ->(user) { user.is_a?(VueScaffold::User) }

      # (last in the middle, at its full height: no max_height)
      d.table('My access', id: 'my_access', order: 40, max_height: 'none', if: signed_in, columns: [ 'Server', 'VPN name', 'Teams', 'Addresses' ],
              empty: 'No access yet: an administrator adds you to a group with access') do |user|
        # (its teams: the ones the user's groups reach it through, not every team it's in)
        user = WireguardConfig.acting(user)
        routed = Team.enabled.where(id: AccessRoute.active.granted_to(user).select(:team_id)).pluck(:id).to_set
        zone = Rails.application.config.x.vpn.dns_zone
        Server.accessible_by(user).includes(:teams, wireguard_config: { wireguard_peers: :node }).order(:name).map do |server|
          [ server.name, (server.dns_name && "#{server.dns_name}.#{zone}").to_s,
            server.teams.select { routed.include?(it.id) }.map(&:name).sort.join(', '), server.reach_addresses.join(', ') ]
        end
      end

      # the top: the app's own alerts on (a tunnel, a node's services or sync:
      # app/models/vpn_alerts.rb; Maintenance > Alerts), the most serious first
      d.alerts area: :main, order: 3 # (above Exit nodes)
      # then failures to deal with (replicated jobs', the queue's: app/models/app_status.rb)
      d.failed_jobs area: :main, order: 10, extra: ->(_user) { AppStatus.queue_failures }
      # the signed-in user's devices, for admins too: the Devices list searched
      # for Mine (WireguardConfig.vs_search_mine), its menu's QR codes, Download all
      d.scaffold 'My devices', model: 'WireguardConfig', id: 'my_devices', order: 15, if: signed_in, search: { mine: 'yes' }
      d.table('My tunnels', id: 'my_tunnels', order: 20, refresh: 60, if: signed_in,
              columns: [ 'Device', 'Exit node', 'Address', 'Last connected', 'Sent', 'Received', 'Config' ],
              empty: 'No devices yet: add one on the Devices screen') do |user|
        user = WireguardConfig.acting(user)
        peers = WireguardPeer.joins(:wireguard_config).includes(:node, :wireguard_config)
                             .merge(WireguardConfig.devices.where(configurable_id: user.id))
                             .order('wireguard_configs.name', 'wireguard_peers.ipv4').to_a
        routes = WireguardPeer.device_routes(user, peers.map(&:node)) # (their servers loaded once, not per tunnel)
        peers.map do |peer|
          size = ->(bytes) { bytes.to_i.zero? ? '' : ActiveSupport::NumberHelper.number_to_human_size(bytes) }
          seen = peer.last_handshake_at ? "#{ActionController::Base.helpers.time_ago_in_words(peer.last_handshake_at)} ago" : 'never'
          # the copy on the device lacking something (ConfigReminder): download it again
          config = peer.outdated?(routes[peer.node_id]) ? 'download again' : ''
          [ peer.wireguard_config.name, peer.node.name, peer.ipv4.to_s, seen, size.(peer.rx_bytes), size.(peer.tx_bytes), config ]
        end
      end

      # (the middle, above My access)
      d.table('Exit nodes', id: 'exit_nodes', order: 5, refresh: 30, admin: true,
              columns: [ 'Node', 'Endpoint', 'Synced', 'Connected', 'Devices', 'Error' ]) do
        connected = Node.connected_by_kind # (Connected: devices and servers behind NAT; Devices: users' alone)
        Node.order(:name).map do |node|
          synced = node.synced_at ? "#{ActionController::Base.helpers.time_ago_in_words(node.synced_at)} ago" : 'never'
          [ node.enabled ? node.name : "#{node.name} (disabled)", "#{node.endpoint}:#{node.listen_port}", synced, connected.fetch(node.id, {}).values.sum, connected.dig(node.id, :devices).to_i, node.sync_error ]
        end
      end
      # the last 30 days: users connected and each exit node's traffic, a day a
      # bar (app/models/usage_chart.rb: NodeUsage, WireguardSession)
      d.html('Usage', id: 'usage', order: 7, refresh: 900, admin: true) { UsageChart.html }
      # the release, Puma's workers and memory (app/models/app_status.rb)
      d.values('Version', id: 'version', area: :left, order: 20, refresh: 60, admin: true) { AppStatus.values }
      # each service running or not, its version (app/models/app_status.rb, as postgrid's)
      d.html('Services', id: 'services', area: :left, order: 22, refresh: 60, admin: true) { AppStatus.services }
      # the queue now (app/models/app_status.rb, as postgrid's)
      d.values('Background jobs', id: 'background_jobs', area: :left, order: 25, refresh: 30, admin: true) { AppStatus.background_jobs }

      # (the left, below Version)
      d.replication area: :left, order: 24 # (above Background jobs)
      d.sign_ins area: :left, order: 40
      # each table's size, the biggest first (the gem's, as postgrid's)
      d.database area: :right, limit: :none # (every table)
    end

    # The app's own alerts (app/models/vpn_alerts.rb; the gem's
    # Maintenance > Alerts, emailed to the site_email setting): a server
    # behind NAT's tunnel down, from the replicated handshakes (the
    # cluster's: checked on the primary), each node's own services or sync,
    # and the monitored servers it can't reach (checked on every node).
    # Replication's own alerts stay apart, emailed as config/replication.yml
    # says.
    config.alerts.kind :nat_tunnel_down, level: :critical
    config.alerts.kind :service_down, level: :critical, scope: :node
    config.alerts.kind :sync_failed, level: :critical, scope: :node
    config.alerts.check(:tunnels, every: 1.minute) { |now| VPNAlerts.tunnels(now) }
    config.alerts.check(:services, every: 1.minute, scope: :node) { |now| VPNAlerts.own_node(now) }
    # servers with a Monitor not answering an exit node (each node checks its own way to them)
    config.alerts.kind :server_unreachable, level: :critical, scope: :node, delay: 10.minutes
    config.alerts.check(:reachability, every: 1.minute, scope: :node) { |now| VPNAlerts.reachability(now, background: VPNAlerts.background_probe) } # (its probes in a thread: the replicator's loop not held)

    # `User` as a short name for VueScaffold::User in the app's code
    # (associations still say class_name: 'VueScaffold::User'); see the
    # README's "Integrating an app with existing users".
    # config.alias_user = 'User'
    # Short names for the gem's models, for the rails console only: the app's
    # code always says VueScaffold::User, VueScaffold::Group...
    config.aliases = { 'User' => :user, 'Group' => :group, 'Permission' => :permission, 'Membership' => :membership, 'Audit' => :audit }
  end
end
