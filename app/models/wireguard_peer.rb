# A config on one node: its tunnel addresses there (allocated from the node's
# subnets when made), its preshared key with the node, and the traffic the
# node last reported. The node's iptables rules match a user's device by
# these addresses.
#
# On screen, a device's Tunnels (scaffold :private): made by the system (one
# per node), never by hand; its owner reads them and downloads each one's
# WireGuard config (WireguardPeersController#download, the row's Download).
# A device's private key goes to its owner only, never to a site admin. A
# server behind NAT's tunnels: to whoever reaches the server (their groups'
# routes to its team), and to site admins.
class WireguardPeer < ApplicationRecord
  scaffold :private, :auditing

  # what a device's owner may do with its tunnels (delete: with the device)
  OWNER_PERMISSIONS = %w[read download delete].freeze

  belongs_to :wireguard_config, inverse_of: :wireguard_peers
  belongs_to :node, inverse_of: :wireguard_peers
  # (its connections: kept when it goes, for the history: the database sets them apart)
  has_many :wireguard_sessions, inverse_of: :wireguard_peer, dependent: nil

  encrypts :preshared_key

  # (its stats, written by NodeSync, skip callbacks; one replicated from
  # another node is picked up by the next minute's sync)
  after_commit { NodeSyncJob.request }

  before_validation :generate_preshared_key, on: :create, if: -> { preshared_key.blank? }
  before_validation :assign_addresses, on: :create, if: -> { ipv4.nil? && ipv6.nil? }

  validates :node_id, uniqueness: { scope: :wireguard_config_id }
  validate :addresses
  validate :not_a_nodes_own_config

  # (written by NodeSync and the downloads, skipping callbacks: no audit entry)
  def self.vs_untracked_columns = %w[last_handshake_at rx_bytes tx_bytes downloaded_at downloaded_digest downloaded_routes reminded_digest]

  def self.vs_config
    {
      label: 'Tunnels',
      menu: { name: 'devices.tunnels', parent: 'devices', label: 'Tunnels', icon: 'fa-route', order: 10 }, # (a user: their devices'; site admins: every one)
      list: { columns: %i[wireguard_config node ipv4 ipv6 last_handshake_at rx_bytes tx_bytes wireguard_sessions] },
      columns: {
        wireguard_config: { label: 'Device' },
        node: { label: 'Exit node' },
        last_handshake_at: { label: 'Last connected' },
        rx_bytes: { label: 'Sent' }, # (the node's received: what the device sent)
        tx_bytes: { label: 'Received' },
        wireguard_sessions: { label: 'Connections' }
      },
      includes: %i[node wireguard_config],
      secrets: %i[preshared_key],
      actions: {
        create: false, # (one per node, made with the device or the node)
        delete: false, # (with its device)
        # (asks download_ready first: no access, its message; else the
        # browser downloads it: app/frontend/entrypoints/scaffold.js)
        download: { type: :member, client: 'download_when_ready', permission: 'download', label: 'Download', icon: 'fa-download' },
        download_ready: { type: :member, menu: false, permission: 'download' },
        # (a device's tunnel as a QR code, for the WireGuard apps on phones to scan)
        qr_code: { type: :member, label: 'QR code', icon: 'fa-qrcode' }
      }
    }
  end

  def self.vs_download_actions = %w[download] # (a link the browser opens: the .conf file)

  # a device's tunnel only (a server's goes onto the server, not a phone),
  # to whoever may download it: its owner
  def self.qr_code_authorized_for?(user, record = nil, options = {})
    record ? record.wireguard_config&.device? && record.authorized_for?(user, 'download', options) : authorized_for?(user, 'download', options)
  end

  module ScaffoldActions
    # its config as a QR code (inline SVG, made here: the config never leaves
    # the response, which is no-store), audited and recorded as a download
    def action_qr_code
      return unauthorized unless @model.qr_code_authorized_for?(@user, @record)

      label = "QR code: #{@record.node.name}"
      if @record.wireguard_config.no_access?
        @json['_message_'] = { label:, text: ERB::Util.html_escape(WireguardConfig::NO_ACCESS), css_class: 'is-warning' }
        return respond(@json, :ok)
      end
      routes = @record.routes
      svg = WireguardPeer.qr_svg(@record.to_conf(routes))
      unless svg
        @json['_message_'] = { label:, text: 'Too much for a QR code (many servers): use Download instead', css_class: 'is-warning' }
        return respond(@json, :ok)
      end
      VueScaffold::Audit.generate(event: :security, item_type: @model.name, item_id: @record.id, message: 'wireguard_config_qr_shown',
                                  meta: { 'tunnel' => @record.to_label })
      @record.record_download!(routes) # (its owner's copy now: ConfigReminder)
      @json['_message_'] = { label:, text: %(<div class="has-text-centered">#{svg}</div><p>#{WireguardPeer.qr_note("the tunnel <strong>#{ERB::Util.h(@record.node.name)}</strong>")}</p>), css_class: 'is-info' }
      respond(@json, :ok)
    end

    # whether Download may go ahead: its link, or the reason not
    def action_download_ready
      if @record.wireguard_config.no_access?
        @json['_message_'] = { label: 'Download', text: ERB::Util.html_escape(WireguardConfig::NO_ACCESS), css_class: 'is-warning' }
      else
        @json['url'] = @model.vs_member_path('download', id: @record.id)
      end
      respond(@json, :ok)
    end
  end

  # text as a QR code, inline SVG (the gem's authenticator QR, sized up: a
  # config is long); nil when it can't hold it
  def self.qr_svg(text)
    require 'rqrcode_core'
    qr = RQRCodeCore::QRCode.new(text, level: text.bytesize > 1200 ? :l : :m)
    size = qr.modules.size
    # (each row's runs of dark cells as one rectangle: a long config's QR
    # code is large, cell by cell)
    cells = qr.modules.each_with_index.flat_map do |row, y|
      row.each_with_index.chunk_while { |(a, i), (b, j)| a == b && j == i + 1 }
         .filter_map { |run| "M#{run.first[1] + 4},#{y + 4}h#{run.size}v1h-#{run.size}z" if run.first[0] }
    end
    %(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 #{size + 8} #{size + 8}" width="360" height="360" style="max-width: 100%; height: auto" ) +
      %(role="img" aria-label="QR code" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="#{cells.join}"/></svg>)
  rescue RQRCodeCore::QRCodeRunTimeError, ArgumentError
    nil
  end

  # how to scan it (the dialog's note): named, as each tunnel is named
  def self.qr_note(naming)
    "In the WireGuard app on the phone: <strong>+</strong> › <strong>Create from QR code</strong> (iPhone, iPad) or <strong>Scan from QR code</strong> (Android), and name #{naming}. " \
      'It holds the device\'s private key: don\'t let others photograph it, and close this when done.'
  end

  # the download's rule (the menu, and the request: WireguardPeersController)
  def self.download_authorized_for?(user, record = nil, options = {})
    record ? record.authorized_for?(user, 'download', options) : authorized_for?(user, 'download', options)
  end

  # site admins: every tunnel; a user: their devices'
  def self.authorized_query(user, permission = 'read', options = {})
    return none unless WireguardConfig.signed_in?(user)
    user = WireguardConfig.acting(user)
    return unscoped if user.admin? && permission.to_s != 'download'
    return none unless OWNER_PERMISSIONS.include?(permission.to_s)

    own = WireguardConfig.devices.where(configurable_id: user.id)
    # (download: the servers' tunnels too, never another user's)
    own = own.or(user.admin? ? WireguardConfig.where(configurable_type: 'Server') : WireguardConfig.reachable_servers(user)) if permission.to_s == 'download'
    unscoped.joins(:wireguard_config).merge(own)
  end

  def self.authorized_for?(user, permission = 'read', options = {})
    WireguardConfig.signed_in?(user) && (WireguardConfig.acting(user).admin? || OWNER_PERMISSIONS.include?(permission.to_s))
  end

  # download: the device's owner, while it's active and the node enabled (a
  # server's tunnel: whoever reaches the server, and site admins)
  def authorized_for?(user, permission = 'read', options = {})
    return false unless WireguardConfig.signed_in?(user)

    user = WireguardConfig.acting(user)
    config = wireguard_config
    if permission.to_s == 'download'
      return false unless config&.active? && node&.enabled?

      return config.configurable_id == user.id if config.device?

      config.server? && (user.admin? || Server.accessible_by(user).exists?(config.configurable_id))
    else
      user.admin? || (OWNER_PERMISSIONS.include?(permission.to_s) && config&.device? && config.configurable_id == user.id)
    end
  end

  # config's new peer on node. Two made at once may pick the same address:
  # the second is refused (the unique index; with replication, the cluster's
  # unique claim: a :taken error), and picks again.
  def self.allocate!(config, node, attempts: 5)
    transaction(requires_new: true) { create!(wireguard_config: config, node:) }
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid => e
    raise if e.is_a?(ActiveRecord::RecordInvalid) && %i[ipv4 ipv6].none? { e.record.errors.of_kind?(it, :taken) }

    (attempts -= 1).positive? ? retry : raise
  end

  def to_label = "#{wireguard_config&.to_label} on #{node&.to_label}"

  # what this peer's tunnel routes: a device the servers its user may reach
  # now; a server its node's tunnel subnets (the users' traffic comes back)
  def routes
    if wireguard_config.device?
      self.class.device_routes(wireguard_config.configurable, [ node ])[node.id]
    else
      [ node.tunnel_ipv4, node.tunnel_ipv6 ].compact.map { self.class.cidr(it) }
    end
  end

  # a user's devices' routes on each of nodes, { node id => CIDRs }: the
  # servers they reach loaded once (the same for every device of theirs;
  # only their addresses behind NAT differ by node)
  def self.device_routes(user, nodes)
    servers = Server.accessible_by(user).includes(wireguard_config: :wireguard_peers).to_a
    nodes.uniq.to_h { |node| [ node.id, servers.flat_map { it.destinations_on(node) }.uniq ] }
  end

  # its wg-quick config: the device's (or server's) side of the tunnel to node
  def to_conf(routes = self.routes)
    config = wireguard_config
    interface, peer = conf_settings
    peer.insert(3, "AllowedIPs = #{(routes.map(&:to_s) + dns_routes).uniq.join(', ')}")
    "# #{config.to_label} via #{node.to_label}\n[Interface]\n#{interface.join("\n")}\n\n[Peer]\n#{peer.join("\n")}\n"
  end

  # all its config but its routes: [ the [Interface] lines, the [Peer] lines ]
  def conf_settings
    config = wireguard_config
    interface = [ "PrivateKey = #{config.private_key}", "Address = #{[ ipv4, ipv6 ].compact.map { self.class.cidr(it) }.join(', ')}" ]
    interface << "DNS = #{dns.join(', ')}" if config.device? && dns.present?
    interface << "MTU = #{node.mtu}" if node.mtu
    interface.concat(masquerade_hooks) if config.masquerade && config.server?
    peer = [ "PublicKey = #{node.public_key}", "PresharedKey = #{preshared_key}", "Endpoint = #{node.endpoint_with_port}" ]
    peer << "PersistentKeepalive = #{config.persistent_keepalive}" if config.persistent_keepalive
    [ interface, peer ]
  end

  # a device's DNS: the exit node's own resolver at its tunnel addresses, and
  # the zone to search (ssh alex-home), when it looks names up through the
  # VPN (vpn_dns); else the node's DNS servers
  def dns
    return node.dns unless wireguard_config.vpn_dns

    [ (node.address_ipv4 if ipv4), (node.address_ipv6 if ipv6) ].compact.map(&:to_s) + [ Rails.application.config.x.vpn.dns_zone ]
  end

  # the node's own addresses its DNS names (VPN names: its resolver),
  # routed into the tunnel: the device's routes are its servers alone, so
  # its lookups would go out of its own connection, to nothing
  def dns_routes
    [ ([ node.address_ipv4, 32 ] if ipv4), ([ node.address_ipv6, 128 ] if ipv6) ].compact
                                                                            .select { |address, _| dns.include?(address.to_s) }.map { |address, bits| "#{address}/#{bits}" }
  end

  # a server's masquerade (wg-quick, Linux): what comes in from this node's
  # tunnel subnet leaves through whichever interface isn't the tunnel (its
  # LAN's, whatever its name) as the server itself; forwarding on. Scoped to
  # the subnet, so a tunnel to another node, up beside it, keeps its own rule
  # when this one goes down. IPv6 too when both sides have it
  def masquerade_hooks
    families = [ ([ 'iptables', node.tunnel_ipv4, 'net.ipv4.ip_forward' ] if ipv4 && node.tunnel_ipv4),
                 ([ 'ip6tables', node.tunnel_ipv6, 'net.ipv6.conf.all.forwarding' ] if ipv6 && node.tunnel_ipv6) ].compact
    rules = ->(op) do
      families.flat_map do |tool, subnet, _|
        [ "#{tool} -#{op} FORWARD -i %i -j ACCEPT", "#{tool} -#{op} FORWARD -o %i -j ACCEPT",
          "#{tool} -t nat -#{op} POSTROUTING -s #{self.class.cidr(subnet)} ! -o %i -j MASQUERADE" ]
      end
    end
    [ "PostUp = #{(families.map { "sysctl -qw #{it[2]}=1" } + rules.('A')).join('; ')}", "PostDown = #{rules.('D').join('; ')}" ]
  end

  # ---- its owner's copy (ConfigReminder) ----

  # a digest of all its config but its routes: a change in it (a key, an
  # address, the endpoint, DNS, MTU) leaves the device's copy not working
  def settings_digest = Digest::SHA256.hexdigest((conf_settings.flatten + dns_routes).join("\n")) # (its DNS route with it: a copy without it resolves nothing)

  # downloaded now, with these routes (the ones in the file sent): the app's
  # own record, written for its owner (who may only read and download it)
  def record_download!(routes, now = Time.current)
    VueScaffold.trusted_write { update_columns(downloaded_at: now, downloaded_digest: settings_digest, downloaded_routes: routes.map(&:to_s)) }
  end

  # what its owner's copy lacks: :never (none downloaded from this app: an
  # imported user's), :settings (a key, an address, the endpoint... changed),
  # else the routes it's missing (access granted since); nil when it has it
  # all. Routes no longer granted are left in it: the node's rules block
  # them, the device still works.
  def missing(routes = nil)
    return :never unless downloaded_at
    return :settings unless downloaded_digest == settings_digest

    lacking = (routes || self.routes).map(&:to_s) - downloaded_routes
    lacking.presence
  end

  def outdated?(routes = nil) = !missing(routes).nil?

  # wg-quick names the interface after the file: at most 15 of [a-zA-Z0-9_=+.-]
  def conf_filename = "#{node.name}.conf" # (a node's name: at most 15 of [a-z0-9_], Node)

  private

  def generate_preshared_key = self.preshared_key = WireguardKey.generate_preshared_key

  def assign_addresses
    return unless node

    number = node.free_host_number
    return errors.add(:node, 'has no free tunnel address') unless number

    self.ipv4, self.ipv6 = node.addresses_at(number)
  end

  def addresses
    errors.add(:base, 'needs a tunnel address') unless ipv4 || ipv6
    return unless node

    { ipv4: node.tunnel_ipv4, ipv6: node.tunnel_ipv6 }.each do |column, subnet|
      address = self[column] or next
      inside = subnet&.include?(address) && address.prefix == (address.ipv4? ? 32 : 128) &&
               address != node.public_send(:"address_#{column}")
      errors.add(column, 'is not a free host address in the node\'s subnet') unless inside
    end
  end

  def not_a_nodes_own_config
    errors.add(:wireguard_config, 'is a node\'s own: it has no peers') if wireguard_config&.node?
  end
end
