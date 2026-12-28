# A WireGuard identity: a key pair, of a Node (its interface), a Server
# (behind NAT) or a VueScaffold::User (one per device, named). Every config
# but a node's is a peer of every node (wireguard_peers): a device has one
# tunnel per node, all with this key pair, each downloaded from its row in
# the device's Tunnels (WireguardPeer).
#
# Keys are made here when none is given (WireguardKey); the private key is
# kept encrypted (Active Record encryption) so a tunnel can be downloaded
# again, and out of the audit trail.
#
# The Devices screen (scaffold :private, the rules below): a user sees and
# handles their own devices (adds one by its name, renames it, makes new keys,
# disables or enables it, deletes it); site admins every config. An expiry
# and the networks behind a server are the admins' to set.
class WireguardConfig < ApplicationRecord
  scaffold :private, :auditing
  include NodeSyncTrigger

  CONFIGURABLE_TYPES = %w[Node Server VueScaffold::User].freeze
  DEFAULT_KEEPALIVE = 25 # seconds: keeps a peer behind NAT reachable
  # what an owner may do with their own devices
  OWNER_PERMISSIONS = %w[read create update delete regenerate].freeze
  # columns only site admins write (Enabled is the owner's too: a device they
  # couldn't enable again, they'd delete and make afresh)
  ADMIN_COLUMNS = %w[expires_at allowed_ips masquerade].freeze
  # its latest handshake on any node (Devices: Last connected sorted)
  LAST_CONNECTED_SQL = '(SELECT max(p.last_handshake_at) FROM wireguard_peers p WHERE p.wireguard_config_id = wireguard_configs.id)'
  # the owner's name (Devices: Owner searched, sorted)
  OWNER_NAME_SQL = "CASE wireguard_configs.configurable_type WHEN 'VueScaffold::User' THEN (SELECT u.name FROM admin.users u WHERE u.id = wireguard_configs.configurable_id) " \
                   "WHEN 'Server' THEN (SELECT s.name FROM servers s WHERE s.id = wireguard_configs.configurable_id) END"

  belongs_to :configurable, polymorphic: true
  has_many :wireguard_peers, inverse_of: :wireguard_config, dependent: :destroy
  has_many :nodes, through: :wireguard_peers

  encrypts :private_key

  scope :enabled, -> { where(enabled: true) }
  scope :active, -> { enabled.where('wireguard_configs.expires_at IS NULL OR wireguard_configs.expires_at > ?', Time.current) }
  scope :devices, -> { where(configurable_type: 'VueScaffold::User') }
  # the servers' configs with a network behind them overlapping network (a CIDR)
  scope :networks_overlapping, lambda { |network|
    where(configurable_type: 'Server').where('EXISTS (SELECT 1 FROM unnest(wireguard_configs.allowed_ips) n WHERE n && CAST(:network AS inet))', network: network.to_s)
  }

  # a new device is the signed-in user's (it's not a form field: nested under
  # a user or a server, the screen fills it in)
  before_validation(on: :create) { self.configurable ||= self.class.acting(Thread.current[:current_user]) }
  before_validation :generate_private_key, if: -> { private_key.blank? }
  before_validation :derive_public_key, if: :will_save_change_to_private_key?
  before_validation :default_keepalive, on: :create

  validates :configurable_type, inclusion: { in: CONFIGURABLE_TYPES }
  validates :name, presence: true, uniqueness: { scope: %i[configurable_type configurable_id] }, if: :device?
  validates :name, absence: true, unless: :device?
  validates :configurable_id, uniqueness: { scope: :configurable_type }, unless: :device? # one per node or server
  validates :public_key, uniqueness: true
  validates :persistent_keepalive, numericality: { only_integer: true, in: 1..65_535 }, allow_nil: true
  validate :keys
  validate :allowed_ips_for_servers_only
  validate :reached_servers_held, if: :server?
  before_destroy :keep_for_reached_servers, if: :server?
  validates :masquerade, absence: { message: 'is for servers only' }, unless: :server?
  validates :vpn_dns, absence: { message: 'is for devices only' }, unless: :device?
  validate :device_limit, on: :create, if: :device?

  after_create :provision_peers, unless: :node?
  # enabled again after being disabled for being stale (its owner's edit, or
  # an admin's): its idle time from now, warned afresh (DeviceHousekeeping)
  before_save :kept, if: -> { stale_disabled_at && will_save_change_to_enabled?(from: false, to: true) }
  # new keys: new preshared keys with every node too (the system's write)
  after_update :renew_preshared_keys, if: :saved_change_to_private_key?

  def self.vs_config
    {
      label: 'Devices',
      menu: [
        { name: 'devices', label: 'Devices', icon: 'fa-laptop', order: 200 }, # (Home 10, VPN 100, Devices 200, Security, Maintenance: db/seeds.rb)
        # the signed-in user's own devices, a site admin's too: the list searched for Mine (resettable)
        { name: 'devices.mine', parent: 'devices', label: 'My devices', icon: 'fa-user', order: 5, search: { mine: 'yes' } }
      ],
      list: { columns: %i[name configurable enabled expires_at last_connected config_status wireguard_peers], csv: %i[name configurable enabled expires_at last_connected config_status wireguard_peers updated_by updated_at] }, # (Download CSV: an inventory; the audits' count on screen alone)
      show: { columns: %i[name configurable enabled expires_at last_connected config_status vpn_dns public_key persistent_keepalive allowed_ips masquerade wireguard_peers] },
      create: { columns: %i[name enabled expires_at vpn_dns persistent_keepalive allowed_ips masquerade] },
      columns: {
        # (searched and sorted by its name: a user's, a server's)
        configurable: { label: 'Owner', search_sql: OWNER_NAME_SQL, sort_sql: OWNER_NAME_SQL },
        # (search only: the searcher's own devices, vs_search_mine; Home's My devices, the menu's Devices › My devices)
        mine: { label: 'Mine', search_ui: :select, options: { select: { 'yes' => 'Yes' } } }, # (value => label)
        wireguard_peers: { label: 'Tunnels' },
        config_status: { label: 'Config', description: 'Download again: the copy on the device lacks something (new servers, changed settings), as My tunnels on Home says' },
        last_connected: { label: 'Last connected', sort_sql: LAST_CONNECTED_SQL,
                          description: 'Its latest handshake on any exit node; stale when idle that long (DeviceHousekeeping), disabled later' },
        public_key: { label: 'Public key' },
        vpn_dns: { label: 'VPN names', description: "Servers by name (alex-home.#{Rails.application.config.x.vpn.dns_zone}): its DNS then goes through the exit node while connected. Download again after changing it" },
        masquerade: { description: 'Its download NATs the tunnels out to its LAN (wg-quick PostUp, Linux): the LAN sees this server, no routes back needed' }
      },
      search: { optional_columns: %i[mine] },
      secrets: %i[private_key],
      actions: {
        regenerate: { type: :member, permission: 'regenerate', confirm: true, label: 'New keys', icon: 'fa-key',
                      confirm_text: 'Its tunnels stop connecting until they are downloaded again.' },
        # (asks download_all_ready first: no access, its message; else the
        # browser downloads it: app/frontend/entrypoints/scaffold.js)
        download_all: { type: :member, client: 'download_when_ready', permission: 'download_all', label: 'Download all', icon: 'fa-file-archive' },
        download_all_ready: { type: :member, menu: false, permission: 'download_all' },
        # (every tunnel's QR code in one dialog, for a phone to scan one by one)
        qr_codes: { type: :member, label: 'QR codes', icon: 'fa-qrcode' },
        # (whether it reaches a server, and if not why: AccessCheck)
        **ChecksAccess::ACTION
      }
    }
  end

  # the tunnels of the servers user reaches (their groups' access grants)
  def self.reachable_servers(user) = unscoped.where(configurable_type: 'Server', configurable_id: Server.accessible_by(user).select(:id))

  def self.signed_in?(user) = user.is_a?(VueScaffold::User) && user.enabled

  # who the rules judge: the user an admin simulates, else the user (the gem
  # passes the admin, with simulated_user set; its own rules do the same)
  def self.acting(user) = (user.simulated_user if user.respond_to?(:simulated_user)) || user

  # (DeviceHousekeeping's marks)
  def self.vs_untracked_columns = %w[expiry_reminded stale_notified_at]

  def self.vs_download_actions = %w[download_all] # (a link the browser opens: a zip of its tunnels' .conf files)

  # the download's rule (the menu, and the request: WireguardConfigsController)
  def self.download_all_authorized_for?(user, record = nil, options = {})
    record ? record.authorized_for?(user, 'download_all', options) : authorized_for?(user, 'download_all', options)
  end

  # The Devices screen lists devices alone (a user's: theirs; site admins:
  # everyone's). A server's config is reached nested, from its Server row; a
  # node's own key pair is internal and listed nowhere.
  def self.vs_list_scope(nesting:, params:, **)
    nesting.present? ? nil : devices
  end

  # Mine (Home's My devices): the searcher's own devices alone, a site admin's too
  # ("not equals" Yes: everyone else's devices)
  def self.vs_search_mine(query, condition, user:)
    return query unless condition['value1'].to_s == 'yes'

    mine = signed_in?(user) ? query.devices.where(configurable_id: acting(user).id) : query.none
    condition['operator'] == 'not_equals' ? query.where.not(id: mine.select(:id)) : mine
  end

  # site admins: every config; a user: their own devices. Download all: what
  # a tunnel's download allows (WireguardPeer): a user their own devices and
  # the tunnels of the servers they reach (a server behind NAT: granted to
  # a group of theirs), an admin every server's too; never another user's
  def self.authorized_query(user, permission = 'read', options = {})
    return none unless signed_in?(user)
    user = acting(user)
    if permission.to_s == 'download_all'
      own = unscoped.devices.where(configurable_id: user.id)
      return own.or(user.admin? ? unscoped.where(configurable_type: 'Server') : reachable_servers(user))
    end
    return unscoped if user.admin?

    OWNER_PERMISSIONS.include?(permission.to_s) ? unscoped.devices.where(configurable_id: user.id) : none
  end

  # a device's, to whoever downloads it all: its owner (a server's goes onto the server)
  def self.qr_codes_authorized_for?(user, record = nil, options = {})
    record ? record.device? && record.authorized_for?(user, 'download_all', options) : authorized_for?(user, 'download_all', options)
  end

  # (a device they may read: its owner's, an administrator's)
  def self.access_check_authorized_for?(user, record = nil, options = {})
    record ? record.device? && record.authorized_for?(user, 'read') : signed_in?(user)
  end

  # signed-in users get the list, New and the actions (on their own devices)
  def self.authorized_for?(user, permission = 'read', options = {})
    return false unless signed_in?(user)
    user = acting(user)
    (user.admin? || OWNER_PERMISSIONS.include?(permission.to_s) || permission.to_s == 'download_all')
  end

  def authorized_for?(user, permission = 'read', options = {})
    return false unless self.class.signed_in?(user)
    user = self.class.acting(user)
    return downloadable_peers(user).any? if permission.to_s == 'download_all'
    return true if user.admin?

    OWNER_PERMISSIONS.include?(permission.to_s) && owned_by?(user)
  end

  # users read every column of their devices, and write all but the admins'
  def self.authorized_column_for?(user, permission, column)
    user = acting(user)
    return true if user.respond_to?(:admin?) && user.admin?

    permission.to_s == 'read' || !ADMIN_COLUMNS.include?(column.to_s)
  end

  # allowed_ips (and masquerade) are a server's networks behind it: on its
  # config's form alone; the name (which device) and VPN names a device's
  # (a server's tunnel is the server's: named after it, its name blank)
  # (made in the server's nested list, or a server's edited); a device's
  # routes come from its owner's access
  def self.vs_form_columns(_action, columns, record:, nesting:)
    server = record ? record.server? : nesting.is_a?(Hash) && nesting['parent'] == 'Server'
    server ? columns - %w[name vpn_dns] : columns - %w[allowed_ips masquerade]
  end

  # (a private model answers for its records too: the same rule)
  def authorized_column_for?(user, permission, column) = self.class.authorized_column_for?(user, permission, column)

  # the tunnels user may download (WireguardPeer's rule: active, its node enabled)
  def downloadable_peers(user) = wireguard_peers.includes(:node).select { it.authorized_for?(user, 'download') }.sort_by { it.node.name }

  # those tunnels' .conf files in one zip (the WireGuard apps import it whole)
  def to_zip(user)
    Zip::OutputStream.write_buffer do |zip|
      peers = downloadable_peers(user)
      # (a device's: its user's servers loaded once, for every node)
      by_node = WireguardPeer.device_routes(configurable, peers.map(&:node)) if device?
      peers.each do |peer|
        routes = by_node ? by_node[peer.node_id] : peer.routes
        zip.put_next_entry(peer.conf_filename)
        zip.write(peer.to_conf(routes))
        peer.record_download!(routes) # (its owner's copy now: ConfigReminder; a server's: its Tunnel check)
      end
    end.string
  end

  def zip_filename = "#{(device? ? name : to_label).to_s.gsub(/[^a-zA-Z0-9_.-]+/, '-').presence || 'wireguard'}.zip"

  # (New: not placed yet, it will be theirs; afterwards, a device of theirs)
  def owned_by?(user) = (new_record? && configurable_id.nil?) || (device? && configurable_id == self.class.acting(user).id)

  NO_ACCESS = 'No access yet: an administrator adds you to a group with access'

  # a device whose user reaches no server: its config would route nothing
  # (an empty AllowedIPs, which WireGuard refuses), so it isn't downloaded
  def no_access? = device? && Server.accessible_by(configurable).none?

  module ScaffoldActions
    include ChecksAccess::Actions

    # GET: the form picking the server (those the user may see); POST:
    # whether this device reaches it, step by step (AccessCheck)
    def action_access_check
      return unauthorized unless @model.access_check_authorized_for?(@user, @record)

      servers = Server.authorized_query(@user, 'read')
      unless @verb == 'POST'
        return access_check_panel(model: Server, query: servers, column: 'server', label: 'Server',
                                  description: 'Whether this device reaches it, and if not why', title: "Access check: what does #{@record.name} reach?")
      end

      server = servers.find_by(id: params['server_id']) or return access_check_refused('server_id', 'Pick a server')
      access_check_result(AccessCheck.new(user: @record.configurable, server:, device: @record))
    end

    # whether Download all may go ahead: its link, or the reason not
    def action_download_all_ready
      if @record.no_access?
        @json['_message_'] = { label: 'Download all', text: ERB::Util.html_escape(NO_ACCESS), css_class: 'is-warning' }
      else
        @json['url'] = @model.vs_member_path('download_all', id: @record.id)
      end
      respond(@json, :ok)
    end

    # each tunnel it may download as a QR code, named after its exit node,
    # in one dialog (WireguardPeer#action_qr_code's, for all): audited and
    # recorded as downloads
    def action_qr_codes
      return unauthorized unless @model.qr_codes_authorized_for?(@user, @record)

      label = "QR codes: #{@record.name}"
      if @record.no_access?
        @json['_message_'] = { label:, text: ERB::Util.html_escape(NO_ACCESS), css_class: 'is-warning' }
        return respond(@json, :ok)
      end
      peers = @record.downloadable_peers(@user)
      by_node = WireguardPeer.device_routes(@record.configurable, peers.map(&:node))
      codes = peers.map { |peer| [ peer, by_node[peer.node_id], WireguardPeer.qr_svg(peer.to_conf(by_node[peer.node_id])) ] }
      if codes.any? { |_, _, svg| svg.nil? }
        @json['_message_'] = { label:, text: 'Too much for a QR code (many servers): use Download all instead', css_class: 'is-warning' }
        return respond(@json, :ok)
      end
      VueScaffold::Audit.generate(event: :security, item_type: @model.name, item_id: @record.id, message: 'wireguard_configs_qr_shown',
                                  meta: { 'wireguard_device' => @record.to_label, 'tunnels' => peers.map { it.node.name }.join(', ') })
      codes.each { |peer, routes, _| peer.record_download!(routes) } # (its owner's copies now: ConfigReminder)
      sections = codes.map do |peer, _, svg|
        %(<p class="has-text-centered"><strong>#{ERB::Util.h(peer.node.name)}</strong></p><div class="has-text-centered">#{svg}</div>)
      end
      note = WireguardPeer.qr_note('each tunnel after the exit node above its code, then <strong>+</strong> again for the next')
      @json['_message_'] = { label:, text: %(<p>#{note}</p>#{sections.join('<hr>')}), css_class: 'is-info' }
      respond(@json, :ok)
    end

    def action_regenerate
      @record.regenerate_keys!
      @status = 'New keys made: download its tunnels again'
      @json['_refresh_'] = true
      respond(@json, :ok)
    end
  end

  # idle since: its latest handshake on any node, or when it was made or
  # enabled again (kept_at) if later (DeviceHousekeeping)
  def idle_since(last_handshake = wireguard_peers.maximum(:last_handshake_at)) = [ last_handshake, kept_at, created_at ].compact.max

  # what the copies on the device lack, tunnel by tunnel (its tunnels on the
  # enabled nodes): { node name => :never, :settings or the routes missing },
  # those up to date left out (My tunnels' download again)
  def config_gaps(routes = nil)
    peers = wireguard_peers.includes(:node).select { it.node.enabled }
    routes ||= WireguardPeer.device_routes(configurable, peers.map(&:node))
    peers.sort_by { it.node.name }.filter_map { |peer| (gap = peer.missing(routes[peer.node_id])) && [ peer.node.name, gap ] }.to_h
  end

  module ScaffoldColumns
    # the Devices list's Config: download again (which tunnels, why), not
    # downloaded yet, or nothing when its copies are up to date; each owner's
    # servers loaded once for the page
    def wireguard_config_config_status_column(record, _config)
      return { value: '', sort_value: 0 } unless record.device?
      return { value: 'no access', sort_value: 1, html: '<span class="has-text-grey">no access</span>' } if record.no_access?

      @config_routes ||= {}
      peers = record.wireguard_peers.includes(:node).select { it.node.enabled }
      routes = @config_routes[[ record.configurable_id, peers.map(&:node_id).sort ]] ||= WireguardPeer.device_routes(record.configurable, peers.map(&:node))
      gaps = record.config_gaps(routes)
      return { value: '', sort_value: 0 } if gaps.empty?

      why = gaps.map { |node, gap| "#{node}: #{gap == :never ? 'not downloaded' : (gap == :settings ? 'settings changed' : 'new servers')}" }.join(', ')
      text, css, rank = gaps.values.all?(:never) ? [ 'not downloaded', 'has-text-grey', 2 ] : [ 'download again', 'has-text-warning-dark', 3 ]
      { value: text, sort_value: rank, html: %(<span class="#{css}" title="#{ERB::Util.h(why)}">#{text}</span>) }
    end

    # the Devices list's Last connected: when, flagged stale, or disabled for it
    def wireguard_config_last_connected_column(record, _config)
      @last_handshakes ||= WireguardPeer.where(wireguard_config_id: Array(@records).map(&:id) | [ record.id ]).group(:wireguard_config_id).maximum(:last_handshake_at)
      seen = @last_handshakes[record.id]
      text = seen ? "#{ActionController::Base.helpers.time_ago_in_words(seen)} ago" : 'never'
      return { value: text, sort_value: seen.to_i } unless record.device?

      if record.stale_disabled_at
        note, css = 'disabled: stale', 'has-text-danger'
      elsif record.enabled && Time.current - record.idle_since(seen) >= DeviceHousekeeping.stale_after
        note, css = 'stale', 'has-text-warning-dark'
      end
      return { value: text, sort_value: seen.to_i } unless note

      { value: "#{text} (#{note})", sort_value: seen.to_i, html: %(#{ERB::Util.h(text)} <span class="#{css}">(#{note})</span>) }
    end
  end

  def node? = configurable_type == 'Node'
  def server? = configurable_type == 'Server'
  def device? = configurable_type == 'VueScaffold::User'

  def active? = enabled? && (expires_at.nil? || expires_at.future?)

  def to_label = device? ? "#{configurable&.to_label}: #{name}" : configurable&.to_label.to_s

  # its peer on node, made (with its addresses) when it has none yet
  def peer_on!(node) = wireguard_peers.find_by(node:) || WireguardPeer.allocate!(self, node)

  # a new key pair (a device lost or its config leaked), and new preshared
  # keys (after_update): its tunnels stop working until downloaded again
  def regenerate_keys! = update!(private_key: WireguardKey.generate_private_key)

  private

  def kept
    self.stale_disabled_at = nil
    self.stale_notified_at = nil
    self.kept_at = Time.current
  end

  def generate_private_key = self.private_key = WireguardKey.generate_private_key

  def derive_public_key
    self.public_key = WireguardKey.public_key(private_key) if WireguardKey.valid?(private_key)
  end

  def default_keepalive
    self.persistent_keepalive ||= DEFAULT_KEEPALIVE unless node?
  end

  def keys
    errors.add(:private_key, :invalid) unless WireguardKey.valid?(private_key)
  end

  # a user's peer routing more than its own addresses could send from
  # addresses the nodes' iptables rules don't know
  def allowed_ips_for_servers_only
    errors.add(:allowed_ips, 'are for servers only') if allowed_ips.present? && !server?
    # (a network behind a server inside an exit node's tunnel subnet: that node couldn't route to it)
    Array(allowed_ips).each do |network|
      cidr = self.class.cidr(network)
      Node.overlapping(cidr).order(:name).each { errors.add(:allowed_ips, "#{cidr} overlaps exit node #{it.name}'s tunnel subnet") }
      # (every node routes a network to one peer: a network another server
      # claims, or holding another server's address, would take its traffic;
      # whoever reaches them)
      self.class.networks_overlapping(cidr).where.not(id:).includes(:configurable).each do
        errors.add(:allowed_ips, "#{cidr} overlaps the networks behind server #{it.configurable&.name}")
      end
      # (a server reached through this tunnel: meant to be in its networks)
      held = Server.addressed_in(cidr)
      held = held.where.not(id: configurable_id).where('servers.via_server_id IS DISTINCT FROM ?', configurable_id) if server?
      held.order(:name).each do
        errors.add(:allowed_ips, "#{cidr} holds server #{it.name}'s address: its traffic would go into this tunnel")
      end
    end
  end

  # a server's tunnel: the servers reached through it (Server#via_server)
  # stay in its networks, and it stays while they're there
  def reached_servers_held
    networks = Array(allowed_ips).map { IPAddr.new(self.class.cidr(it)) }
    Server.where(via_server_id: configurable_id).order(:name).each do |server|
      [ server.ipv4, server.ipv6 ].compact.reject { |address| networks.any? { it.include?(address) && it.prefix <= address.prefix } }.each do
        errors.add(:allowed_ips, "must still hold #{self.class.cidr(it)}: server #{server.name} is reached through this tunnel")
      end
    end
  end

  def keep_for_reached_servers
    names = Server.where(via_server_id: configurable_id).order(:name).pluck(:name)
    return if names.empty?

    errors.add(:base, "#{names.join(', ')} #{names.size == 1 ? 'is' : 'are'} reached through this tunnel: change their Reached through first")
    throw :abort
  end

  def device_limit
    max = Rails.application.config.x.vpn.max_devices
    errors.add(:base, "#{max} devices is the most allowed: delete one first") if self.class.devices.where(configurable_id:).count >= max
  end

  def renew_preshared_keys
    wireguard_peers.each { it.update!(preshared_key: WireguardKey.generate_preshared_key) }
  end

  def provision_peers = Node.find_each { peer_on!(it) }
end
