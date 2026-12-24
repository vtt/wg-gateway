# A resource users reach through the VPN. Every exit node's public address is
# allowed in its firewall, so a node reaches it at its own ipv4 / ipv6; one
# behind NAT runs WireGuard as a peer of every node instead (its
# wireguard_config), and is reached at its tunnel addresses on each, and the
# networks behind it (its allowed_ips). It may be in teams (team_servers),
# several or none: it's reached only through them, by the groups with an
# access route to an enabled team it's in (in no team: by nobody).
#
# Read by the groups that may read one of its teams' links (a group granted
# read on a team and below it: the gem passes grants down belongs_to, and a
# server belongs to no team), as well as by its own grants (VPN:
# Administrators: every server).
class Server < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  has_many :team_servers, inverse_of: :server, dependent: :destroy
  has_many :teams, through: :team_servers
  has_one :wireguard_config, as: :configurable, dependent: :destroy # behind NAT only

  scope :enabled, -> { where(enabled: true) }
  # the servers whose own address overlaps network (a CIDR)
  scope :addressed_in, ->(network) { where('servers.ipv4 && CAST(:network AS inet) OR servers.ipv6 && CAST(:network AS inet)', network: network.to_s) }
  # the servers a user may reach now: in an enabled team one of their
  # groups has an active route to
  scope :accessible_by, lambda { |user|
    teams = Team.enabled.where(id: AccessRoute.active.granted_to(user).select(:team_id))
    enabled.where(id: TeamServer.where(team_id: teams.select(:id)).select(:server_id))
  }

  # the grants, plus the servers of the team links the user may read (the
  # same permission): a team's group reads its servers
  def self.authorized_query(user, permission = 'read', options = {})
    query = super
    return query unless permission.to_s == 'read' && WireguardConfig.signed_in?(user) && !WireguardConfig.acting(user).admin?

    links = TeamServer.authorized_query(user, permission)
    return query if VueScaffold.denied_query?(links)

    theirs = unscoped.where(id: links.select(:server_id))
    VueScaffold.denied_query?(query) ? theirs : query.or(theirs)
  end

  # its name in the exit nodes' resolver (VPN names: <dns_name>.<zone>), short
  # and of its own (the name describes it): DNS labels, lowercase letters,
  # digits and hyphens, dots between them; blank: none, not named
  DNS_NAME = /\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/
  normalizes :dns_name, with: ->(value) { value.strip.downcase.delete_suffix('.').presence }

  validates :name, presence: true, uniqueness: true
  validates :dns_name, format: { with: DNS_NAME, message: 'is lowercase letters, digits and hyphens (dots between parts), each part at most 63, not starting or ending with a hyphen' },
                       length: { maximum: 200 }, uniqueness: true, allow_nil: true
  validate :address_families

  def to_label = name

  def self.vs_config
    {
      menu: [
        { name: 'vpn', label: 'VPN', icon: 'fa-network-wired', order: 100 }, # (site admins, and the groups granted these models)
        { name: 'vpn.servers', parent: 'vpn', label: 'Servers', icon: 'fa-server', order: 10 }
      ],
      list: { columns: %i[name team_servers enabled ipv4 ipv6 dns_name description wireguard_config] },
      create: { columns: %i[name description enabled ipv4 ipv6 dns_name] },
      columns: {
        dns_name: { label: 'DNS name', description: "Short, for VPN names: alex-home is reached as alex-home.#{Rails.application.config.x.vpn.dns_zone} (or alex-home alone) on the devices that use them. Blank: no name" },
        team_servers: { label: 'Teams', description: 'The teams it is in: their routes reach it' },
        wireguard_config: { label: 'Tunnel (behind NAT)' }
      },
      # (its context menu: a tunnel for a server behind NAT; the column links
      # to an existing one only, so a new one is made here, then edited there)
      actions: {
        # (one row or the marked ones: a form picking the team; already in it: skipped)
        add_to_team: { type: :member, batch: true, label: 'Add to team', icon: 'fa-sitemap' },
        add_tunnel: { type: :member, label: 'Add tunnel (behind NAT)', icon: 'fa-network-wired', confirm: true, hidden: true,
                      confirm_text: 'Add a WireGuard tunnel for this server? It connects out to every exit node; set the networks behind it (allowed IPs) with Edit tunnel afterwards.' },
        # (the column's link opens the tunnel's Show only: its form from here)
        edit_tunnel: { type: :member, label: 'Edit tunnel (behind NAT)', icon: 'fa-network-wired', hidden: true },
        # (its config, for the server itself: whoever reaches the server, through
        # its team; a zip, one .conf per exit node, as a device's Download all)
        download_tunnel: { type: :member, client: 'download_when_ready', label: 'Download tunnel', icon: 'fa-file-archive', hidden: true },
        download_tunnel_ready: { type: :member, menu: false, hidden: true }
      }
    }
  end

  # (offered to whoever may put servers in teams, on the servers they may read;
  # each link checked again as any TeamServer create)
  def self.add_to_team_authorized_for?(user, record = nil, options = {})
    TeamServer.authorized_for?(user, 'create') && (record.nil? || record.authorized_for?(user, 'read'))
  end

  # (offered on a server with no tunnel yet, to whoever may make one: site admins)
  def self.add_tunnel_authorized_for?(user, record = nil, options = {})
    tunnel = WireguardConfig.new(configurable: record || new)
    (record.nil? || record.wireguard_config.nil?) && tunnel.authorized_for?(user, 'create')
  end

  # (offered on a server with a tunnel, to whoever may change it: site admins)
  def self.edit_tunnel_authorized_for?(user, record = nil, options = {})
    record.nil? ? WireguardConfig.authorized_for?(user, 'update') : !!record.wireguard_config&.authorized_for?(user, 'update')
  end

  def self.download_tunnel_authorized_for?(user, record = nil, options = {})
    record.nil? ? WireguardConfig.signed_in?(user) : !!record.wireguard_config&.authorized_for?(user, 'download_all')
  end

  def self.download_tunnel_ready_authorized_for?(...) = download_tunnel_authorized_for?(...)

  module ScaffoldActions
    # the browser downloads its tunnel's zip (WireguardConfigsController#download_all)
    def action_download_tunnel_ready
      return unauthorized unless @model.download_tunnel_authorized_for?(@user, @record)

      @json['url'] = WireguardConfig.vs_member_path('download_all', id: @record.wireguard_config.id)
      respond(@json, :ok)
    end

    # the tunnel's own edit form (its Update goes to the tunnel, as from its screen)
    def action_edit_tunnel
      return unauthorized unless @model.edit_tunnel_authorized_for?(@user, @record)

      tunnel = @record.wireguard_config
      form = VueScaffold::Handler.new(model: WireguardConfig, action: 'edit', params: ActionController::Parameters.new(id: tunnel.id, _id_: @record.id),
                                      session:, path: WireguardConfig.vs_member_path('edit', id: tunnel.id), verb: 'GET', user: @user, current_user:)
      result = form.prepare || form.perform('edit')
      @json.merge!(result.json) if result.json
      # (opened under this server's row: the client finds the row by the
      # panel's id, the tunnel's otherwise, on no row here, and showed nothing)
      panel = @json[:_panel_] || @json['_panel_']
      panel[panel.key?(:id) ? :id : 'id'] = @record.id if panel
      respond(@json, result.status)
    end

    # GET: the form picking the team (or its select, searched or paged); POST:
    # the servers put in it (its row, or the marked rows the form carries)
    def action_add_to_team
      ids = @record ? [ @record.id ] : Array(params['_batch_']).filter_map { it['id'] if it.respond_to?(:key?) }.presence || Array(params['server_ids'])
      servers = Server.where(id: ids).select { @model.add_to_team_authorized_for?(@user, it) }
      return unauthorized if servers.empty?
      return add_to_team_panel(servers) unless @verb == 'POST'

      team = Team.find_by(id: params['team_id'])
      unless team&.authorized_for?(@user, 'read')
        @json['errors'] = { 'team_id' => [ 'Pick a team' ] }
        return respond(@json, :not_acceptable)
      end
      added = servers.reject { team.team_servers.exists?(server_id: it.id) }.select do |server|
        link = TeamServer.new(team:, server:)
        link.authorized_for?(@user, 'create') && link.save
      end
      kept = servers.size - added.size
      @status = "Added to #{team.name}: #{added.size} server#{'s' unless added.size == 1}#{" (#{kept} already in it or not allowed)" if kept.positive?}"
      @json['_message_'] = { label: 'Add to team', text: ERB::Util.html_escape(@status), css_class: added.any? ? 'is-success' : 'is-info' }
      @json['_refresh_'] = true # (their Teams column)
      @json['_unmark_'] = true
      respond(@json, added.any? ? :created : :ok)
    end

    def action_add_tunnel
      return unauthorized unless @model.add_tunnel_authorized_for?(@user, @record)

      @record.create_wireguard_config! # (its keepalive: the default)
      @status = "Tunnel added to #{@record.name}: set its allowed IPs with Edit tunnel"
      @json['_message_'] = { label: 'Add tunnel', text: ERB::Util.html_escape(@status), css_class: 'is-success' }
      @json['_refresh_'] = true # (its column now links to the tunnel)
      respond(@json, :created)
    rescue ActiveRecord::RecordInvalid => e
      @json['_message_'] = { label: 'Add tunnel', text: ERB::Util.html_escape(e.record.errors.full_messages.to_sentence), css_class: 'is-danger' }
      respond(@json, :ok)
    end

    private

    # the team picked from those the user may read (the gem's select,
    # searched and paged); the servers named, and carried by the button
    def add_to_team_panel(servers)
      refreshed = params['_refresh_'].is_a?(String) ? (JSON.parse(params['_refresh_']) rescue {}) : {}
      team_id = refreshed['team'].then { it['value'] if it.is_a?(Hash) }
      options = refreshed.transform_values { it.is_a?(Hash) ? it : {} }
      choices = select_records(Team, Team.authorized_query(@user), value: team_id,
                                     search: select_search({ search: options.transform_values { it['search'] }.compact }, 'team_id'),
                                     offset: select_offset({ offset: options.transform_values { it['offset'] }.compact }, 'team_id'))
      names = servers.map(&:name).sort
      team = { 'batched' => nil, 'column' => 'team', 'label' => 'Team', 'value' => team_id, 'ui' => 'select',
               'options' => { 'description' => 'Its routes reach these servers too', 'required' => true, 'error' => nil, 'input' => false }.merge(choices).merge('column' => 'team_id'), 'validated' => true }
      list = { 'batched' => nil, 'column' => 'servers', 'label' => 'Servers', 'value' => names.join(', '), 'ui' => 'string',
               'options' => { 'description' => nil, 'required' => false, 'error' => nil, 'input' => false, 'column' => 'servers', 'readonly' => true }, 'validated' => true }
      path = @record ? @model.vs_member_path('add_to_team', id: @record.id) : @model.vs_member_path('add_to_team', id: 0)
      only = form_only
      @json['_panel_'] = {
        id: @record&.id, model: @model.name, path:, refresh_params: { server_ids: servers.map(&:id) },
        buttons: [ { label: I18n.t('scaffold.buttons.add', default: 'Add'), method: 'POST', url: path, primary: true, params: { server_ids: servers.map(&:id) } },
                   { label: I18n.t('scaffold.buttons.cancel'), cancel: true } ],
        components: [ team, list ].select { only.nil? || only.include?(it['column']) },
        label: names.size == 1 ? "Add #{names.first} to a team" : "Add #{names.size} servers to a team", groups: []
      }
      respond(@json, :ok)
    end
  end

  # where it is reached through node, as CIDRs: the routes in a download, the
  # destinations in the node's iptables rules
  def destinations_on(node)
    own = [ ipv4, ipv6 ]
    config = wireguard_config if wireguard_config&.enabled?
    peer = config&.wireguard_peers&.find { it.node_id == node.id }
    (own + [ peer&.ipv4, peer&.ipv6 ]).compact.map { self.class.cidr(it) } + Array(config&.allowed_ips).map { self.class.cidr(it) }
  end

  private

  def address_families
    errors.add(:ipv4, :invalid) if ipv4 && !ipv4.ipv4?
    errors.add(:ipv6, :invalid) if ipv6 && !ipv6.ipv6?
    # (inside an exit node's tunnel subnet: that node would send its traffic into the tunnel)
    { ipv4:, ipv6: }.each do |column, address|
      next unless address && errors[column].empty?

      Node.overlapping(self.class.cidr(address)).order(:name).each { errors.add(column, "is inside exit node #{it.name}'s tunnel subnet") }
      # (inside another server's networks: the nodes would send its traffic into that tunnel)
      WireguardConfig.networks_overlapping(self.class.cidr(address)).where.not(configurable_id: id).includes(:configurable).each do
        errors.add(column, "is inside the networks behind server #{it.configurable&.name}")
      end
    end
  end
end
