# A resource users reach through the VPN. Every exit node's public address is
# allowed in its firewall, so a node reaches it at its own ipv4 / ipv6; one
# behind NAT runs WireGuard as a peer of every node instead (its
# wireguard_config), and is reached at its tunnel addresses on each, and the
# networks behind it (its allowed_ips). Reached by the enabled, direct
# members of the groups granted its own `access` permission on it
# (VPNPermission: "Add to security group"; none: by nobody).
#
# A host on the network behind a server behind NAT may be a server of its
# own, reached through that server's tunnel (via_server): its own address
# inside the tunnel's networks (allowed_ips), reached there through every
# node while that tunnel is up and enabled. Its own name (VPN names), its own
# access grants (a group may reach it without the rest of the network behind
# the tunnel; the tunnel's own groups still reach every address in its
# networks, this one too) and its own Monitor. One level: a server reached
# through another has no tunnel of its own, and none is reached through it.
#
# Read by its own grants (VPN: Administrators: every server), and by the
# users who reach it (what My access lists them).
class Server < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  # the gem's grants on it (access, read, ...): deleted with it, kept with it
  # in the recycle bin, back when it's recovered
  has_many :permissions, as: :item, class_name: 'VueScaffold::Permission', dependent: :destroy
  # the groups whose members reach it (VPNPermission)
  has_many :access_grants, -> { where(name: VPNPermission::ACCESS, permissible_self: true) }, as: :item, class_name: 'VueScaffold::Permission'
  has_one :wireguard_config, as: :configurable, dependent: :destroy # behind NAT only
  belongs_to :via_server, class_name: 'Server', optional: true, inverse_of: :reached_servers # reached through its tunnel
  has_many :reached_servers, class_name: 'Server', foreign_key: :via_server_id, inverse_of: :via_server, dependent: :restrict_with_error, validate: false
  has_many :access_paths, -> { where(status: 'active') }, inverse_of: :server # (who reaches it now, and how: a view)

  scope :enabled, -> { where(enabled: true) }
  # what destinations_on reads, loaded once (its tunnel, the one it's reached through)
  scope :with_destinations, -> { includes(wireguard_config: :wireguard_peers, via_server: { wireguard_config: :wireguard_peers }) }
  # the servers whose own address overlaps network (a CIDR)
  scope :addressed_in, ->(network) { where('servers.ipv4 && CAST(:network AS inet) OR servers.ipv6 && CAST(:network AS inet)', network: network.to_s) }
  # the servers a user may reach now: enabled, granted to an enabled group
  # they're an enabled, direct member of (VPNPermission)
  scope :accessible_by, ->(user) { enabled.where(id: VueScaffold::Permission.access_granted_to(user).select(:item_id)) }

  # the grants, plus the servers the user reaches (My access lists them too)
  def self.authorized_query(user, permission = 'read', options = {})
    query = super
    return query unless permission.to_s == 'read' && WireguardConfig.signed_in?(user) && !WireguardConfig.acting(user).admin?

    theirs = unscoped.where(id: accessible_by(WireguardConfig.acting(user)).select(:id))
    VueScaffold.denied_query?(query) ? theirs : query.or(theirs)
  end

  # its name in the exit nodes' resolver (VPN names: <dns_name>.<zone>), short
  # and of its own (the name describes it): DNS labels, lowercase letters,
  # digits and hyphens, dots between them; blank: none, not named
  DNS_NAME = /\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/
  normalizes :dns_name, with: ->(value) { value.strip.downcase.delete_suffix('.').presence }

  # how each exit node checks it answers (VPNAlerts.reachability: an alert
  # when it doesn't, from that node): a ping, or a TCP connect to its
  # monitor_port; blank: not checked. Its own address only (behind NAT: the
  # tunnel's handshakes tell instead)
  enum :monitor, { ping: 'ping', tcp: 'tcp' }, prefix: true, validate: { allow_nil: true }
  normalizes :monitor, with: ->(value) { value.presence }
  before_validation { self.monitor_port = nil unless monitor_tcp? }

  validates :name, presence: true, uniqueness: true
  validates :monitor_port, presence: { message: 'is needed to check a TCP port' }, numericality: { only_integer: true, in: 1..65_535, allow_nil: true }, if: :monitor_tcp?
  validate :monitor_address, if: :monitor
  validates :dns_name, format: { with: DNS_NAME, message: 'is lowercase letters, digits and hyphens (dots between parts), each part at most 63, not starting or ending with a hyphen' },
                       length: { maximum: 200 }, uniqueness: true, allow_nil: true
  validate :address_families
  validate :reached_through, if: :via_server_id

  def to_label = name

  # what a node checks: [ address, port (nil: a ping) ] for each of its own
  # addresses in a family the node has (its public ipv4 / ipv6); none when
  # not monitored, or the node can't (an IPv6 server, a node without IPv6)
  # (reached through a tunnel: its addresses while that tunnel is up on the
  # node, through it, whatever the node's own families)
  def monitor_probes(node)
    return [] unless monitor && enabled

    addresses = via_server_id ? (destinations_on(node).any? ? [ ipv4, ipv6 ] : []) : [ (ipv4 if node.ipv4), (ipv6 if node.ipv6) ]
    addresses.compact.select { it.prefix == (it.ipv4? ? 32 : 128) }.map { [ it.to_s, monitor_port ] }
  end

  def monitor_label = monitor_tcp? ? "TCP port #{monitor_port}" : monitor_ping? ? 'ping' : nil

  # a tunnel behind NAT down on a node: no handshake for this long (the
  # server's keepalive renews it every 2 minutes; the nodes record it every
  # NodeSync::STATS_EVERY, so less would flag tunnels that are up)
  TUNNEL_DOWN_AFTER = 15.minutes
  # a node not synced for this long isn't judged (it's down itself, and
  # replication's alerts say so): its handshakes are stale, not the tunnel.
  # synced_at is its last apply: on a change, else every
  # NodeSync::FULL_APPLY_EVERY, so up to an hour old on a node that's up
  NODE_STALE_AFTER = NodeSync::FULL_APPLY_EVERY + 15.minutes

  # its tunnel on each enabled exit node: [ [ its peer there, :up, :down or
  # :never ] ], the nodes not syncing left out; nil when it has no tunnel,
  # or it or the tunnel is disabled
  def tunnel_states(now = Time.current)
    config = wireguard_config
    return nil unless enabled && config&.enabled?

    config.wireguard_peers.includes(:node).select { it.node.enabled && it.node.synced_at && it.node.synced_at > now - NODE_STALE_AFTER }
          .sort_by { it.node.name }.map do |peer|
      seen = peer.last_handshake_at
      [ peer, seen.nil? ? :never : (seen > now - TUNNEL_DOWN_AFTER ? :up : :down) ]
    end
  end

  # the nodes its tunnel is down on, having connected through them before
  # (the alert: app/models/vpn_alerts.rb); never connected: being
  # set up, not down
  def tunnel_down_on(now = Time.current) = Array(tunnel_states(now)).select { |_, state| state == :down }.map { |peer, _| peer.node }

  # the Servers list's Tunnel up column (a server behind NAT; one reached
  # through it, its tunnel's state, "through <it>: ...")
  module ScaffoldColumns
    # the groups granted access, by name (a disabled grant or group: marked);
    # the page's servers' at once
    def server_security_groups_column(record, _config)
      @server_groups ||= VueScaffold::Permission.access_grants.where(item_id: Array(@records).map(&:id) | [ record.id ]).joins(:group)
                                                .order('groups.name').pluck(:item_id, 'groups.name', Arel.sql('permissions.enabled AND groups.enabled'))
                                                .group_by(&:first)
      names = @server_groups.fetch(record.id, []).map { |_, name, on| on ? name : "#{name} (disabled)" }
      { value: names.join(', '), sort_value: names.join(', ').downcase }
    end

    # its address, colored by its Monitor: green while every exit node gets an
    # answer, red while one doesn't (its server_unreachable alerts open: the
    # nodes and since when on the pointer); no Monitor: as it is. The page's
    # alerts at once
    def server_ipv4_column(record, _config)
      value = VueScaffold::Model.client_value(Server, 'ipv4', record.ipv4)
      return { value: value } if record.monitor.blank? || value.blank?

      # (server_unreachable:<server id>:<node>: VPNAlerts.reachability)
      @server_unanswered ||= VueScaffold::Alert.open.where(kind: 'server_unreachable').order(:key).pluck(:key, :opened_at)
                                               .map { |key, at| [ *key.split(':', 3).drop(1), at ] }.group_by(&:first)
      down = @server_unanswered.fetch(record.id, [])
      ago = ->(at) { "#{ActionController::Base.helpers.time_ago_in_words(at)} ago" }
      css, tooltip = down.empty? ? [ 'has-text-success', "Answering its Monitor (#{record.monitor_label}) from every exit node" ] :
                                   [ 'has-text-danger', "Not answering its Monitor (#{record.monitor_label}) from #{down.map { |_, node, at| "#{node} (since #{ago.(at)})" }.join(', ')}" ]
      { value:, html: %(<span class="#{css}" title="#{ERB::Util.h(tooltip)}">#{ERB::Util.h(value)}</span>) }
    end

    # whether it has a tunnel (behind NAT): a checkbox, the page's at once
    def server_nat_tunnel_column(record, _config)
      @server_tunnels ||= WireguardConfig.where(configurable_type: 'Server', configurable_id: Array(@records).map(&:id) | [ record.id ]).pluck(:configurable_id).to_set
      tunnel = @server_tunnels.include?(record.id)
      { value: tunnel, sort_value: tunnel ? 1 : 0 }
    end

    # (its Show: the gem shows a hook's value as text)
    def server_nat_tunnel_show_column(record, _config) = record.wireguard_config ? 'Yes' : 'No'

    def server_tunnel_status_column(record, _config)
      if (via = record.via_server)
        cell = server_tunnel_status_column(via, _config)
        text = "through #{via.name}: #{cell[:value].presence || 'no tunnel'}"
        css, tooltip = cell[:html].to_s.then { [ it[/class="([^"]*)"/, 1], it[/title="([^"]*)"/, 1] ] }
        return { value: text, sort_value: cell[:sort_value], html: %(<span#{%( class="#{css}") if css}#{%( title="#{tooltip}") if tooltip}>#{ERB::Util.h(text)}</span>) }
      end

      states = record.tunnel_states
      return { value: '', sort_value: 0 } if states.nil?
      return { value: 'no exit node', sort_value: 0 } if states.empty?

      ago = ->(peer) { peer.last_handshake_at ? "#{ActionController::Base.helpers.time_ago_in_words(peer.last_handshake_at)} ago" : 'never' }
      tooltip = ERB::Util.h(states.map { |peer, _| "#{peer.node.name}: #{ago.(peer)}" }.join(', '))
      down = states.reject { |_, state| state == :up }
      text, css, rank =
        if down.empty? then [ "up (#{states.size}/#{states.size})", nil, 3 ]
        elsif states.all? { |_, state| state == :never } then [ 'never connected', 'has-text-grey', 1 ]
        else [ "down: #{down.map { |peer, _| "#{peer.node.name} (#{ago.(peer)})" }.join(', ')}", 'has-text-danger', 2 ]
        end
      { value: text, sort_value: rank, html: %(<span#{%( class="#{css}") if css} title="#{tooltip}">#{ERB::Util.h(text)}</span>) }
    end
  end

  # Tunnel (NAT) searched: Yes, the servers behind NAT (a tunnel of their
  # own); No, the rest; "not equals" the other way round
  def self.vs_search_nat_tunnel(query, condition, user: nil)
    tunnel = { 'yes' => true, 'no' => false }[condition['value1'].to_s]
    return query if tunnel.nil?

    tunnel = !tunnel if condition['operator'] == 'not_equals'
    tunnels = WireguardConfig.unscoped.where(configurable_type: 'Server').select(:configurable_id)
    tunnel ? query.where(id: tunnels) : query.where.not(id: tunnels)
  end

  def self.vs_config
    {
      menu: [
        { name: 'vpn', label: 'VPN', icon: 'fa-network-wired', order: 100 }, # (site admins, and the groups granted these models)
        { name: 'vpn.servers', parent: 'vpn', label: 'Servers', icon: 'fa-server', order: 10 }
      ],
      permissions: [ VPNPermission::ACCESS ], # (who reaches it: VPNPermission)
      list: { columns: %i[name description enabled security_groups ipv4 ipv6 dns_name via_server nat_tunnel tunnel_status monitor access_paths], hidden: %i[ipv6], permissions: false }, # (IPv6: hidden until a person ticks it on in Columns; the gem's Permissions column: Security groups says who reaches it, VueScaffold::Permission's own screen the rest)
      create: { columns: %i[name description enabled ipv4 ipv6 via_server dns_name monitor monitor_port] },
      # (the text box: its free text, and its addresses as text, 10.0.2.15 or
      # 10.0.2.0/24, a part of one matching too; Monitor, an enumeration, in
      # the advanced search)
      search: { text: %i[name description dns_name ipv4 ipv6] },
      columns: {
        via_server: { label: 'Reached through', description: 'A host on the network behind a server behind NAT: that server, whose tunnel reaches it. ' \
                                                              'Its address must be in the networks behind that tunnel (Edit tunnel: Allowed IPs). Blank: reached directly' },
        monitor: { label: 'Monitor', description: 'Each exit node checks it answers, every minute: a ping, or a TCP connect to the port below. ' \
                                                  'An alert (Maintenance › Alerts) when it stops answering a node. Blank: not checked',
                   options: { select: { 'ping' => 'Ping', 'tcp' => 'TCP port' } } },
        monitor_port: { label: 'Monitor port', description: 'TCP only: a port it accepts connections on from the exit nodes (22, 443)' },
        dns_name: { label: 'DNS name', description: "Short, for VPN names: alex-home is reached as alex-home.#{Rails.application.config.x.vpn.dns_zone} (or alex-home alone) on the devices that use them. Blank: no name" },
        security_groups: { label: 'Security groups', description: 'The groups granted access to it: their enabled members reach it (Add to / Remove from security group)' },
        # (a column of its own, not the association: the list shows an association's value as text, never as a checkbox)
        nat_tunnel: { label: 'Tunnel (NAT)', ui: 'checkbox', search_ui: :select, options: { select: { 'yes' => 'Yes', 'no' => 'No' } }, # (searched: vs_search_nat_tunnel)
                      description: 'Behind NAT: it has a WireGuard tunnel to the exit nodes (Add tunnel, Edit tunnel, Download tunnel on its menu)' },
        access_paths: { label: 'Reached by', description: 'The ways users reach it now (VPN › User access): each user, through each group; the count opens them' },
        tunnel_status: { label: 'Tunnel up', description: "Behind NAT: its tunnel to each exit node, down when no handshake for #{TUNNEL_DOWN_AFTER.inspect}" }
      },
      # (its context menu: a tunnel for a server behind NAT, made and edited
      # here; the Tunnel (NAT) column only says whether it has one)
      actions: {
        # (one row or the marked ones: a form picking the group; access
        # granted already: skipped)
        add_to_group: { type: :member, batch: true, label: 'Add to security group', icon: 'fa-users' },
        # (the grants of the group picked on them taken back)
        remove_from_group: { type: :member, batch: true, label: 'Remove from security group', icon: 'fa-user-minus' },
        add_tunnel: { type: :member, label: 'Add tunnel (behind NAT)', icon: 'fa-network-wired', confirm: true, hidden: true,
                      confirm_text: 'Add a WireGuard tunnel for this server? It connects out to every exit node; set the networks behind it (allowed IPs) with Edit tunnel afterwards.' },
        # (its form)
        edit_tunnel: { type: :member, label: 'Edit tunnel (behind NAT)', icon: 'fa-network-wired', hidden: true },
        # (its config, for the server itself: whoever reaches the server, through
        # a group of theirs; a zip, one .conf per exit node, as a device's Download all)
        download_tunnel: { type: :member, client: 'download_when_ready', label: 'Download tunnel', icon: 'fa-file-archive', hidden: true },
        download_tunnel_ready: { type: :member, menu: false, hidden: true },
        # (what its tunnel lacks, step by step: never connected, or down on a node)
        tunnel_check: { type: :member, label: 'Tunnel check', icon: 'fa-stethoscope', hidden: true },
        # (whether a user reaches it, and if not why: AccessCheck)
        **ChecksAccess::ACTION
      }
    }
  end

  # (offered to whoever may grant permissions to some group, on the servers
  # they may read; each grant checked again as any permission's create)
  def self.add_to_group_authorized_for?(user, record = nil, options = {})
    grant_groups(user).exists? && (record.nil? || record.authorized_for?(user, 'read'))
  end

  # (the same: each grant checked again as any permission's delete)
  def self.remove_from_group_authorized_for?(...) = add_to_group_authorized_for?(...)

  # the groups user may grant to: site admins any but Anonymous, group
  # admins those below the groups they administer (the gem's rule)
  def self.grant_groups(user)
    return VueScaffold::Group.none unless WireguardConfig.signed_in?(user)

    user = WireguardConfig.acting(user)
    groups = VueScaffold::Group.unscoped.where.not(id: VueScaffold::Models::Group::ANONYMOUS_ID)
    user.admin? ? groups : groups.where(id: user.subordinate_group_ids)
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

  # (on a server with a tunnel: whoever downloads it or changes it)
  def self.tunnel_check_authorized_for?(user, record = nil, options = {})
    return WireguardConfig.signed_in?(user) if record.nil?

    record.wireguard_config.present? && (download_tunnel_authorized_for?(user, record) || edit_tunnel_authorized_for?(user, record))
  end

  # (on a server they may read, to whoever may see some user: site admins,
  # a group admin for the servers they read and the users they see)
  def self.access_check_authorized_for?(user, record = nil, options = {})
    return false unless WireguardConfig.signed_in?(user)
    return false if VueScaffold.denied_query?(VueScaffold::User.authorized_query(user, 'read'))

    record.nil? || record.authorized_for?(user, 'read')
  end

  module ScaffoldActions
    include ChecksAccess::Actions

    # its tunnel's checklist (Server#tunnel_checklist), each step passed or
    # what to do about it
    def action_tunnel_check
      return unauthorized unless @model.tunnel_check_authorized_for?(@user, @record)

      steps = @record.tunnel_checklist
      @json['_message_'] = { label: "Tunnel check: #{@record.name}", text: ChecksAccess.checklist_html(steps), css_class: ChecksAccess.checklist_css(steps) }
      respond(@json, :ok)
    end

    # GET: the form picking the user (those the user may see); POST: whether
    # they reach this server, step by step (AccessCheck)
    def action_access_check
      return unauthorized unless @model.access_check_authorized_for?(@user, @record)

      users = VueScaffold::User.authorized_query(@user, 'read')
      unless @verb == 'POST'
        return access_check_panel(model: VueScaffold::User, query: users, column: 'user', label: 'User',
                                  description: 'Whether they reach it, and if not why', title: "Access check: who reaches #{@record.name}?")
      end

      user = users.find_by(id: params['user_id']) or return access_check_refused('user_id', 'Pick a user')
      access_check_result(AccessCheck.new(user:, server: @record))
    end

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

    # GET: the form picking the group (or its select, searched or paged);
    # POST: access granted to it on the servers (its row, or the marked
    # rows the form carries): an `access` permission on each
    def action_add_to_group
      servers = group_action_servers(:add_to_group_authorized_for?) or return unauthorized
      return group_action_panel(servers, 'add_to_group') unless @verb == 'POST'

      group = @model.grant_groups(@user).find_by(id: params['group_id']) or return group_action_refused
      added = servers.reject { group.permissions.exists?(name: VPNPermission::ACCESS, item_type: 'Server', item_id: it.id) }.select do |server|
        grant = VueScaffold::Permission.new(group:, name: VPNPermission::ACCESS, item: server, permissible_self: true, enabled: true,
                                            description: "Reaches #{server.name}")
        grant.authorized_for?(@user, 'create') && grant.save
      end
      group_action_done('Add to security group', "Added to #{group.name}", added, servers)
    end

    # GET: the form picking the group, of those granted access on them;
    # POST: their grants taken back
    def action_remove_from_group
      servers = group_action_servers(:remove_from_group_authorized_for?) or return unauthorized
      return group_action_panel(servers, 'remove_from_group') unless @verb == 'POST'

      group = @model.grant_groups(@user).find_by(id: params['group_id']) or return group_action_refused
      grants = VueScaffold::Permission.unscoped.where(group:, name: VPNPermission::ACCESS, item_type: 'Server', item_id: servers.map(&:id)).index_by(&:item_id)
      removed = servers.select do |server|
        grant = grants[server.id]
        grant&.authorized_for?(@user, 'delete') && grant.destroy
      end
      group_action_done('Remove from security group', "Removed from #{group.name}", removed, servers)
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

    # its row, or the marked ones (the form carries their ids), those the
    # user may act on; nil: none
    def group_action_servers(rule)
      ids = @record ? [ @record.id ] : Array(params['_batch_']).filter_map { it['id'] if it.respond_to?(:key?) }.presence || Array(params['server_ids'])
      Server.where(id: ids).select { @model.public_send(rule, @user, it) }.presence
    end

    def group_action_refused
      @json['errors'] = { 'group_id' => [ 'Pick a group' ] }
      respond(@json, :not_acceptable)
    end

    def group_action_done(label, done, changed, servers)
      kept = servers.size - changed.size
      skipped = label.start_with?('Add') ? 'access granted already or not allowed' : 'no access granted or not allowed'
      @status = "#{done}: #{changed.size} server#{'s' unless changed.size == 1}#{" (#{kept} #{skipped})" if kept.positive?}"
      @json['_message_'] = { label:, text: ERB::Util.html_escape(@status), css_class: changed.any? ? 'is-success' : 'is-info' }
      @json['_refresh_'] = true # (their Security groups column)
      @json['_unmark_'] = true
      respond(@json, changed.any? ? :created : :ok)
    end

    # the group picked (the gem's select, searched and paged): to add, any
    # the user may grant to; to remove, those granted access on these
    # servers; the servers named, and carried by the button
    def group_action_panel(servers, action)
      refreshed = params['_refresh_'].is_a?(String) ? (JSON.parse(params['_refresh_']) rescue {}) : {}
      group_id = refreshed['group'].then { it['value'] if it.is_a?(Hash) }
      options = refreshed.transform_values { it.is_a?(Hash) ? it : {} }
      adding = action == 'add_to_group'
      groups = @model.grant_groups(@user)
      groups = groups.where(id: VueScaffold::Permission.access_grants.where(item_id: servers.map(&:id)).select(:group_id)) unless adding
      choices = select_records(VueScaffold::Group, groups, value: group_id,
                                                   search: select_search({ search: options.transform_values { it['search'] }.compact }, 'group_id'),
                                                   offset: select_offset({ offset: options.transform_values { it['offset'] }.compact }, 'group_id'))
      names = servers.map(&:name).sort
      group = { 'batched' => nil, 'column' => 'group', 'label' => 'Security group', 'value' => group_id, 'ui' => 'select',
                'options' => { 'description' => adding ? 'Its enabled members reach these servers' : 'Its members no longer reach these servers through it',
                               'required' => true, 'error' => nil, 'input' => false }.merge(choices).merge('column' => 'group_id'), 'validated' => true }
      list = { 'batched' => nil, 'column' => 'servers', 'label' => 'Servers', 'value' => names.join(', '), 'ui' => 'string',
               'options' => { 'description' => nil, 'required' => false, 'error' => nil, 'input' => false, 'column' => 'servers', 'readonly' => true }, 'validated' => true }
      path = @model.vs_member_path(action, id: @record&.id || 0)
      only = form_only
      what = names.size == 1 ? names.first : "#{names.size} servers"
      @json['_panel_'] = {
        id: @record&.id, model: @model.name, path:, refresh_params: { server_ids: servers.map(&:id) },
        buttons: [ { label: adding ? I18n.t('scaffold.buttons.add', default: 'Add') : I18n.t('scaffold.buttons.remove', default: 'Remove'),
                     method: 'POST', url: path, primary: true, params: { server_ids: servers.map(&:id) } },
                   { label: I18n.t('scaffold.buttons.cancel'), cancel: true } ],
        components: [ group, list ].select { only.nil? || only.include?(it['column']) },
        label: adding ? "Add #{what} to a security group" : "Remove #{what} from a security group", groups: []
      }
      respond(@json, :ok)
    end
  end

  # Its tunnel step by step, for one never connected or down on a node:
  # [ [ :ok, :fail, :warn or :info, the step, a hint (HTML) or nil ] ]. The
  # server, its tunnel, its downloaded copy (each node's, its settings: the
  # app records each download), then each exit node's handshake, and its
  # security groups (connected, but reached by nobody). nil without a tunnel.
  def tunnel_checklist(now = Time.current)
    config = wireguard_config or return nil
    h = ->(text) { ERB::Util.h(text) }
    ago = ->(time) { "#{ActionController::Base.helpers.time_ago_in_words(time, from_time: now)} ago" }
    steps = []
    steps << (enabled ? [ :ok, 'Server enabled', nil ] : [ :fail, 'Server disabled', 'The exit nodes leave its tunnel out: <strong>Edit</strong> it and tick <strong>Enabled</strong>.' ])
    steps << if !config.enabled then [ :fail, 'Tunnel disabled', '<strong>Edit tunnel (behind NAT)</strong> and tick <strong>Enabled</strong>.' ]
             elsif config.expires_at && config.expires_at <= now then [ :fail, "Tunnel expired #{ago.(config.expires_at)}", '<strong>Edit tunnel (behind NAT)</strong>: a later <strong>Expires at</strong>, or none.' ]
             else [ :ok, 'Tunnel enabled', nil ]
             end

    nodes = Node.order(:name).to_a
    peers = config.wireguard_peers.includes(:node).index_by(&:node_id)
    live = nodes.select(&:enabled).filter_map { peers[it.id] }
    connected = live.any?(&:last_handshake_at)
    downloaded = live.select(&:downloaded_at)
    redownload = 'Choose <strong>Download tunnel</strong> on its menu again, copy the <code>.conf</code> files to <code>/etc/wireguard/</code> on the server and restart its tunnels.'
    steps << if downloaded.empty?
               # (downloads before the app recorded them: in the audit trail alone, the copy's settings unknown)
               audited = VueScaffold::Audit.where(item_type: 'WireguardConfig', item_id: config.id, message: 'wireguard_configs_downloaded')
                                           .or(VueScaffold::Audit.where(item_type: 'WireguardPeer', item_id: peers.values.map(&:id), message: 'wireguard_config_downloaded'))
                                           .maximum(:created_at)
               if audited then [ connected ? :info : :warn, "Downloaded #{ago.(audited)} (whether that copy is up to date wasn't recorded then)", (redownload unless connected) ]
               elsif connected then [ :info, 'No download of its tunnel recorded (downloaded before downloads were recorded)', nil ]
               else [ :fail, 'Its tunnel was never downloaded', 'Choose <strong>Download tunnel</strong> on its menu: a zip with one <code>.conf</code> per exit node, for the server.' ]
               end
             elsif (stale = downloaded.reject { it.missing.nil? }).any?
               [ :fail, "Its copy for #{stale.map { it.node.name }.join(', ')} is out of date: keys or settings changed since it was downloaded", redownload ]
             elsif (lacking = live - downloaded).any? && !connected
               [ :fail, "No copy downloaded for #{lacking.map { it.node.name }.join(', ')}", redownload ]
             else
               [ :ok, "Downloaded #{ago.(downloaded.map(&:downloaded_at).max)}", nil ]
             end

    nodes.each do |node|
      peer = peers[node.id]
      unless node.enabled
        steps << [ :info, "#{node.name}: exit node disabled, left out", nil ]
        next
      end
      if peer.nil?
        steps << [ :warn, "#{node.name}: no tunnel there yet", 'Its peers are made when the node is added: wait a minute for the node to sync.' ]
        next
      end
      unless node.synced_at && node.synced_at > now - NODE_STALE_AFTER && node.sync_error.blank?
        steps << [ :warn, "#{node.name}: exit node not syncing (#{node.sync_error.presence || (node.synced_at ? "last synced #{ago.(node.synced_at)}" : 'never synced')})",
                   'What it sees is unknown: <strong>Exit nodes</strong> shows why.' ]
        next
      end
      unit = "wg-quick@#{node.name}"
      seen = peer.last_handshake_at
      steps << if seen && seen > now - TUNNEL_DOWN_AFTER
                 [ :ok, "#{node.name}: connected (handshake #{ago.(seen)})", nil ]
               elsif seen
                 [ :fail, "#{node.name}: down (last handshake #{ago.(seen)})",
                   "On the server: <code>sudo systemctl status #{h.(unit)}</code> and <code>sudo wg show #{h.(node.name)}</code>; it must still reach <code>#{h.(node.endpoint)}:#{node.listen_port}</code> over UDP." ]
               else
                 [ :fail, "#{node.name}: never connected",
                   "On the server: <code>sudo systemctl enable --now #{h.(unit)}</code> (its <code>#{h.(peer.conf_filename)}</code> in <code>/etc/wireguard/</code>), then <code>sudo wg show #{h.(node.name)}</code> shows a <em>latest handshake</em>. " \
                   "It connects out to <code>#{h.(node.endpoint)}:#{node.listen_port}</code> over UDP: a firewall there must let that out." ]
               end
    end

    groups = VueScaffold::Group.where(id: access_grants.where(enabled: true).select(:group_id)).where(enabled: true).order(:name).pluck(:name)
    steps << (groups.any? ? [ :ok, "Reached through #{groups.join(', ')}", nil ]
                          : [ :warn, 'No security group has access: connected or not, nobody reaches it', 'Choose <strong>Add to security group</strong> on its menu.' ])
    steps
  end

  # its addresses as its users reach them (My access): its own, else
  # behind NAT its tunnel address on each enabled exit node; and the
  # networks behind it
  def reach_addresses
    config = wireguard_config if wireguard_config&.enabled?
    tunnels = Array(config&.wireguard_peers).select { it.node.enabled }.sort_by { it.node.name }
                                            .map { "#{[ it.ipv4, it.ipv6 ].compact.map(&:to_s).join(', ')} (#{it.node.name})" }
    own = [ ipv4, ipv6 ].compact.map(&:to_s)
    (own.presence || tunnels) + Array(config&.allowed_ips).map { self.class.cidr(it).to_s }
  end

  # where it is reached through node, as CIDRs: the routes in a download, the
  # destinations in the node's iptables rules. Reached through another
  # server's tunnel: its own addresses, only while that tunnel is on the
  # node (the server and its tunnel enabled: the node routes its networks)
  def destinations_on(node)
    if via_server_id
      tunnel = via_server&.wireguard_config
      return [] unless via_server.enabled && tunnel&.active? && tunnel.wireguard_peers.any? { it.node_id == node.id }

      return [ ipv4, ipv6 ].compact.map { self.class.cidr(it) }
    end
    own = [ ipv4, ipv6 ]
    config = wireguard_config if wireguard_config&.enabled?
    peer = config&.wireguard_peers&.find { it.node_id == node.id }
    (own + [ peer&.ipv4, peer&.ipv6 ]).compact.map { self.class.cidr(it) } + Array(config&.allowed_ips).map { self.class.cidr(it) }
  end

  private

  # through a server behind NAT (its tunnel), one level, its own addresses
  # in that tunnel's networks
  def reached_through
    via = via_server
    tunnel = via&.wireguard_config
    if via.nil? then return errors.add(:via_server, 'does not exist')
    elsif via.id == id then return errors.add(:via_server, 'must be another server')
    elsif tunnel.nil? then return errors.add(:via_server, "#{via.name} has no tunnel (behind NAT): add one first")
    elsif via.via_server_id then return errors.add(:via_server, "#{via.name} is itself reached through #{via.via_server&.name}: one level only")
    end
    errors.add(:via_server, 'is for a server without a tunnel of its own') if wireguard_config
    errors.add(:via_server, 'is for a server no other server is reached through') if persisted? && reached_servers.exists?
    addresses = [ ipv4, ipv6 ].compact
    errors.add(:via_server, 'needs its address (IPv4 or IPv6): the host on the network behind the tunnel') if addresses.empty?
    networks = Array(tunnel.allowed_ips).map { IPAddr.new(self.class.cidr(it)) }
    addresses.reject { |address| networks.any? { it.include?(address) && it.prefix <= address.prefix } }.each do
      errors.add(:via_server, "#{via.name}'s tunnel doesn't hold #{self.class.cidr(it)}: add it to its Allowed IPs (Edit tunnel) first")
    end
  end

  def monitor_address
    addresses = [ ipv4, ipv6 ].compact
    if addresses.empty?
      errors.add(:monitor, 'needs an address of its own (behind NAT, its tunnel shows whether it is up)')
    elsif addresses.none? { it.prefix == (it.ipv4? ? 32 : 128) }
      errors.add(:monitor, 'needs a single address, not a network')
    end
  end

  def address_families
    errors.add(:ipv4, :invalid) if ipv4 && !ipv4.ipv4?
    errors.add(:ipv6, :invalid) if ipv6 && !ipv6.ipv6?
    # (inside an exit node's tunnel subnet: that node would send its traffic into the tunnel)
    { ipv4:, ipv6: }.each do |column, address|
      next unless address && errors[column].empty?

      Node.overlapping(self.class.cidr(address)).order(:name).each { errors.add(column, "is inside exit node #{it.name}'s tunnel subnet") }
      # (inside another server's networks: the nodes would send its traffic
      # into that tunnel; the tunnel it's reached through: meant so)
      WireguardConfig.networks_overlapping(self.class.cidr(address)).where.not(configurable_id: [ id, via_server_id ].compact).includes(:configurable).each do
        errors.add(column, "is inside the networks behind server #{it.configurable&.name}")
      end
    end
  end
end
