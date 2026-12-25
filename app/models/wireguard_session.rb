# A peer's connection to its exit node: opened when it connects, closed when
# it hasn't had a handshake for Node::CONNECTED_WITHIN (NodeSync, each node its
# own peers', each minute: one write when it connects, one when it goes). From
# where (WireGuard's endpoint, its place by GeoIP), and its traffic meanwhile.
# Kept after its device is deleted (its label says whose it was), and deleted
# after Rails.application.config.x.vpn.connection_history (DeviceHousekeeping).
#
# On screen, Connections (scaffold :private, read only): a user's own devices';
# site admins every one (servers behind NAT too, and deleted devices').
# "Connected at" in the advanced search: the connections open at that moment.
class WireguardSession < ApplicationRecord
  scaffold :private

  belongs_to :wireguard_peer, optional: true, inverse_of: :wireguard_sessions
  belongs_to :node, optional: true

  scope :open, -> { where(ended_at: nil) }

  def self.vs_config
    {
      label: 'Connections',
      menu: { name: 'devices.connections', parent: 'devices', label: 'Connections', icon: 'fa-history', order: 20 }, # (a user: their devices'; site admins: every one)
      list: { columns: %i[label node started_at ended_at duration endpoint location sent received], csv: true }, # (Download CSV: incidents, usage)
      show: { columns: %i[label node started_at ended_at duration endpoint location sent received] },
      columns: {
        label: { label: 'Device' },
        node: { label: 'Exit node' },
        started_at: { label: 'Connected' },
        ended_at: { label: 'Disconnected', description: 'Its last handshake: it went within 3 minutes after. Empty while connected' },
        duration: { label: 'Duration', sort_sql: "COALESCE(wireguard_sessions.ended_at, now() AT TIME ZONE 'UTC') - wireguard_sessions.started_at" },
        endpoint: { label: 'From', description: 'The address it connected from (its network\'s, as the exit node saw it)' },
        location: { label: 'Place', description: 'Where that address is, roughly (GeoIP)' },
        sent: { label: 'Sent', sort_sql: 'wireguard_sessions.rx_bytes' }, # (the node's received: what the device sent)
        received: { label: 'Received', sort_sql: 'wireguard_sessions.tx_bytes' },
        # (search only: open at that moment, vs_search_connected_at)
        connected_at: { label: 'Connected at', search_ui: :datetime }
      },
      search: { optional_columns: %i[connected_at], text: %i[label location] },
      includes: %i[node wireguard_peer],
      sorting: { started_at: :desc },
      actions: { create: false, update: false, delete: false }
    }
  end

  # the connections open at that moment (a datetime: its whole minute)
  def self.vs_search_connected_at(query, condition, user:)
    at = (Time.zone.parse(condition['value1'].to_s) rescue nil) or return query
    query.where('wireguard_sessions.started_at < ? AND (wireguard_sessions.ended_at IS NULL OR wireguard_sessions.ended_at >= ?)', at + 1.minute, at)
  end

  # site admins: every one; a user: their own devices'
  def self.authorized_query(user, permission = 'read', options = {})
    return none unless WireguardConfig.signed_in?(user) && permission.to_s == 'read'
    user = WireguardConfig.acting(user)
    return unscoped if user.admin?

    unscoped.where(wireguard_peer_id: WireguardPeer.unscoped.joins(:wireguard_config).merge(WireguardConfig.devices.where(configurable_id: user.id)).select(:id))
  end

  def self.authorized_for?(user, permission = 'read', options = {}) = WireguardConfig.signed_in?(user) && permission.to_s == 'read'

  def authorized_for?(user, permission = 'read', options = {})
    return false unless WireguardConfig.signed_in?(user) && permission.to_s == 'read'
    user = WireguardConfig.acting(user)
    user.admin? || (wireguard_peer&.wireguard_config&.device? && wireguard_peer.wireguard_config.configurable_id == user.id)
  end

  def to_label = "#{label} on #{node&.name || 'a removed node'}, #{started_at.to_fs(:short)}"

  # opened: peer connected to its node now, as WireGuard reports it (its
  # first handshake, its endpoint, the node's counters)
  def self.open!(peer, handshake:, endpoint:, rx:, tx:, now: Time.current)
    address = endpoint_address(endpoint)
    VueScaffold.trusted_write do
      create!(wireguard_peer: peer, node_id: peer.node_id, label: peer.wireguard_config.to_label, endpoint: address,
              location: address && GeoIP.location(address), started_at: [ handshake || now, now ].min, rx_start: rx.to_i, tx_start: tx.to_i)
    end
  end

  # closed: its last handshake (else the latest recorded, else now), and its
  # traffic (the counters went back to 0: the interface was made again, and
  # what's there is all since)
  def close!(handshake: nil, rx: nil, tx: nil, now: Time.current)
    ended = [ handshake, wireguard_peer&.last_handshake_at ].compact.max || now
    ended = started_at if ended < started_at
    rx = (rx || wireguard_peer&.rx_bytes).to_i
    tx = (tx || wireguard_peer&.tx_bytes).to_i
    VueScaffold.trusted_write do
      update_columns(ended_at: ended, rx_bytes: rx >= rx_start ? rx - rx_start : rx, tx_bytes: tx >= tx_start ? tx - tx_start : tx, updated_at: now)
    end
  end

  # WireGuard's endpoint ("203.0.113.5:51820", "[2001:db8::1]:51820") as an
  # address, nil when it has none ("(none)")
  def self.endpoint_address(endpoint)
    host = endpoint.to_s[/\A\[([^\]]+)\]:\d+\z/, 1] || endpoint.to_s[/\A([^:]+):\d+\z/, 1]
    host && (IPAddr.new(host).to_s rescue nil)
  end

  # traffic: at its end, else (connected) the node's latest counters since it began
  def sent = ended_at ? rx_bytes : [ wireguard_peer&.rx_bytes.to_i - rx_start, 0 ].max
  def received = ended_at ? tx_bytes : [ wireguard_peer&.tx_bytes.to_i - tx_start, 0 ].max

  module ScaffoldColumns
    def wireguard_session_duration_column(record, _config)
      seconds = ((record.ended_at || Time.current) - record.started_at).to_i
      text = seconds < 60 ? 'under a minute' : ActiveSupport::Duration.build(seconds - (seconds % 60)).inspect.sub(/ and /, ', ')
      text += ' (connected)' unless record.ended_at
      { value: text, sort_value: seconds }
    end

    def wireguard_session_sent_column(record, _config) = bytes_cell(record.sent)
    def wireguard_session_received_column(record, _config) = bytes_cell(record.received)

    def bytes_cell(bytes) = { value: bytes.zero? ? '' : ActiveSupport::NumberHelper.number_to_human_size(bytes), sort_value: bytes }
  end
end
