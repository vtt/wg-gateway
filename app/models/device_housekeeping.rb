# Users' devices kept in order, hourly (DeviceHousekeepingJob), on one node
# of the cluster (leader?): the marks it writes replicate, so another node
# sends nothing again.
#
# - Expiry: a device's owner is emailed a week before its Expires at, and
#   again the day before; once each for each expiry date (expiry_reminded),
#   a new date sends new ones.
# - Stale: a device idle stale_after (no handshake on any exit node, nor made
#   or enabled again since: WireguardConfig#idle_since) is flagged on the
#   Devices list and its owner emailed once (stale_notified_at), with the date
#   it will be disabled; idle stale_disable_after it's disabled
#   (stale_disabled_at, audited) and its owner told. The owner may enable it
#   again (Edit: Enabled), its idle time counted from then.
#
# - Connections (WireguardSession): those ended longer ago than
#   connection_history deleted; those left open on a node that stopped
#   syncing (it can't close them) closed at their last recorded handshake.
#
# Only enabled devices of enabled users, not expired; emails only to an owner
# with an address.
module DeviceHousekeeping
  module_function

  EXPIRY_REMINDERS = [ 7.days, 1.day ].freeze # (before its Expires at; the nearer one when both are due)

  def stale_after = Rails.application.config.x.vpn.stale_after
  def stale_disable_after = Rails.application.config.x.vpn.stale_disable_after

  # this node does it: the first enabled node by name that is syncing (every
  # node agrees: the same replicated rows); another takes over when it stops
  def leader?(now = Time.current)
    local = Node.local or return false
    first = Node.where(enabled: true).where(synced_at: (now - Server::NODE_STALE_AFTER)..).order(:name).first
    first&.id == local.id
  end

  def run!(now = Time.current)
    connections(now)
    devices = WireguardConfig.unscoped.devices.active.includes(:configurable).to_a
                             .select { it.configurable.is_a?(VueScaffold::User) && it.configurable.enabled }
    handshakes = WireguardPeer.where(wireguard_config_id: devices.map(&:id)).group(:wireguard_config_id).maximum(:last_handshake_at)
    devices.each do |config|
      remind_expiry(config, now)
      stale(config, handshakes[config.id], now)
    rescue StandardError => e
      Rails.logger.error("[DeviceHousekeeping] #{config.id}: #{e.class}: #{e.message}")
    end
  end

  # a week before its expiry, and the day before: the nearer one due
  def remind_expiry(config, now)
    expires = config.expires_at or return
    left = expires - now
    before = EXPIRY_REMINDERS.select { left <= it }.min or return
    key = "#{expires.to_i}/#{before.in_days.round}"
    return if config.expiry_reminded == key

    VueScaffold.trusted_write { config.update_columns(expiry_reminded: key) }
    TunnelMailer.device_expiring(config.id).deliver_later if owner_email?(config)
  end

  def stale(config, last_handshake, now)
    since = config.idle_since(last_handshake)
    idle = now - since
    if stale_disable_after.positive? && idle >= stale_disable_after
      VueScaffold.trusted_write { config.update!(enabled: false, stale_disabled_at: now) } # (audited: the system's change; the nodes drop it)
      TunnelMailer.device_disabled(config.id).deliver_later if owner_email?(config)
    elsif idle >= stale_after && (config.stale_notified_at.nil? || config.stale_notified_at < since)
      VueScaffold.trusted_write { config.update_columns(stale_notified_at: now) }
      TunnelMailer.device_stale(config.id).deliver_later if owner_email?(config)
    end
  end

  def owner_email?(config) = config.configurable.email.present?

  def connections(now)
    keep = Rails.application.config.x.vpn.connection_history
    VueScaffold.trusted_write do
      WireguardSession.where(ended_at: ...(now - keep)).in_batches(of: 1000) { it.delete_all } if keep.positive?
      NodeUsage.where(hour: ...(now - NodeUsage::KEEP)).in_batches(of: 1000) { it.delete_all }
    end
    syncing = Node.where(enabled: true).where(synced_at: (now - Server::NODE_STALE_AFTER)..).select(:id)
    WireguardSession.open.where.not(node_id: syncing).or(WireguardSession.open.where(node_id: nil)).includes(:wireguard_peer).find_each { it.close!(now:) }
  rescue StandardError => e
    Rails.logger.error("[DeviceHousekeeping] connections: #{e.class}: #{e.message}")
  end
end
