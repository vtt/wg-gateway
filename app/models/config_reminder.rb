# Reminds a device's owner, by email, to download a tunnel's config again
# when the copy on their device lacks something: NodeSync calls it for each
# tunnel it sees connect (a new handshake, recorded every
# NodeSync::STATS_EVERY), so only the devices in use hear of it.
#
# What a copy lacks (WireguardPeer#missing): none downloaded from this app
# (an imported user's: their old config), the tunnel's settings changed (a
# key, an address, the endpoint...: it stops working), or access granted
# since (servers it has no route to). Access taken away isn't: the node's
# rules block it, the device still works.
#
# Once for each change: the reminder's digest (reminded_digest, replicated)
# says which one it was sent for; another change sends another, downloading
# it again ends them. A server behind NAT's tunnel is left out (no owner).
module ConfigReminder
  module_function

  def connected(peer)
    config = peer.wireguard_config
    return unless config&.device?

    user = config.configurable
    return unless user&.enabled && user.email.present?

    missing = peer.missing or return
    digest = reminder_digest(peer, missing)
    return if peer.reminded_digest == digest

    VueScaffold.trusted_write { peer.update_columns(reminded_digest: digest) } # (the app's own record)
    TunnelMailer.update_needed(peer.id).deliver_later
  end

  # the change it's about: none downloaded, these settings, these routes
  def reminder_digest(peer, missing)
    Digest::SHA256.hexdigest(case missing
                             when :never then 'never'
                             when :settings then "settings #{peer.settings_digest}"
                             else "routes #{peer.downloaded_digest} #{missing.sort.join(',')}"
                             end)
  end

  # the servers behind the routes a copy lacks (on its node), by name
  def servers_for(peer, routes)
    user = peer.wireguard_config.configurable
    Server.accessible_by(user).includes(wireguard_config: :wireguard_peers).order(:name)
          .select { (it.destinations_on(peer.node).map(&:to_s) & routes).any? }.map(&:name)
  end
end
