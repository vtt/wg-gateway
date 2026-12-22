# A device's owner reminded to download a tunnel's config again
# (ConfigReminder): from noreply@ the site_host, named after the site, as the
# gem's notices; replies to the site admin (site_email).
class TunnelMailer < ApplicationMailer
  def update_needed(peer_id)
    @peer = WireguardPeer.includes(:node, wireguard_config: :configurable).find_by(id: peer_id) or return
    user = @peer.wireguard_config.configurable
    @missing = @peer.missing or return # (downloaded since it was queued)
    @device = @peer.wireguard_config.name
    @node = @peer.node.name
    @servers = @missing.is_a?(Array) ? ConfigReminder.servers_for(@peer, @missing) : []
    @url = devices_url
    mail(to: user.email, subject: "[#{VueScaffold.site_title}] Download your VPN config for #{@device} again")
  end

  private

  # the Devices screen, on the site (its site_host)
  def devices_url = "https://#{VueScaffold::Configuration['site_host'].to_s.strip.presence || 'localhost'}#{WireguardConfig.vs_collection_path(locale: I18n.default_locale)}"
end
