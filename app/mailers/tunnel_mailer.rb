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

  # its Expires at near (DeviceHousekeeping): a week before, the day before
  def device_expiring(config_id)
    device(config_id) or return
    return if @config.expires_at.nil? || @config.expires_at <= Time.current # (changed since it was queued)

    @expires_at = @config.expires_at
    mail(to: @user.email, subject: "[#{VueScaffold.site_title}] Your VPN device #{@device} expires #{@expires_at.to_date.to_fs(:long)}")
  end

  # idle long enough to be stale: when it will be disabled, unless it connects
  def device_stale(config_id)
    device(config_id) or return
    return unless @config.enabled

    @since = @config.idle_since
    @disable_on = DeviceHousekeeping.stale_disable_after.positive? ? (@since + DeviceHousekeeping.stale_disable_after).to_date : nil
    mail(to: @user.email, subject: "[#{VueScaffold.site_title}] Your VPN device #{@device} hasn't connected for a while")
  end

  # disabled for being stale: how to have it back
  def device_disabled(config_id)
    device(config_id) or return
    return unless @config.stale_disabled_at && !@config.enabled

    @since = @config.idle_since
    mail(to: @user.email, subject: "[#{VueScaffold.site_title}] Your VPN device #{@device} was disabled")
  end

  private

  # the device, its owner (enabled, an address), its name and the Devices screen
  def device(config_id)
    @config = WireguardConfig.unscoped.includes(:configurable).find_by(id: config_id)
    @user = @config&.configurable
    return false unless @config&.device? && @user&.enabled && @user.email.present?

    @device = @config.name
    @url = devices_url
    true
  end

  # the Devices screen, on the site (its site_host)
  def devices_url = "https://#{VueScaffold::Configuration['site_host'].to_s.strip.presence || 'localhost'}#{WireguardConfig.vs_collection_path(locale: I18n.default_locale)}"
end
