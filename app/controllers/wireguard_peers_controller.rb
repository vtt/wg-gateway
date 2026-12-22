# A tunnel's WireGuard config, downloaded from its row (WireguardPeer's
# download action, a link the browser opens). VueScaffold::Controller has
# authorized @record for the action before it runs (WireguardPeer's rules:
# the device's owner only).
class WireguardPeersController < ApplicationController
  include VueScaffold::Authentication
  include VueScaffold::Controller

  def download
    return render(plain: WireguardConfig::NO_ACCESS, status: :forbidden) if @record.wireguard_config.no_access?

    # in the tunnel's audit trail (its operator, IP address and place filled
    # in from the request): who took a copy of the device's private key
    VueScaffold::Audit.generate(event: :security, item_type: @model.name, item_id: @record.id, message: 'wireguard_config_downloaded',
                                meta: { 'tunnel' => @record.to_label })
    response.headers['Cache-Control'] = 'no-store'
    routes = @record.routes
    conf = @record.to_conf(routes)
    @record.record_download!(routes) if @record.wireguard_config.device? # (its owner's copy now: ConfigReminder)
    send_data conf, filename: @record.conf_filename, type: 'application/octet-stream', disposition: 'attachment'
  end
end
