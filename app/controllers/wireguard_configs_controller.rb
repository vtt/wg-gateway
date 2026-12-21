# A device's tunnels in one zip, downloaded from its row (WireguardConfig's
# download_all action, a link the browser opens): one .conf per exit node,
# as each tunnel's own download gives it (WireguardPeersController).
# VueScaffold::Controller has authorized @record for the action before it
# runs (WireguardConfig's rules: the device's owner only, a tunnel to
# download).
class WireguardConfigsController < ApplicationController
  include VueScaffold::Authentication
  include VueScaffold::Controller

  def download_all
    return render(plain: WireguardConfig::NO_ACCESS, status: :forbidden) if @record.no_access?

    peers = @record.downloadable_peers(@user)
    # in the device's audit trail (its operator, IP address and place filled
    # in from the request): who took a copy of its private key, for which tunnels
    VueScaffold::Audit.generate(event: :security, item_type: @model.name, item_id: @record.id, message: 'wireguard_configs_downloaded',
                                meta: { 'wireguard_device' => @record.to_label, 'tunnels' => peers.map { it.node.name }.join(', ') }) # (not 'device': the gem's, a remembered device)
    response.headers['Cache-Control'] = 'no-store'
    send_data @record.to_zip(@user), filename: @record.zip_filename, type: 'application/zip', disposition: 'attachment'
  end
end
