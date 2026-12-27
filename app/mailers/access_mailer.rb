# A user told what they reach now (AccessNotice): the servers added, by team,
# with their VPN names and addresses; those taken away; what to do with their
# devices (add one, or download again). And the site admin's monthly access
# review (AccessReview).
class AccessMailer < ApplicationMailer
  def access_changed(user_id, added_ids, removed_ids)
    @user = VueScaffold::User.find_by(id: user_id) or return
    return unless @user.enabled && @user.email.present?

    reachable = Server.accessible_by(@user).includes(:teams).index_by(&:id)
    @added = Server.where(id: added_ids).select { reachable.key?(it.id) }.sort_by(&:name) # (still reached: changed since it was queued)
    return if @added.empty?

    routed = Team.enabled.where(id: AccessRoute.active.granted_to(@user).select(:team_id)).pluck(:id).to_set
    @teams = @added.to_h { |server| [ server, server.teams.select { routed.include?(it.id) }.map(&:name).sort ] }
    @removed = Server.where(id: removed_ids).where.not(id: reachable.keys).order(:name).pluck(:name)
    @zone = Rails.application.config.x.vpn.dns_zone
    @devices = @user.wireguard_configs.where(enabled: true).order(:name).pluck(:name)
    @url = "https://#{VueScaffold::Configuration['site_host'].to_s.strip.presence || 'localhost'}#{WireguardConfig.vs_collection_path(locale: I18n.default_locale)}"
    mail(to: @user.email, subject: "[#{VueScaffold.site_title}] You can reach #{@added.size == 1 ? @added.first.name : "#{@added.size} more servers"} through the VPN")
  end

  # the access no longer used, to the site admin (site_email); nothing to
  # review: a short one all the same (it ran)
  def review(now = Time.current, to: VueScaffold.site_admin_email)
    return unless to
    @review = AccessReview.new(now)
    site = "https://#{VueScaffold::Configuration['site_host'].to_s.strip.presence || 'localhost'}"
    @access_url = site + AccessPath.vs_collection_path(locale: I18n.default_locale)
    @routes_url = site + AccessRoute.vs_collection_path(locale: I18n.default_locale)
    @servers_url = site + Server.vs_collection_path(locale: I18n.default_locale)
    found = [ ([ @review.idle_users.size, 'idle user' ] if @review.idle_users.any?), ([ @review.unused_routes.size, 'unused route' ] if @review.unused_routes.any?) ]
            .compact.map { |count, what| "#{count} #{what}#{'s' unless count == 1}" }
    mail(to:, subject: "[#{VueScaffold.site_title}] Access review: #{found.any? ? found.join(', ') : 'all access in use'}")
  end
end
