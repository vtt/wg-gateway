# A monthly look at the access granted, emailed to the site admin
# (site_email) on the 1st (AccessReviewJob, on the cluster's leader node):
# what was assigned and is no longer used, so it can be taken back.
#
# - idle users: reaching servers now (an active access path), with no
#   handshake on any device and exit node for the review's days (or never),
#   the groups they reach them through;
# - unused routes: active access routes none of whose users connected in
#   those days (each of their users idle);
#   (access given within those days isn't judged yet: a membership or route
#   made, or a route started, since)
# - expiring routes: active routes whose expiry is within EXPIRING_WITHIN;
# - servers nobody reaches: enabled, with no active access path (in no team,
#   or in teams no active route grants).
#
# The VPN doesn't record which servers a connection went to (no traffic
# logs), so "used" is "connected", never "reached that server".
#
# The days are the vpn_access_review_days setting (Configurations: 60; 0: no
# review emails), made by the first run on the leader node.
class AccessReview
  SETTING = 'vpn_access_review_days'
  SETTING_DEFAULT = 60
  EXPIRING_WITHIN = 31.days

  IdleUser = Data.define(:user, :last_connected, :devices, :groups)
  Route = Data.define(:route, :users, :last_connected)

  def self.days = [ VueScaffold::Configuration.int(SETTING, SETTING_DEFAULT), 0 ].max

  # the setting on the Configurations screen (made once; a value set kept)
  def self.setting!
    return if VueScaffold::Configuration.unscoped.exists?(name: SETTING)

    VueScaffold.trusted_write do
      VueScaffold::Configuration.create!(name: SETTING, category: 'integer', value: SETTING_DEFAULT.to_s,
                                         description: 'The monthly access review (emailed to site_email on the 1st) lists the users with access who have not connected for this many days, and the access routes none of whose users have; 0: no review emails')
    end
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid
    nil # (made meanwhile: another process, or replicated from another node)
  end

  # emailed when there's a site_email and the review is on
  def self.run!(now = Time.current)
    setting!
    return if days.zero?
    return Rails.logger.info('[AccessReview] no site_email setting: not sent') unless VueScaffold.site_admin_email

    AccessMailer.review(now).deliver_later
  end

  attr_reader :now, :days, :since

  def initialize(now = Time.current, days: self.class.days)
    @now = now
    @days = days.positive? ? days : SETTING_DEFAULT
    @since = now - @days.days
  end

  def users_with_access = @users_with_access ||= active_paths.map(&:first).uniq

  # [ IdleUser ], never connected first, then the longest idle
  def idle_users
    @idle_users ||= begin
      idle = users_with_access.reject { last_seen[it]&.>=(since) || granted_at[it] > since }
      groups = active_paths.select { idle.include?(it.first) }.group_by(&:first).transform_values { |paths| paths.map { it[1] }.uniq }
      group_names = VueScaffold::Group.where(id: groups.values.flatten.uniq).pluck(:id, :name).to_h
      devices = WireguardConfig.unscoped.devices.enabled.where(configurable_id: idle).group(:configurable_id).count
      VueScaffold::User.where(id: idle).map do |user|
        IdleUser.new(user:, last_connected: last_seen[user.id], devices: devices[user.id].to_i,
                     groups: groups.fetch(user.id, []).filter_map { group_names[it] }.sort)
      end.sort_by { [ it.last_connected.to_i, it.user.name.to_s.downcase ] }
    end
  end

  # [ Route ]: active routes whose users all are idle (a route reaching nobody now: left to expiring and servers)
  def unused_routes
    @unused_routes ||= begin
      users = active_paths.group_by { it[2] }.transform_values { |paths| paths.map(&:first).uniq }
      AccessRoute.active.where(id: users.keys).includes(:team, :group).filter_map do |route|
        ids = users[route.id]
        next if ids.any? { last_seen[it]&.>=(since) } || [ route.created_at, route.starts_at ].compact.max > since

        Route.new(route:, users: ids.size, last_connected: ids.filter_map { last_seen[it] }.max)
      end.sort_by { [ it.route.group&.name.to_s.downcase, it.route.team&.name.to_s.downcase ] }
    end
  end

  def expiring_routes
    @expiring_routes ||= AccessRoute.active.where(expires_at: now..(now + EXPIRING_WITHIN)).includes(:team, :group).order(:expires_at).to_a
  end

  def unreached_servers
    @unreached_servers ||= Server.enabled.where.not(id: AccessPath.where(status: 'active').select(:server_id)).includes(:teams).order(:name).to_a
  end

  def empty? = idle_users.empty? && unused_routes.empty? && expiring_routes.empty? && unreached_servers.empty?

  private

  # [ user id, group id, route id ] of each active path, once
  def active_paths = @active_paths ||= AccessPath.where(status: 'active').distinct.pluck(:user_id, :group_id, :access_route_id)

  # when each user was first given the access they have now (their oldest
  # active path's: its route made or started, or their membership made, the
  # later): access newer than the review's days isn't judged yet
  def granted_at
    @granted_at ||= begin
      joined = VueScaffold::Membership.where(user_id: users_with_access).pluck(:user_id, :group_id, :created_at).to_h { |user, group, at| [ [ user, group ], at ] }
      routes = AccessRoute.where(id: active_paths.map(&:last).uniq).pluck(:id, :created_at, :starts_at).to_h { |id, *times| [ id, times.compact.max ] }
      active_paths.group_by(&:first).transform_values do |paths|
        paths.map { |user, group, route| [ joined[[ user, group ]], routes[route] ].compact.max || now }.min
      end
    end
  end

  # each user's latest handshake, on any device and exit node
  def last_seen
    @last_seen ||= WireguardPeer.joins(:wireguard_config).merge(WireguardConfig.devices.where(configurable_id: users_with_access))
                                .group('wireguard_configs.configurable_id').maximum(:last_handshake_at)
  end
end
