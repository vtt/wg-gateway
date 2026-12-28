# A monthly look at the access granted, emailed to the site admin
# (site_email) on the 1st (AccessReviewJob, on the cluster's leader node):
# what was assigned and is no longer used, so it can be taken back.
#
# - idle users: reaching servers now (an active access path), with no
#   handshake on any device and exit node for the review's days (or never),
#   the groups they reach them through;
# - unused groups: security groups with access none of whose users
#   connected in those days (each of the users they give access idle);
#   (access given within those days isn't judged yet: a membership or an
#   access grant made since)
# - servers nobody reaches: enabled, with no active access path (no group
#   granted it, or none with an enabled member).
#
# The VPN doesn't record which servers a connection went to (no traffic
# logs), so "used" is "connected", never "reached that server".
#
# The days are the vpn_access_review_days setting (Configurations: 60; 0: no
# review emails), made by the first run on the leader node.
class AccessReview
  SETTING = 'vpn_access_review_days'
  SETTING_DEFAULT = 60

  IdleUser = Data.define(:user, :last_connected, :devices, :groups)
  GroupUse = Data.define(:group, :users, :last_connected)

  def self.days = [ VueScaffold::Configuration.int(SETTING, SETTING_DEFAULT), 0 ].max

  # the setting on the Configurations screen (made once; a value set kept)
  def self.setting!
    return if VueScaffold::Configuration.unscoped.exists?(name: SETTING)

    VueScaffold.trusted_write do
      VueScaffold::Configuration.create!(name: SETTING, category: 'integer', value: SETTING_DEFAULT.to_s,
                                         description: 'The monthly access review (emailed to site_email on the 1st) lists the users with access who have not connected for this many days, and the security groups none of whose users have; 0: no review emails')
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

  # [ GroupUse ]: groups with access whose users all are idle (a group
  # reaching nobody now: left to servers nobody reaches)
  def unused_groups
    @unused_groups ||= begin
      users = active_paths.group_by { it[1] }.transform_values { |paths| paths.map(&:first).uniq }
      newest = VueScaffold::Permission.active_access_grants.where(group_id: users.keys).group(:group_id).maximum(:created_at)
      VueScaffold::Group.where(id: users.keys).filter_map do |group|
        ids = users[group.id]
        next if ids.any? { last_seen[it]&.>=(since) } || newest[group.id].to_i > since.to_i

        GroupUse.new(group:, users: ids.size, last_connected: ids.filter_map { last_seen[it] }.max)
      end.sort_by { it.group.name.to_s.downcase }
    end
  end

  def unreached_servers
    @unreached_servers ||= Server.enabled.where.not(id: AccessPath.where(status: 'active').select(:server_id)).order(:name).to_a
  end

  def empty? = idle_users.empty? && unused_groups.empty? && unreached_servers.empty?

  private

  # [ user id, group id, grant id ] of each active path, once
  def active_paths = @active_paths ||= AccessPath.where(status: 'active').distinct.pluck(:user_id, :group_id, :permission_id)

  # when each user was first given the access they have now (their oldest
  # active path's: its grant or their membership made, the later): access
  # newer than the review's days isn't judged yet
  def granted_at
    @granted_at ||= begin
      joined = VueScaffold::Membership.where(user_id: users_with_access).pluck(:user_id, :group_id, :created_at).to_h { |user, group, at| [ [ user, group ], at ] }
      grants = VueScaffold::Permission.unscoped.where(id: active_paths.map(&:last).uniq).pluck(:id, :created_at).to_h
      active_paths.group_by(&:first).transform_values do |paths|
        paths.map { |user, group, grant| [ joined[[ user, group ]], grants[grant] ].compact.max || now }.min
      end
    end
  end

  # each user's latest handshake, on any device and exit node
  def last_seen
    @last_seen ||= WireguardPeer.joins(:wireguard_config).merge(WireguardConfig.devices.where(configurable_id: users_with_access))
                                .group('wireguard_configs.configurable_id').maximum(:last_handshake_at)
  end
end
