# Telling users what they reach, by email, once their access settles: what
# they were last told (notified_server_ids) against the servers they reach
# now (AccessPath: the rules the exit nodes apply). Checked every 10 minutes
# on the cluster's leader node (AccessNoticeJob); a user's email waits until
# their access hasn't changed for QUIET_FOR, so ten servers added in ten
# minutes send one email, an hour after the last. Only when they reach
# servers they didn't: those lost are listed too, but losing access alone
# sends nothing. Added and taken away again before it's sent: nothing.
#
# The wait is the vpn_access_notice_minutes setting (Configurations: 60
# minutes; 0: no emails), made by the first check on the leader node (and
# db/seeds.rb) for site admins to change.
#
# The first check records everyone's access as it is, silently: only later
# changes are told. Nor is a change one of their devices already has: its
# config, downloaded since, reaches every server added (the others hear of
# it as they connect: ConfigReminder). A user disabled, or without an email
# address, isn't emailed (what they reach is recorded all the same).
class AccessNotice < ApplicationRecord
  belongs_to :user, class_name: 'VueScaffold::User'

  SETTING = 'vpn_access_notice_minutes'
  SETTING_DEFAULT = 60

  def self.quiet_for = [ VueScaffold::Configuration.int(SETTING, SETTING_DEFAULT), 0 ].max.minutes

  # the setting on the Configurations screen (made once; a value set kept)
  def self.setting!
    return if VueScaffold::Configuration.unscoped.exists?(name: SETTING)

    VueScaffold.trusted_write do
      VueScaffold::Configuration.create!(name: SETTING, category: 'integer', value: SETTING_DEFAULT.to_s,
                                         description: 'Users are emailed the servers they can newly reach once their access has not changed for this many minutes (one email for a burst of changes); 0: no emails')
    end
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid
    nil # made meanwhile (another process, or replicated from another node)
  end

  def self.digest(ids) = Digest::SHA256.hexdigest(ids.sort.join(','))

  def self.run!(now = Time.current)
    setting!
    return unless quiet_for.positive?

    reached = AccessPath.where(status: 'active').distinct.pluck(:user_id, :server_id)
                        .group_by(&:first).transform_values { |pairs| pairs.map(&:last).uniq.sort }
    rows = all.index_by(&:user_id)
    first = rows.empty?
    users = VueScaffold::User.where(id: reached.keys | rows.keys).index_by(&:id)
    users.each_value do |user|
      ids = reached.fetch(user.id, [])
      row = rows[user.id]
      VueScaffold.trusted_write do
        if row.nil?
          create!(user:, notified_server_ids: first ? ids : [], seen_digest: digest(ids), changed_at: (now unless first || ids.empty?))
        else
          row.check(ids, now)
        end
      end
    rescue StandardError => e
      Rails.logger.error("[AccessNotice] #{user.id}: #{e.class}: #{e.message}")
    end
  end

  # the servers reached now: a change noted; told once it has settled
  def check(ids, now)
    if self.class.digest(ids) != seen_digest
      update_columns(seen_digest: self.class.digest(ids), changed_at: now, updated_at: now)
    end
    return if changed_at.nil? || changed_at > now - self.class.quiet_for

    added = ids - notified_server_ids
    removed = notified_server_ids - ids
    told = added.any? && emailable? && !downloaded?(added)
    update_columns(notified_server_ids: ids, changed_at: nil, updated_at: now, **(told ? { notified_at: now } : {}))
    AccessMailer.access_changed(user_id, added, removed).deliver_later if told
  end

  def emailable? = user.enabled && user.email.present?

  # one of the user's enabled devices already has a copy that reaches every
  # one of these servers, on each of its exit nodes: they know (a user who
  # added a server and downloaded its config at once was told again to
  # download it). Their other devices hear of it as they connect
  # (ConfigReminder).
  def downloaded?(server_ids)
    servers = Server.where(id: server_ids).with_destinations.to_a
    user.wireguard_configs.devices.where(enabled: true).includes(wireguard_peers: :node).any? do |device|
      peers = device.wireguard_peers.to_a
      peers.any? && peers.all? do |peer|
        peer.downloaded_at && (servers.flat_map { it.destinations_on(peer.node) }.map(&:to_s) - peer.downloaded_routes.to_a).empty?
      end
    end
  end
end
