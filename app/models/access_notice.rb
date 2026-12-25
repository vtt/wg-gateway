# Telling users what they reach, by email, once their access settles: what
# they were last told (notified_server_ids) against the servers they reach
# now (AccessPath: the rules the exit nodes apply). Checked every 10 minutes
# on the cluster's leader node (AccessNoticeJob); a user's email waits until
# their access hasn't changed for QUIET_FOR, so ten teams added in ten
# minutes send one email, an hour after the last. Only when they reach
# servers they didn't: those lost are listed too, but losing access alone
# sends nothing. Added and taken away again before it's sent: nothing.
#
# The first check records everyone's access as it is, silently: only later
# changes are told. A user disabled, or without an email address, isn't
# emailed (what they reach is recorded all the same).
class AccessNotice < ApplicationRecord
  belongs_to :user, class_name: 'VueScaffold::User'

  def self.quiet_for = Rails.application.config.x.vpn.access_notice_after

  def self.digest(ids) = Digest::SHA256.hexdigest(ids.sort.join(','))

  def self.run!(now = Time.current)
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
    update_columns(notified_server_ids: ids, changed_at: nil, updated_at: now, **(added.any? && emailable? ? { notified_at: now } : {}))
    AccessMailer.access_changed(user_id, added, removed).deliver_later if added.any? && emailable?
  end

  def emailable? = user.enabled && user.email.present?
end
