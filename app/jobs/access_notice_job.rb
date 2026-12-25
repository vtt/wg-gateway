# Users told by email what they reach, once their access settles
# (AccessNotice). Every 10 minutes from skiplock's cron, local to each node;
# only the cluster's leader node does it (DeviceHousekeeping.leader?).
class AccessNoticeJob < ApplicationJob
  CRON = '*/10 * * * *'

  queue_as :default

  def perform(now: Time.current)
    AccessNotice.run!(now) if DeviceHousekeeping.leader?(now)
  end
end
