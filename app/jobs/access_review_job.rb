# The monthly access review emailed to the site admin (AccessReview): on the
# 1st, from skiplock's cron, local to each node; only the cluster's leader
# node sends it (DeviceHousekeeping.leader?).
class AccessReviewJob < ApplicationJob
  CRON = '0 7 1 * *'

  queue_as :default

  def perform(now: Time.current)
    AccessReview.run!(now) if DeviceHousekeeping.leader?(now)
  end
end
