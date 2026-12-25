# Users' devices kept in order (DeviceHousekeeping): expiry reminders, stale
# devices flagged, then disabled. Hourly from skiplock's cron, local to each
# node; only the cluster's leader node does it.
class DeviceHousekeepingJob < ApplicationJob
  CRON = '17 * * * *'

  queue_as :default

  def perform(now: Time.current)
    DeviceHousekeeping.run!(now) if DeviceHousekeeping.leader?(now)
  end
end
