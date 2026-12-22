# Syncs this app instance's own exit node (Node.local): its WireGuard peers
# and iptables rules (NodeSync). Every minute from skiplock's cron, which is
# local to each node (skiplock's tables aren't replicated), and soon after a
# change that affects them, made here or replicated from another node
# (NodeSyncTrigger). An instance that runs on no node (Node.local: none) does
# nothing.
class NodeSyncJob < ApplicationJob
  CRON = '* * * * *'
  LOCK = 0x5650_4E53 # pg_advisory_lock key ("VPNS"): one sync at a time on this node

  queue_as :default

  # a sync soon, unless one is already waiting
  def self.request
    return unless Node.local_name
    return if defined?(Skiplock::Job) && Skiplock::Job.where(job_class: name, cron: nil, running: false, finished_at: nil, expired_at: nil).exists?

    perform_later
  end

  def perform
    node = Node.local or return
    node.claim! # (found by its name: this machine's from now on, so it may be renamed)
    connection = ActiveRecord::Base.connection
    return unless connection.select_value("SELECT pg_try_advisory_lock(#{LOCK})") # (one is running: it sees this change too, or the next minute's does)

    begin
      NodeSync.new(node).run!
    ensure
      connection.select_value("SELECT pg_advisory_unlock(#{LOCK})")
    end
  end
end
