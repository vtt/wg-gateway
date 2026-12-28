# Requests a sync of this instance's node (NodeSyncJob.request) when a record
# that decides its peers or rules changes: here (after commit) or on another
# node (vue_scaffold replication's hook, which may only write node-local
# data: a skiplock job is), or recovered from the recycle bin. The job does
# nothing when nothing changed.
module NodeSyncTrigger
  extend ActiveSupport::Concern

  included do
    after_commit { NodeSyncJob.request }
  end

  class_methods do
    def vs_on_replicated(changes)
      super if defined?(super)
      NodeSyncJob.request
    end

    # recovered from the recycle bin (inserted without callbacks: a server
    # and the access grants it took along, say)
    def recycle_recover_callback(ids = [])
      super if defined?(super)
      NodeSyncJob.request
    end
  end
end
