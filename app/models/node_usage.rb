# An exit node's usage in one hour, written by its own sync once the hour is
# over (NodeSync#track_usage): the traffic through it (every tunnel's: users'
# devices and servers behind NAT), and the most devices and servers
# connected at once. Home's Usage charts the last 30 days of them; kept
# KEEP (DeviceHousekeeping), for a year's comparison.
class NodeUsage < ApplicationRecord
  KEEP = 400.days

  belongs_to :node

  # the hour added up in the state file ({ 'hour' => epoch, 'rx', 'tx',
  # 'devices', 'servers' }); an hour written already (the state file older
  # than the row): replaced, never twice
  def self.record!(node, usage)
    VueScaffold.trusted_write do
      upsert({ node_id: node.id, hour: Time.zone.at(usage['hour'].to_i), rx_bytes: usage['rx'].to_i, tx_bytes: usage['tx'].to_i,
               devices_peak: usage['devices'].to_i, servers_peak: usage['servers'].to_i }, unique_by: %i[node_id hour])
    end
  end
end
