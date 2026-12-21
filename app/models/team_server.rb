# A server in a team. A server may be in several teams (or none): a team
# route reaches every enabled server in the team while the team is enabled.
# Added and removed in a team's Servers (nested) or a server's Teams.
#
# It belongs_to its team, so the team's grants with descendants reach it
# (a group granted read on the team reads its links; VPN: Administrators
# manage every team's).
class TeamServer < ApplicationRecord
  scaffold :auditing
  include NodeSyncTrigger

  belongs_to :team, inverse_of: :team_servers
  belongs_to :server, inverse_of: :team_servers

  validates :server_id, uniqueness: { scope: :team_id, message: 'is in this team already' }

  def to_label = "#{server&.to_label} in #{team&.to_label}"

  def self.vs_config
    {
      label: 'Team servers',
      list: { columns: %i[team server created_at] },
      create: { columns: %i[team server] },
      columns: {
        team: { description: 'Its routes reach the server too' },
        server: { description: 'In this team as well as any others' }
      },
      actions: { update: false } # (a link: removed and added, not changed)
    }
  end
end
