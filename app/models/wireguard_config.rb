# A WireGuard identity: a key pair, of a Node (its interface), a Server
# (behind NAT) or a VueScaffold::User (one per device, named). Every config
# but a node's is a peer of every node (wireguard_peers): a device has one
# tunnel per node, all with this key pair, each downloaded from its row in
# the device's Tunnels (WireguardPeer).
#
# Keys are made here when none is given (WireguardKey); the private key is
# kept encrypted (Active Record encryption) so a tunnel can be downloaded
# again, and out of the audit trail.
#
# The Devices screen (scaffold :private, the rules below): a user sees and
# handles their own devices (adds one by its name, renames it, makes new keys,
# deletes it); site admins every config. Being enabled, an expiry and the
# networks behind a server are the admins' to set.
class WireguardConfig < ApplicationRecord
  scaffold :private, :auditing
  include NodeSyncTrigger

  CONFIGURABLE_TYPES = %w[Node Server VueScaffold::User].freeze
  DEFAULT_KEEPALIVE = 25 # seconds: keeps a peer behind NAT reachable
  # what an owner may do with their own devices
  OWNER_PERMISSIONS = %w[read create update delete regenerate].freeze
  # columns only site admins write
  ADMIN_COLUMNS = %w[enabled expires_at allowed_ips].freeze

  belongs_to :configurable, polymorphic: true
  has_many :wireguard_peers, inverse_of: :wireguard_config, dependent: :destroy
  has_many :nodes, through: :wireguard_peers

  encrypts :private_key

  scope :enabled, -> { where(enabled: true) }
  scope :active, -> { enabled.where('wireguard_configs.expires_at IS NULL OR wireguard_configs.expires_at > ?', Time.current) }
  scope :devices, -> { where(configurable_type: 'VueScaffold::User') }

  # a new device is the signed-in user's (it's not a form field: nested under
  # a user or a server, the screen fills it in)
  before_validation(on: :create) { self.configurable ||= Thread.current[:current_user] }
  before_validation :generate_private_key, if: -> { private_key.blank? }
  before_validation :derive_public_key, if: :will_save_change_to_private_key?
  before_validation :default_keepalive, on: :create

  validates :configurable_type, inclusion: { in: CONFIGURABLE_TYPES }
  validates :name, presence: true, uniqueness: { scope: %i[configurable_type configurable_id] }, if: :device?
  validates :name, absence: true, unless: :device?
  validates :configurable_id, uniqueness: { scope: :configurable_type }, unless: :device? # one per node or server
  validates :public_key, uniqueness: true
  validates :persistent_keepalive, numericality: { only_integer: true, in: 1..65_535 }, allow_nil: true
  validate :keys
  validate :allowed_ips_for_servers_only
  validate :device_limit, on: :create, if: :device?

  after_create :provision_peers, unless: :node?
  # new keys: new preshared keys with every node too (the system's write)
  after_update :renew_preshared_keys, if: :saved_change_to_private_key?

  def self.vs_config
    {
      label: 'Devices',
      menu: { name: 'devices', label: 'Devices', icon: 'fa-laptop', order: 100 },
      list: { columns: %i[name configurable enabled expires_at wireguard_peers] },
      show: { columns: %i[name configurable enabled expires_at public_key persistent_keepalive allowed_ips wireguard_peers] },
      create: { columns: %i[name enabled expires_at persistent_keepalive allowed_ips] },
      columns: {
        configurable: { label: 'Owner' },
        wireguard_peers: { label: 'Tunnels' },
        public_key: { label: 'Public key' }
      },
      sorting: { name: :asc },
      secrets: %i[private_key],
      actions: {
        regenerate: { type: :member, permission: 'regenerate', confirm: true, label: 'New keys', icon: 'fa-key',
                      confirm_text: 'Its tunnels stop connecting until they are downloaded again.' }
      }
    }
  end

  def self.signed_in?(user) = user.is_a?(VueScaffold::User) && user.enabled

  # site admins: every config; a user: their own devices
  def self.authorized_query(user, permission = 'read', options = {})
    return none unless signed_in?(user)
    return unscoped if user.admin?

    OWNER_PERMISSIONS.include?(permission.to_s) ? unscoped.devices.where(configurable_id: user.id) : none
  end

  # signed-in users get the list, New and the actions (on their own devices)
  def self.authorized_for?(user, permission = 'read', options = {})
    signed_in?(user) && (user.admin? || OWNER_PERMISSIONS.include?(permission.to_s))
  end

  def authorized_for?(user, permission = 'read', options = {})
    return false unless self.class.signed_in?(user)
    return true if user.admin?

    OWNER_PERMISSIONS.include?(permission.to_s) && owned_by?(user)
  end

  # users read every column of their devices, and write all but the admins'
  def self.authorized_column_for?(user, permission, column)
    return true if user.respond_to?(:admin?) && user.admin?

    permission.to_s == 'read' || !ADMIN_COLUMNS.include?(column.to_s)
  end

  # (New: not placed yet, it will be theirs; afterwards, a device of theirs)
  def owned_by?(user) = (new_record? && configurable_id.nil?) || (device? && configurable_id == user.id)

  module ScaffoldActions
    def action_regenerate
      @record.regenerate_keys!
      @status = 'New keys made: download its tunnels again'
      @json['_refresh_'] = true
      respond(@json, :ok)
    end
  end

  def node? = configurable_type == 'Node'
  def server? = configurable_type == 'Server'
  def device? = configurable_type == 'VueScaffold::User'

  def active? = enabled? && (expires_at.nil? || expires_at.future?)

  def to_label = device? ? "#{configurable&.to_label}: #{name}" : configurable&.to_label.to_s

  # its peer on node, made (with its addresses) when it has none yet
  def peer_on!(node) = wireguard_peers.find_by(node:) || WireguardPeer.allocate!(self, node)

  # a new key pair (a device lost or its config leaked), and new preshared
  # keys (after_update): its tunnels stop working until downloaded again
  def regenerate_keys! = update!(private_key: WireguardKey.generate_private_key)

  private

  def generate_private_key = self.private_key = WireguardKey.generate_private_key

  def derive_public_key
    self.public_key = WireguardKey.public_key(private_key) if WireguardKey.valid?(private_key)
  end

  def default_keepalive
    self.persistent_keepalive ||= DEFAULT_KEEPALIVE unless node?
  end

  def keys
    errors.add(:private_key, :invalid) unless WireguardKey.valid?(private_key)
  end

  # a user's peer routing more than its own addresses could send from
  # addresses the nodes' iptables rules don't know
  def allowed_ips_for_servers_only
    errors.add(:allowed_ips, 'are for servers only') if allowed_ips.present? && !server?
  end

  def device_limit
    max = Rails.application.config.x.vpn.max_devices
    errors.add(:base, "#{max} devices is the most allowed: delete one first") if self.class.devices.where(configurable_id:).count >= max
  end

  def renew_preshared_keys
    wireguard_peers.each { it.update!(preshared_key: WireguardKey.generate_preshared_key) }
  end

  def provision_peers = Node.find_each { peer_on!(it) }
end
