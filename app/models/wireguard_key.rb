# WireGuard keys, as wg(8) writes them: 32 bytes in base64 (44 characters).
# Curve25519 (X25519) from OpenSSL, so no wg binary is needed:
#
#   private_key = WireguardKey.generate_private_key  # wg genkey
#   WireguardKey.public_key(private_key)             # wg pubkey
#   WireguardKey.generate_preshared_key              # wg genpsk
module WireguardKey
  FORMAT = %r{\A[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\z} # base64 of exactly 32 bytes

  module_function

  # random, then clamped the way wg genkey clamps it (X25519 clamps it
  # anyway when it's used: this only makes the stored key the same as wg's)
  def generate_private_key
    bytes = SecureRandom.random_bytes(32).bytes
    bytes[0] &= 248
    bytes[31] = (bytes[31] & 127) | 64
    Base64.strict_encode64(bytes.pack('C*'))
  end

  def public_key(private_key)
    raise ArgumentError, 'not a WireGuard key' unless valid?(private_key)

    key = OpenSSL::PKey.new_raw_private_key('X25519', Base64.strict_decode64(private_key))
    Base64.strict_encode64(key.raw_public_key)
  end

  def generate_preshared_key = Base64.strict_encode64(SecureRandom.random_bytes(32))

  def valid?(key) = key.is_a?(String) && FORMAT.match?(key)
end
