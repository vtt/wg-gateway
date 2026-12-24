class GeoIP
  @@db_filename = Rails.root.join('storage', 'ip2location', 'IP2LOCATION-LITE-DB3.BIN').to_s
  @@db = nil
  @@timestamp = nil

  def self.lookup(ip)
    mtime = File.mtime(@@db_filename) rescue nil
    return nil unless mtime # (not fetched yet: UpdateGeoIPJob's daily check brings it; never a download a lookup, which spent IP2Location's 5 a day in minutes)
    if @@timestamp.nil? || @@timestamp < mtime.to_i
      @@db = Ip2location.new.open(@@db_filename)
      @@timestamp = mtime.to_i
    end
    @@db.get_all(ip.to_s) rescue nil
  end

  # "City, Region (CC)", or nil when there is nothing to show: no or an
  # invalid address, a private one, or one the database does not cover (the
  # lite database is IPv4 only and answers IPv6 with an error text in every
  # field, e.g. "IPV6 ADDRESS MISSING IN IPV4 BIN" or "INVALID IP ADDRESS").
  def self.location(ip)
    address = IPAddr.new(ip.to_s.strip) rescue nil
    return nil unless address
    address = address.native # ::ffff:1.2.3.4 is 1.2.3.4
    return nil if address.ipv6? || address.private? || address.loopback? || address.link_local?
    result = lookup(address.to_s)
    country = result && result['country_short'].to_s
    return nil unless country&.match?(/\A[A-Z]{2}\z/)
    place = [ result['city'], result['region'] ].map(&:to_s).reject { |v| v.blank? || v == '-' }.uniq
    "#{place.join(', ')} (#{country})".strip
  end
end
