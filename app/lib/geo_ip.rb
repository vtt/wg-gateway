class GeoIP
  @@db_filename = Rails.root.join('storage', 'ip2location', 'IP2LOCATION-LITE-DB3.IPV6.BIN').to_s # (UpdateGeoIPJob::FILE)
  # the IPv4-only edition used before, until the IPv6 one is fetched
  # (UpdateGeoIPJob deletes it then): IPv4 addresses placed meanwhile
  @@fallback_filename = Rails.root.join('storage', 'ip2location', 'IP2LOCATION-LITE-DB3.BIN').to_s
  @@db = nil
  @@db_path = nil
  @@timestamp = nil

  def self.lookup(ip)
    path, mtime = [ @@db_filename, @@fallback_filename ].lazy.filter_map { |file| (mtime = File.mtime(file) rescue nil) && [ file, mtime ] }.first
    return nil unless mtime # (not fetched yet: UpdateGeoIPJob's daily check brings it; never a download a lookup, which spent IP2Location's 5 a day in minutes)
    if @@db_path != path || @@timestamp.nil? || @@timestamp < mtime.to_i
      @@db = Ip2location.new.open(path)
      @@db_path = path
      @@timestamp = mtime.to_i
    end
    @@db.get_all(ip.to_s) rescue nil
  end

  # "City, Region (CC)", or nil when there is nothing to show: no or an
  # invalid address, a private, loopback or link-local one (IPv6's unique
  # local fc00::/7 too), or one the database does not place (its IPv6
  # edition covers IPv4 and IPv6; an address outside it gets "-", and an
  # error answers with its text in every field, e.g. "INVALID IP ADDRESS").
  def self.location(ip)
    address = IPAddr.new(ip.to_s.strip) rescue nil
    return nil unless address
    address = address.native # ::ffff:1.2.3.4 is 1.2.3.4
    return nil if address.private? || address.loopback? || address.link_local?
    result = lookup(address.to_s)
    country = result && result['country_short'].to_s
    return nil unless country&.match?(/\A[A-Z]{2}\z/)
    place = [ result['city'], result['region'] ].map(&:to_s).reject { |v| v.blank? || v == '-' }.uniq
    "#{place.join(', ')} (#{country})".strip
  end
end
