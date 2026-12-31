require 'test_helper'

# IP2Location's database fetched only when missing or a month old, at most
# once in ATTEMPT_EVERY; a refusal (200 with a sentence) or a broken zip keeps
# the database as it was; a good one replaces it whole. A lookup never
# downloads (each one did: IP2Location's 5 a day spent in minutes).
class UpdateGeoIpJobTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  URL = %r{\Ahttps://www\.ip2location\.com/download\?} # (no trailing slash: IP2Location answers /download/ with 404)

  setup do
    @dir = Pathname(Dir.mktmpdir)
    UpdateGeoIPJob.dir = @dir
  end

  teardown do
    UpdateGeoIPJob.dir = nil
    FileUtils.rm_rf(@dir)
  end

  def path = @dir.join(UpdateGeoIPJob::FILE)
  def token!
    UpdateGeoIPJob.token = 'the-token'
    yield
  ensure
    UpdateGeoIPJob.token = nil
  end

  # a zip holding `name` (stored, not compressed: what unzip needs, nothing more)
  def zip(name, data)
    crc = Zlib.crc32(data)
    local = [ 0x04034b50, 10, 0, 0, 0, 0, crc, data.bytesize, data.bytesize, name.bytesize, 0 ].pack('VvvvvvVVVvv') + name
    central = [ 0x02014b50, 20, 10, 0, 0, 0, 0, crc, data.bytesize, data.bytesize, name.bytesize, 0, 0, 0, 0, 0, 0 ].pack('VvvvvvvVVVvvvvvVV') + name
    body = local + data
    body + central + [ 0x06054b50, 0, 0, 1, 1, central.bytesize, body.bytesize, 0 ].pack('VvvvvVVv')
  end

  test 'a refusal (a sentence, not a zip): the database kept, said why, not tried again for a while' do
    File.write(path, 'the old database')
    File.utime(Time.now - 40.days, Time.now - 40.days, path) # (a month old: due)
    stub_request(:get, URL).to_return(status: 200, body: 'THIS FILE CAN ONLY BE DOWNLOADED 5 TIMES WITHIN 24 HOURS')
    token! { UpdateGeoIPJob.perform_now }
    assert_equal 'the old database', File.read(path)
    assert_equal [ '.geoip_attempt', UpdateGeoIPJob::FILE ], Dir.children(@dir).sort # (nothing left behind)
    token! { UpdateGeoIPJob.perform_now }                                                 # (tried a moment ago: not again)
    assert_requested :get, URL, times: 1
  end

  test 'a good zip: the database replaced whole, the IPv4-only edition used before deleted; the token only in the request' do
    old = @dir.join('IP2LOCATION-LITE-DB3.BIN')
    File.write(old, 'the IPv4 edition')
    data = 'B'.b * (UpdateGeoIPJob::MIN_SIZE + 1)
    stub_request(:get, URL).with(query: { token: 'the-token', file: 'DB3LITEBINIPV6' }).to_return(status: 200, body: zip(UpdateGeoIPJob::FILE, data))
    token! { UpdateGeoIPJob.perform_now }
    assert_equal data.bytesize, File.size(path)
    assert_not File.exist?(old), 'the IPv4-only edition gone'
    token! { UpdateGeoIPJob.perform_now(force: false) }                                   # (fresh now: not fetched again)
    assert_requested :get, URL, times: 1
  end

  # hel1, Dec 2026: IP2Location answers 302, the file served from elsewhere
  test "a redirect: followed (https only, a few at most), the file from there; elsewhere than https, or redirects without end: kept as it was" do
    data = 'B'.b * (UpdateGeoIPJob::MIN_SIZE + 1)
    stub_request(:get, URL).to_return(status: 302, headers: { 'Location' => 'https://cdn.example.com/db3lite.zip?sig=x' })
    stub_request(:get, 'https://cdn.example.com/db3lite.zip?sig=x').to_return(status: 200, body: zip(UpdateGeoIPJob::FILE, data))
    token! { UpdateGeoIPJob.perform_now }
    assert_equal data.bytesize, File.size(path)

    File.utime(Time.now - 40.days, Time.now - 40.days, path)
    FileUtils.rm_f(@dir.join('.geoip_attempt'))
    stub_request(:get, URL).to_return(status: 302, headers: { 'Location' => 'http://plain.example.com/db3lite.zip' })
    token! { UpdateGeoIPJob.perform_now }
    assert_equal data.bytesize, File.size(path)                                            # (kept)
    assert_not_requested :get, 'http://plain.example.com/db3lite.zip'

    FileUtils.rm_f(@dir.join('.geoip_attempt'))
    stub_request(:get, URL).to_return(status: 302, headers: { 'Location' => 'https://cdn.example.com/again' })
    stub_request(:get, 'https://cdn.example.com/again').to_return(status: 302, headers: { 'Location' => 'https://cdn.example.com/again' })
    token! { UpdateGeoIPJob.perform_now }
    assert_equal data.bytesize, File.size(path)                                            # (kept)
    assert_requested :get, 'https://cdn.example.com/again', times: UpdateGeoIPJob::REDIRECTS
    assert_equal [ '.geoip_attempt', UpdateGeoIPJob::FILE ], Dir.children(@dir).sort         # (nothing left behind)
  end

  test 'a zip without the database, or too small: kept as it was (the IPv4-only edition too)' do
    old = @dir.join('IP2LOCATION-LITE-DB3.BIN')
    File.write(old, 'the IPv4 edition')
    File.write(path, 'old')
    File.utime(Time.now - 40.days, Time.now - 40.days, path)
    stub_request(:get, URL).to_return(status: 200, body: zip('README.TXT', 'hello'))
    token! { UpdateGeoIPJob.perform_now(force: true) }
    assert_equal 'old', File.read(path)
    stub_request(:get, URL).to_return(status: 200, body: zip(UpdateGeoIPJob::FILE, 'tiny'))
    token! { UpdateGeoIPJob.perform_now(force: true) }
    assert_equal 'old', File.read(path)
    assert_equal 'the IPv4 edition', File.read(old), 'kept until its replacement is in'
  end

  test 'a lookup with no database: nothing, and no download queued' do
    GeoIP.class_variable_set(:@@db_filename, @dir.join('missing.BIN').to_s)
    GeoIP.class_variable_set(:@@fallback_filename, @dir.join('missing-too.BIN').to_s)
    assert_nil GeoIP.location('8.8.8.8')
    assert_no_enqueued_jobs only: UpdateGeoIPJob
  ensure
    restore_geoip_files
  end

  # (production, 2026-12-31: the IPv6 edition not fetched yet, IP2Location refusing)
  test 'a lookup before the IPv6 edition is fetched: the IPv4-only one used before, then the IPv6 one once it is there' do
    ipv6 = @dir.join('IP2LOCATION-LITE-DB3.IPV6.BIN')
    ipv4 = @dir.join('IP2LOCATION-LITE-DB3.BIN')
    GeoIP.class_variable_set(:@@db_filename, ipv6.to_s)
    GeoIP.class_variable_set(:@@fallback_filename, ipv4.to_s)
    File.write(ipv4, 'v4')
    opened = []
    fake = Object.new
    fake.define_singleton_method(:open) { |file| opened << File.basename(file); self }
    fake.define_singleton_method(:get_all) { |_| { 'country_short' => 'FI', 'city' => 'Helsinki', 'region' => 'Uusimaa' } }
    real = Ip2location.method(:new)
    Ip2location.define_singleton_method(:new) { fake }
    assert_equal 'Helsinki, Uusimaa (FI)', GeoIP.location('65.108.40.43')
    File.write(ipv6, 'v6')
    assert_equal 'Helsinki, Uusimaa (FI)', GeoIP.location('65.108.40.43')
    assert_equal %w[IP2LOCATION-LITE-DB3.BIN IP2LOCATION-LITE-DB3.IPV6.BIN], opened
  ensure
    Ip2location.define_singleton_method(:new, real) if real
    restore_geoip_files
  end

  def restore_geoip_files
    GeoIP.class_variable_set(:@@db_filename, Rails.root.join('storage', 'ip2location', 'IP2LOCATION-LITE-DB3.IPV6.BIN').to_s)
    GeoIP.class_variable_set(:@@fallback_filename, Rails.root.join('storage', 'ip2location', 'IP2LOCATION-LITE-DB3.BIN').to_s)
    GeoIP.class_variable_set(:@@db, nil)
    GeoIP.class_variable_set(:@@db_path, nil)
    GeoIP.class_variable_set(:@@timestamp, nil)
  end
end
