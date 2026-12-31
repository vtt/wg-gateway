require 'test_helper'

# The app's GeoIP lookup (config.ip2location): no place for addresses it cannot place.
class GeoIpTest < ActiveSupport::TestCase
  test 'GeoIP gives no location for addresses it cannot place' do
    [ '::1', '127.0.0.1', '192.168.1.5', 'fd12:3456::1', 'fe80::1', '', nil, 'garbage' ].each { |ip| assert_nil GeoIP.location(ip), ip.inspect }
  end

  test 'GeoIP places IPv6 addresses as IPv4 ones (the database\'s IPv6 edition holds both); an address it does not place gets none' do
    asked = []
    found = { 'country_short' => 'FI', 'city' => 'Helsinki', 'region' => 'Uusimaa' }
    real = GeoIP.method(:lookup)
    GeoIP.define_singleton_method(:lookup) { |ip| asked << ip; ip.start_with?('2a01') || ip == '65.108.40.43' ? found : { 'country_short' => '-', 'city' => '-', 'region' => '-' } }
    begin
      assert_equal 'Helsinki, Uusimaa (FI)', GeoIP.location('2a01:4f9:c010::1')
      assert_equal 'Helsinki, Uusimaa (FI)', GeoIP.location('65.108.40.43')
      assert_equal 'Helsinki, Uusimaa (FI)', GeoIP.location('::ffff:65.108.40.43'), 'an IPv4-mapped address: as IPv4'
      assert_nil GeoIP.location('2001:db8::1'), 'not placed ("-")'
      assert_nil GeoIP.location('fd00::1'), 'unique local: never looked up'
    ensure
      GeoIP.define_singleton_method(:lookup, real)
    end
    assert_equal %w[2a01:4f9:c010::1 65.108.40.43 65.108.40.43 2001:db8::1], asked
  end
end
