require 'test_helper'

# The app's GeoIP lookup (config.ip2location): no place for addresses it cannot place.
class GeoIpTest < ActiveSupport::TestCase
  test 'GeoIP gives no location for addresses it cannot place' do
    [ '::1', '127.0.0.1', '192.168.1.5', '2001:db8::1', '', nil, 'garbage' ].each { |ip| assert_nil GeoIP.location(ip), ip.inspect }
  end
end
