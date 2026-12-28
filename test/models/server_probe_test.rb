require 'test_helper'
require 'socket'

# Servers probed all at once (ServerProbe): a TCP connect accepted, refused
# or never answered; a ping, where this machine's ICMP sockets allow it.
class ServerProbeTest < ActiveSupport::TestCase
  test 'TCP: accepted answers; refused, or nothing in the time, does not' do
    open = TCPServer.new('127.0.0.1', 0)
    closed = TCPServer.new('127.0.0.1', 0).then { |server| server.addr[1].tap { server.close } }
    started = ServerProbe.clock
    answered = ServerProbe.answered([ [ '127.0.0.1', open.addr[1] ], [ '127.0.0.1', closed ], [ '192.0.2.1', 22 ] ], timeout: 1)
    assert_equal Set[ [ '127.0.0.1', open.addr[1] ] ], answered
    assert_operator ServerProbe.clock - started, :<, 1.5
  ensure
    open&.close
  end

  test 'all answered: back at once' do
    open = TCPServer.new('127.0.0.1', 0)
    started = ServerProbe.clock
    assert_equal 1, ServerProbe.answered([ [ '127.0.0.1', open.addr[1] ] ], timeout: 3).size
    assert_operator ServerProbe.clock - started, :<, 0.5
  ensure
    open&.close
  end

  test 'TCP: CONNECTS at a time, each its own time; more than that all answered' do
    open = TCPServer.new('0.0.0.0', 0) # (every loopback address: 127.0.x.y)
    open.listen(1024)
    many = (1..450).map { [ "127.0.#{it / 250}.#{it % 250 + 1}", open.addr[1] ] } # (more than CONNECTS: 200)
    assert_equal 450, ServerProbe.answered(many, timeout: 2).size

    with_connects(2) do
      started = ServerProbe.clock
      assert_empty ServerProbe.answered((1..5).map { [ "192.0.2.#{it}", 22 ] }, timeout: 0.3), 'nothing answers there'
      assert_operator ServerProbe.clock - started, :>=, 0.85, 'three rounds of two, each its own 0.3 s'
    end
  ensure
    open&.close
  end

  test 'ping at scale: a thousand answered, not the 220 one socket buffer held (where ICMP sockets are allowed)' do
    addresses = (0...1000).map { "127.0.#{it / 250 + 1}.#{it % 250 + 1}" }
    assert_equal 1000, ServerProbe.answered(addresses.map { [ it, nil ] }, timeout: 2).size
  rescue ServerProbe::NotPermitted
    skip 'ICMP sockets not allowed here (net.ipv4.ping_group_range)'
  end

  test 'ping: answered where ICMP sockets are allowed (ping_group_range), else NotPermitted' do
    answered = ServerProbe.answered([ [ '127.0.0.1', nil ] ], timeout: 2)
    assert_equal Set[ [ '127.0.0.1', nil ] ], answered
  rescue ServerProbe::NotPermitted => e
    assert_match(/ping_group_range/, e.message)
  end

  private

  def with_connects(count)
    real = ServerProbe::CONNECTS
    ServerProbe.send(:remove_const, :CONNECTS)
    ServerProbe.const_set(:CONNECTS, count)
    yield
  ensure
    ServerProbe.send(:remove_const, :CONNECTS)
    ServerProbe.const_set(:CONNECTS, real)
  end
end
