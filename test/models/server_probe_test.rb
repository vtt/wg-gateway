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

  test 'ping: answered where ICMP sockets are allowed (ping_group_range), else NotPermitted' do
    answered = ServerProbe.answered([ [ '127.0.0.1', nil ] ], timeout: 2)
    assert_equal Set[ [ '127.0.0.1', nil ] ], answered
  rescue ServerProbe::NotPermitted => e
    assert_match(/ping_group_range/, e.message)
  end
end
