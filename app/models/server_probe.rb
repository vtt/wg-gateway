require 'socket'
require 'ipaddr'

# Whether servers answer this machine, all at once and within TIMEOUT: a
# ping (ICMP echo, PINGS of them, any reply will do) or a TCP connect to a
# port (accepted: answered; refused or nothing: not). For each exit node's
# reachability check (VPNAlerts.reachability), every minute, so a few dozen
# servers cost one select loop of a few seconds.
#
# Pings go out on the kernel's ICMP datagram sockets: no ping binary, no
# privilege, once the node's net.ipv4.ping_group_range takes the app's group
# (cap <stage> vpn:ping, in its sysctl.d). Without it they're NotPermitted.
module ServerProbe
  module_function

  TIMEOUT = 3  # seconds for all of them
  PINGS = 3    # a ping's echoes, a second apart (one lost isn't down)

  class NotPermitted < StandardError; end

  ECHO = { Socket::AF_INET => [ 8, 0 ], Socket::AF_INET6 => [ 128, 129 ] }.freeze # (request, reply)

  # probes: [ address, port ] pairs (port nil: a ping); the ones answered (a Set)
  def answered(probes, timeout: TIMEOUT)
    probes = probes.uniq.map { |address, port| [ IPAddr.new(address.to_s).to_s, port ] }
    answered = Set.new
    deadline = clock + timeout
    pings = probes.select { it.last.nil? }.group_by { IPAddr.new(it.first).ipv4? ? Socket::AF_INET : Socket::AF_INET6 }
                  .to_h { |family, list| [ icmp_socket(family), list.map(&:first) ] }
    connects = probes.reject { it.last.nil? }.filter_map { |probe| connect(*probe)&.then { [ it, probe ] } }.to_h
    sent = 0
    next_ping = clock
    loop do
      if sent < PINGS && clock >= next_ping
        pings.each { |socket, addresses| addresses.each { echo(socket, it, sent) } }
        sent += 1
        next_ping = clock + [ timeout.to_f / PINGS, 1 ].min
      end
      waiting = pings.values.flatten.reject { answered.include?([ it, nil ]) }.any? || connects.any?
      break unless waiting && clock < deadline

      wait = [ deadline, sent < PINGS ? next_ping : deadline ].min - clock
      readable, writable = IO.select(pings.keys, connects.keys, nil, [ wait, 0 ].max)
      Array(readable).each { replies(it).each { |address| answered << [ address, nil ] } }
      Array(writable).each do |socket|
        answered << connects[socket] if socket.getsockopt(Socket::SOL_SOCKET, Socket::SO_ERROR).int.zero?
        connects.delete(socket)
        socket.close
      end
    end
    answered
  ensure
    pings&.each_key(&:close)
    connects&.each_key(&:close)
  end

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def icmp_socket(family)
    Socket.new(family, Socket::SOCK_DGRAM, family == Socket::AF_INET ? Socket::IPPROTO_ICMP : Socket::IPPROTO_ICMPV6)
  rescue Errno::EACCES, Errno::EPERM, Errno::EPROTONOSUPPORT => e
    raise NotPermitted, "this machine's ICMP sockets refuse its group (net.ipv4.ping_group_range: #{File.read('/proc/sys/net/ipv4/ping_group_range').split.join(' ') rescue '?'}): #{e.message}"
  end

  # an echo request (the kernel sets its identifier and checksum)
  def echo(socket, address, seq)
    socket.send([ ECHO.fetch(socket.local_address.afamily).first, 0, 0, 0, seq, 'vpn-monitor' ].pack('CCnnna*'), 0, Socket.sockaddr_in(0, address))
  rescue SystemCallError
    nil # (no route from here: not answered)
  end

  # the addresses that replied so far (the socket's own echoes only: the kernel matches its identifier)
  def replies(socket)
    reply = ECHO.fetch(socket.local_address.afamily).last
    found = []
    loop do
      data, from = socket.recvfrom_nonblock(1500, exception: false)
      break if data == :wait_readable || data.nil?

      found << IPAddr.new(from.ip_address.split('%').first).to_s if data.getbyte(0) == reply
    end
    found
  rescue SystemCallError
    found
  end

  # a TCP connect begun (nil: refused or no route already)
  def connect(address, port)
    socket = Socket.new(IPAddr.new(address).ipv4? ? Socket::AF_INET : Socket::AF_INET6, Socket::SOCK_STREAM)
    case socket.connect_nonblock(Socket.sockaddr_in(port, address), exception: false)
    when :wait_writable, 0 then socket
    end
  rescue SystemCallError
    socket&.close
    nil
  end
end
