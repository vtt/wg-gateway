require 'socket'
require 'ipaddr'

# Whether servers answer this machine, all at once: a ping (ICMP echo,
# PINGS of them, any reply will do) or a TCP connect to a port (accepted:
# answered; refused or nothing within TIMEOUT: not). For each exit node's
# reachability check (VPNAlerts.reachability), every minute, in a thread of
# its own (VPNAlerts::BackgroundProbe).
#
# Pings go out on the kernel's ICMP datagram sockets: no ping binary, no
# privilege, once the node's net.ipv4.ping_group_range takes the app's group
# (cap <stage> vpn:ping, in its sysctl.d). Without it they're NotPermitted.
#
# At scale (a thousand servers: about 0.05 s of CPU and a few MB a run): the
# replies to every echo land in one socket, whose default buffer (208 KB)
# held about 220 of them, the rest dropped (servers seen down that weren't):
# so its buffer is RCVBUF (the kernel caps it at net.core.rmem_max: 4 MB on
# the nodes), echoes go BATCH at a time with the replies read between, and a
# server that answered isn't pinged again. TCP connects are CONNECTS at a
# time, each its own TIMEOUT (one file descriptor each: the replicator's
# limit is 1024).
module ServerProbe
  module_function

  TIMEOUT = 3          # seconds: for every ping, and for each TCP connect
  PINGS = 3            # a ping's echoes, a second apart (one lost isn't down)
  BATCH = 100          # echoes sent at once, the replies read before the next
  CONNECTS = 200       # TCP connects open at once
  RCVBUF = 4 * 1024 * 1024

  class NotPermitted < StandardError; end

  ECHO = { Socket::AF_INET => [ 8, 0 ], Socket::AF_INET6 => [ 128, 129 ] }.freeze # (request, reply)

  # probes: [ address, port ] pairs (port nil: a ping); the ones answered (a Set)
  def answered(probes, timeout: TIMEOUT)
    probes = probes.uniq.map { |address, port| [ IPAddr.new(address.to_s).to_s, port ] }
    answered = Set.new
    started = clock
    ping_deadline = started + timeout
    pings = probes.select { it.last.nil? }.group_by { IPAddr.new(it.first).ipv4? ? Socket::AF_INET : Socket::AF_INET6 }
                  .to_h { |family, list| [ icmp_socket(family), list.map(&:first) ] }
    queued = probes.reject { it.last.nil? }
    connects = {} # socket => [ probe, its deadline ]
    sent = 0
    next_ping = started
    loop do
      # the next round of echoes, to those not answered yet
      if sent < PINGS && clock >= next_ping
        pings.each do |socket, addresses|
          addresses.reject { answered.include?([ it, nil ]) }.each_slice(BATCH) do |batch|
            batch.each { echo(socket, it, sent) }
            read_replies(pings.keys, answered, 0.005)
          end
        end
        sent += 1
        next_ping = clock + [ timeout.to_f / PINGS, 1 ].min
      end
      # TCP: those past their time given up; connects begun up to CONNECTS
      connects.select { |_, (_, deadline)| clock >= deadline }.each_key { |socket| connects.delete(socket) && socket.close }
      while connects.size < CONNECTS && (probe = queued.shift)
        socket = connect(*probe)
        connects[socket] = [ probe, clock + timeout ] if socket
      end

      pinging = clock < ping_deadline && pings.any? { |_, addresses| addresses.any? { !answered.include?([ it, nil ]) } }
      break unless pinging || connects.any? || queued.any?

      wakes = [ (ping_deadline if pinging), (next_ping if pinging && sent < PINGS), *connects.values.map(&:last) ].compact
      readable, writable = IO.select(pinging ? pings.keys : [], connects.keys, nil, [ (wakes.min || clock) - clock, 0 ].max)
      Array(readable).each { replies(it).each { |address| answered << [ address, nil ] } }
      Array(writable).each do |socket|
        answered << connects[socket].first if socket.getsockopt(Socket::SOL_SOCKET, Socket::SO_ERROR).int.zero?
        connects.delete(socket)
        socket.close
      end
    end
    answered
  ensure
    pings&.each_key(&:close)
    connects&.each_key(&:close)
  end

  # the replies waiting (for up to wait seconds), read between batches of echoes
  def read_replies(sockets, answered, wait)
    readable, = IO.select(sockets, nil, nil, wait)
    Array(readable).each { replies(it).each { |address| answered << [ address, nil ] } }
  end

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def icmp_socket(family)
    socket = Socket.new(family, Socket::SOCK_DGRAM, family == Socket::AF_INET ? Socket::IPPROTO_ICMP : Socket::IPPROTO_ICMPV6)
    begin
      socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, RCVBUF) # (capped by the kernel: room for the replies)
    rescue SystemCallError
      nil
    end
    socket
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
