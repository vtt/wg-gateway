set :mesh_port, 51810 # the replication mesh's UDP port (wg0), every node's (forwarded to it where it's behind NAT)
server '135.181.179.236', port: 2200, user: 'vpn', roles: %i[app db web], vs_node: 'node1', mesh: '10.77.0.1', vpn: { name: 'helsinki001', endpoint: '135.181.179.236', port: 55001, tunnel_ipv4: '10.102.0.0/16', ipv4: '135.181.179.236', dns: %w[1.1.1.1] }
server '65.108.40.43', port: 2200, user: 'vpn', roles: %i[app db web], vs_node: 'node2', mesh: '10.77.0.2', vpn: { name: 'helsinki002', endpoint: '65.108.40.43', port: 55001, tunnel_ipv4: '10.103.0.0/16', ipv4: '65.108.40.43', dns: %w[1.1.1.1] }
server '168.119.213.104', port: 2200, user: 'vpn', roles: %i[app db web], vs_node: 'node3', mesh: '10.77.0.3', vpn: { name: 'falkenstein001', endpoint: '168.119.213.104', port: 55001, tunnel_ipv4: '10.101.0.0/16', ipv4: '168.119.213.104', dns: %w[1.1.1.1] }
# The exit nodes, one line each (a brand new Debian or Ubuntu server; user: a
# sudo user there, its password asked once a run):
#
#   vs_node:  its replication node name, and the machine's own key: the app
#             runs as it (VPN_NODE) and finds its exit node by it, whatever
#             the node is named (keep it once deployed)
#   mesh:     its address on the replication mesh (wg0, 10.77.0.0/24); leave
#             vs_node's mesh out on a single server: replication stays off
#   vpn:      the exit node made in the app the first time (VPN → Exit nodes;
#             changed there afterwards, never by the deploy):
#               name         the exit node's name when first made (rename
#                            it in the app freely afterwards: this line
#                            needn't follow); the devices' .conf files are named
#                            after it, so at most 15 of a-z, 0-9, _:
#                            wg-quick's interface name; not con, prn, aux,
#                            nul, com1-9, lpt1-9: Windows refuses those);
#                            vs_node: when left out
#               endpoint     the name or address devices dial
#               port         the UDP port they dial: 51821 by default (not
#                            51820 in a mesh: the replication's); opened
#                            in ufw when it's on
#               tunnel_ipv4  the subnet its devices' addresses come from, the
#                            node itself the first (.0.1): one /16 per node,
#                            10.100.0.0/16, 10.101.0.0/16, 10.102.0.0/16, ...
#                            (the app refuses one overlapping another node's,
#                            a server's address or networks, or the mesh)
#               tunnel_ipv6  optional; turns IPv6 forwarding on
#               ipv4, ipv6   its public addresses (the ones the servers allow)
#               dns          DNS pushed to its devices
#   ntp:      :hetzner, :aws or [servers] (detected otherwise)
#
# server 'node1.vpn.example.org', user: 'vpn', roles: %i[app db web], vs_node: 'node1', mesh: '10.77.0.1',
#        vpn: { name: 'helsinki', endpoint: 'node1.vpn.example.org', port: 51821, tunnel_ipv4: '10.100.0.0/16', ipv4: '203.0.113.10', dns: %w[1.1.1.1]}
# server 'node2.vpn.example.org', user: 'vpn', roles: %i[app db web], vs_node: 'node2', mesh: '10.77.0.2',
#        vpn: { name: 'falkenstein', endpoint: 'node2.vpn.example.org', port: 51821, tunnel_ipv4: '10.101.0.0/16', ipv4: '203.0.113.20', dns: %w[1.1.1.1] }
# server 'node3.vpn.example.org', user: 'vpn', roles: %i[app db web], vs_node: 'node3', mesh: '10.77.0.3',
#        vpn: { name: 'ashburn', endpoint: 'node3.vpn.example.org', port: 51821, tunnel_ipv4: '10.102.0.0/16', ipv4: '203.0.113.30', dns: %w[1.1.1.1] }
#
# A single exit node, no replication:
#
# server 'vpn.example.org', user: 'vpn', roles: %i[app db web],
#        vpn: { name: 'hub1', endpoint: 'vpn.example.org', port: 443, tunnel_ipv4: '10.100.0.0/16' }
