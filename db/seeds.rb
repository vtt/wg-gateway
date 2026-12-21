# This file should ensure the existence of records required to run the application in every environment (production,
# development, test). The code here should be idempotent so that it can be executed at any point in every environment.
# The data can then be loaded with the bin/rails db:seed command (or created alongside the database with db:setup).
#
# Example:
#
#   ["Action", "Comedy", "Drama", "Horror"].each do |genre_name|
#     MovieGenre.find_or_create_by!(name: genre_name)
#   end

# The VPN's groups: "VPN: Administrators" (every permission on every team
# and below it), and each team's own group under it ("Team: <name>", made
# with a team; here for teams made before, or whose group was deleted).
# Seed one node: replication copies them to the others.
Team.administrators_group!
Team.find_each(&:create_group!)

# "VPN: Users" (the dashboard), every user in it, those made before too.
VPNUser.users_group!
VueScaffold::User.where(immutable: false).find_each(&:join_vpn_users)

# The menu: Home, VPN, Devices (Tunnels below it), Security, Maintenance,
# then the gem's Replication; the profile is always last. Home opens the
# dashboard: a menu of its own (declared menus link models), shown to
# signed-in users (who without the dashboard permission are refused there).
VueScaffold::Menus.sync!
VueScaffold::Menu.find_or_create_by!(name: 'home') do |menu|
  menu.assign_attributes(label: 'Home', icon: 'fa-home', link: 'vue_scaffold_root_path', access: 1)
end
{ 'home' => 10, 'vpn' => 100, 'devices' => 200, 'security' => 7000, 'maintenance' => 8000, 'replication' => 8500 }.each do |name, order|
  VueScaffold::Menu.where(name: name).find_each { it.update!(order: order) } # (also on menus an admin edited, as a re-run of the seeds asks)
end
VueScaffold::Menu.where(name: 'tunnels', link: 'WireguardPeer').destroy_all # (now devices.tunnels)

