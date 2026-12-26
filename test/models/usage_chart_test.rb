require 'test_helper'

# Home's Usage (UsageChart): users connected and each exit node's traffic, a
# day a bar, over the last 30 days.
class UsageChartTest < ActiveSupport::TestCase
  setup do
    @now = Time.zone.parse('2026-12-20 15:30')
    @b = Node.create!(name: 'hub_b', endpoint: 'b.example.org', tunnel_ipv4: '10.20.0.0/24')
    @a = Node.create!(name: 'hub_a', endpoint: 'a.example.org', tunnel_ipv4: '10.10.0.0/24')
    @alice = VueScaffold::User.create!(login: 'alice', name: 'Alice', email: 'alice@example.invalid')
    @bob = VueScaffold::User.create!(login: 'bob', name: 'Bob', email: 'bob@example.invalid')
  end

  test 'nothing yet: says so' do
    assert_match 'No usage recorded yet', UsageChart.html(@now)
  end

  test 'traffic but no user devices (servers behind NAT alone): the users chart says so, not empty axes' do
    NodeUsage.create!(node: @a, hour: @now.beginning_of_hour - 2.hours, rx_bytes: 12.kilobytes, servers_peak: 1)
    html = UsageChart.html(@now)
    assert_match 'No user devices connected in the last 30 days', html
    assert_equal 1, html.scan('<svg').size, 'the traffic chart alone'
    assert_match 'hub_a, Sun 20 Dec: 12 KB', html
  end

  test 'a day\'s users (each once, whatever their devices and connections), its most devices at once, each node\'s traffic' do
    laptop, phone = %w[laptop phone].map { @alice.wireguard_configs.create!(name: it).reload.wireguard_peers.find_by!(node: @a) }
    desktop = @bob.wireguard_configs.create!(name: 'desktop').reload.wireguard_peers.find_by!(node: @b)
    day = @now.beginning_of_day
    session = ->(peer, from, to) { WireguardSession.create!(wireguard_peer: peer, node: peer.node, label: 'x', started_at: from, ended_at: to) }
    session.(laptop, day + 9.hours, day + 10.hours)
    session.(phone, day + 11.hours, day + 12.hours)
    session.(desktop, day - 1.day + 22.hours, day + 1.hour) # (over midnight: both days)
    WireguardSession.create!(wireguard_peer: laptop, node: @a, label: 'x', started_at: day - 3.days) # (open since: every day)
    NodeUsage.create!(node: @a, hour: day + 9.hours, rx_bytes: 3.gigabytes, tx_bytes: 1.gigabyte, devices_peak: 2)
    NodeUsage.create!(node: @b, hour: day + 9.hours, rx_bytes: 1.gigabyte, tx_bytes: 0, devices_peak: 1)
    NodeUsage.create!(node: @a, hour: day + 10.hours, rx_bytes: 0, tx_bytes: 0, devices_peak: 1)

    html = UsageChart.html(@now)
    assert_equal({ day.to_date => 2, (day - 1.day).to_date => 2, (day - 2.days).to_date => 1, (day - 4.days).to_date => 0 },
                 UsageChart.users_by_day([ day - 4.days, day - 2.days, day - 1.day, day ].map(&:to_date), @now))
    assert_match '<tr><td>Sun 20 Dec</td><td>2</td><td>3</td><td>4 GB</td><td>1 GB</td><td>5 GB</td></tr>', html, 'users, most at once (2 + 1 in one hour), hub_a, hub_b, the day\'s'
    assert_match 'Sun 20 Dec: 2 users connected, at most 3 devices at once', html
    assert_match 'hub_a, Sun 20 Dec: 4 GB', html
    assert_match '<th>hub_a</th><th>hub_b</th>', html, 'nodes by name'
    assert_match(/#257de0.{0,40}hub_a/m, html, 'a colour per node, by name: the first slot hub_a\'s')
    assert_match '<td>Sat 21 Nov</td>', html, '30 days: from 21 Nov'
    assert_no_match 'Fri 20 Nov', html
    assert_no_match(/<script|onload|onclick/i, html)
    assert_match '<table class="vs-dashboard-table vs-dashboard-striped', html, 'the gem\'s dashboard table: the theme\'s colours'
    assert_no_match 'class="table', html, 'not Bulma\'s (its own white background)'
    assert_equal 2, html.scan('preserveAspectRatio="none"').size, 'each chart stretched to the width (wider bars on a wider screen), its height fixed'
    assert_no_match '<text', html, 'its text in HTML: never stretched'
    assert_match 'justify-content:flex-end;"><span style="white-space:nowrap">20 Dec</span>', html, 'the last date against the right edge (spilling left, never past it: no scrollbar)'
    assert_match 'margin-top:2px;overflow:hidden', html
    users_axis = html[/Users connected each day.*?(<div style="flex:0 0 4.5em.*?<\/div>)/m, 1]
    assert_equal %w[2 1 0], users_axis.scan(%r{>([^<>]+)</span>}).flatten, 'the users axis down its left, top first'
    assert_match 'justify-content:space-between', users_axis, 'spread down the column (a flex column, not positioned)'
  end

  # the client sanitizes the widget's HTML (vue_scaffold's sanitize.js) and
  # drops styles that move things over the page: positioned axis labels ran
  # together inline ("012")
  test 'every style survives the gem\'s sanitizer: nothing positioned, no negative margins, no viewport units' do
    NodeUsage.create!(node: @a, hour: @now.beginning_of_hour - 2.hours, rx_bytes: 3.gigabytes, devices_peak: 1)
    peer = @alice.wireguard_configs.create!(name: 'laptop').reload.wireguard_peers.find_by!(node: @a)
    WireguardSession.create!(wireguard_peer: peer, node: @a, label: 'x', started_at: @now - 3.hours, ended_at: @now - 2.hours)
    dropped = /^\s*position\s*:|margin[\w-]*\s*:.*-|\d\s*(vw|vh|vmin|vmax)\b|^\s*(top|left|right|bottom|inset|z-index)\s*:/i # (sanitize.js's)
    styles = UsageChart.html(@now).scan(/style="([^"]*)"/).flatten
    assert_operator styles.size, :>, 10
    assert_empty styles.flat_map { it.split(';') }.grep(dropped)
  end
end
