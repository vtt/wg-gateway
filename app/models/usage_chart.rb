# Home's Usage (admins): the last DAYS days, as two bar charts in plain
# SVG (an html widget: the gem's sanitizer keeps SVG, drops scripts):
#
# - Users connected: each day, the users with a device connected at some
#   point that day (their connections, WireguardSession: devices deleted
#   since left out), the most devices connected at once in its tooltip
#   (the exit nodes' hourly peaks, NodeUsage, added up across nodes);
# - Traffic: each day, the bytes through each exit node (NodeUsage: every
#   tunnel's, servers behind NAT too), stacked, a colour per node (by name,
#   the same every day and every chart: never by rank).
#
# Each bar's tooltip says its numbers; a table under them lists them all.
# Days in the app's time zone; today's up to the last whole hour (a node
# writes an hour once it's over).
module UsageChart
  DAYS = 30
  # categorical, in this order (validated: the data-viz reference palette's
  # first eight slots, adjacent pairs colourblind-safe)
  SERIES = %w[#257de0 #f47230 #00b894 #f2a600 #ee7fac #008a17 #6a4ce2 #ec4647].freeze
  OTHER = '#8c8c8c'
  WIDTH = 640
  HEIGHT = 150
  LEFT = 56 # (the axis labels)
  BOTTOM = 18
  TOP = 8
  # the widest a chart grows (a wide screen: the size it has at 1080p, not
  # stretched taller and its text larger); narrower, it shrinks to fit
  MAX_WIDTH = 900

  module_function

  def html(now = Time.current)
    days = (0...DAYS).map { |ago| (now - ago.days).to_date }.reverse
    nodes = Node.order(:name).to_a
    usage = traffic_by_day(days, nodes)
    users = users_by_day(days, now)
    peaks = peaks_by_day(days)
    return '<p class="has-text-grey">No usage recorded yet: each exit node writes its hours as they end.</p>' if usage.values.all? { it.values.sum.zero? } && users.values.all?(&:zero?)

    [ users_chart(days, users, peaks), traffic_chart(days, nodes, usage), table(days, nodes, usage, users, peaks) ].join
  end

  # { date => { node_id => bytes } }
  def traffic_by_day(days, nodes)
    result = days.to_h { [ it, Hash.new(0) ] }
    NodeUsage.where(hour: days.first.in_time_zone..).pluck(:hour, :node_id, :rx_bytes, :tx_bytes).each do |hour, node_id, rx, tx|
      day = hour.in_time_zone.to_date
      result[day][node_id] += rx + tx if result.key?(day)
    end
    result
  end

  # { date => users with a device connected at some point that day }
  def users_by_day(days, now)
    from = days.first.in_time_zone
    rows = WireguardSession.joins(wireguard_peer: :wireguard_config).merge(WireguardConfig.unscoped.devices)
                           .where(started_at: ...(days.last + 1).in_time_zone).where('wireguard_sessions.ended_at IS NULL OR wireguard_sessions.ended_at >= ?', from)
                           .pluck(:started_at, :ended_at, 'wireguard_configs.configurable_id')
    days.to_h do |day|
      first, last = day.in_time_zone, (day + 1).in_time_zone
      [ day, rows.select { |started, ended, _| started < last && (ended || now) >= first }.map(&:last).uniq.size ]
    end
  end

  # { date => the most devices connected at once, across the nodes (an hour's peaks added up) }
  def peaks_by_day(days)
    hours = NodeUsage.where(hour: days.first.in_time_zone..).group(:hour).sum(:devices_peak)
    days.to_h { |day| [ day, hours.select { |hour, _| hour.in_time_zone.to_date == day }.values.max.to_i ] }
  end

  def users_chart(days, users, peaks)
    return empty('Users connected each day', "No user devices connected in the last #{DAYS} days") if users.values.all?(&:zero?)

    top = [ nice(users.values.max), 2 ].max # (whole numbers: half of it one too)
    bars = days.each_with_index.map do |day, i|
      count = users[day]
      x, w = slot(i, days.size)
      h = scale(count, top)
      tip = "#{day.strftime('%a %-d %b')}: #{count} #{'user'.pluralize(count)} connected, at most #{peaks[day]} #{'device'.pluralize(peaks[day])} at once"
      bar(x, w, base_y - h, h, SERIES[0], tip, round: true)
    end
    figure('Users connected each day', axis(top, &:to_s) + bars.join + x_labels(days))
  end

  def traffic_chart(days, nodes, usage)
    return empty('Traffic through each exit node, each day', "No traffic recorded in the last #{DAYS} days") if usage.values.all? { it.values.sum.zero? }

    top = nice_bytes(usage.values.map { it.values.sum }.max)
    bars = days.each_with_index.map do |day, i|
      x, w = slot(i, days.size)
      y = base_y
      shown = nodes.select { usage[day][it.id].positive? }
      shown.each_with_index.map do |node, k|
        bytes = usage[day][node.id]
        h = scale(bytes, top)
        y -= h
        gap = k.zero? ? 0 : 1 # (a 2px surface gap between segments: 1px off each)
        tip = "#{node.name}, #{day.strftime('%a %-d %b')}: #{size(bytes)}"
        bar(x, w, y, [ h - gap, 0.5 ].max, color(nodes, node), tip, round: k == shown.size - 1)
      end.join
    end
    legend = nodes.map { |node| %(<span style="margin-right:1em;white-space:nowrap"><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#{color(nodes, node)};margin-right:4px"></span>#{ERB::Util.h(node.name)}</span>) }.join
    figure('Traffic through each exit node, each day', axis(top) { size(it) } + bars.join + x_labels(days), legend)
  end

  def table(days, nodes, usage, users, peaks)
    head = [ 'Day', 'Users', 'Most devices at once', *nodes.map(&:name), 'Traffic' ].map { "<th>#{ERB::Util.h(it)}</th>" }.join
    rows = days.reverse.map do |day|
      cells = [ day.strftime('%a %-d %b'), users[day], peaks[day], *nodes.map { size(usage[day][it.id]) }, size(usage[day].values.sum) ]
      "<tr>#{cells.map { "<td>#{ERB::Util.h(it)}</td>" }.join}</tr>"
    end
    %(<details style="margin-top:.5em"><summary class="has-text-grey">Table</summary><div class="table-container"><table class="table is-narrow is-fullwidth is-size-7"><thead><tr>#{head}</tr></thead><tbody>#{rows.join}</tbody></table></div></details>)
  end

  # a chart with nothing to draw: its title and why, not empty axes
  def empty(title, message)
    %(<p class="is-size-7 has-text-weight-semibold" style="margin:.25em 0">#{ERB::Util.h(title)}</p>) +
      %(<p class="is-size-7 has-text-grey" style="margin-bottom:.75em">#{ERB::Util.h(message)}</p>)
  end

  def figure(title, body, legend = nil)
    %(<p class="is-size-7 has-text-weight-semibold" style="margin:.25em 0">#{ERB::Util.h(title)}</p>) +
      (legend ? %(<p class="is-size-7" style="margin-bottom:.25em">#{legend}</p>) : '') +
      %(<svg viewBox="0 0 #{WIDTH} #{HEIGHT}" width="100%" role="img" aria-label="#{ERB::Util.h(title)}" style="display:block;max-width:#{MAX_WIDTH}px;font-size:10px">#{body}</svg>)
  end

  # recessive gridlines at 0, half and the top, their values on the left
  def axis(top)
    [ 0, top / 2.0, top ].map do |value|
      y = base_y - scale(value, top)
      %(<line x1="#{LEFT}" x2="#{WIDTH}" y1="#{y.round(1)}" y2="#{y.round(1)}" stroke="currentColor" stroke-opacity="#{value.zero? ? 0.35 : 0.12}" stroke-width="1"/>) +
        %(<text x="#{LEFT - 6}" y="#{(y + 3).round(1)}" text-anchor="end" fill="currentColor" fill-opacity="0.65">#{ERB::Util.h(yield(value.round))}</text>)
    end.join
  end

  # a date under every 7th bar (the last one's always: ending at its bar's end)
  def x_labels(days)
    days.each_with_index.filter_map do |day, i|
      next unless (days.size - 1 - i) % 7 == 0

      x, w = slot(i, days.size)
      last = i == days.size - 1
      %(<text x="#{(last ? x + w : x + w / 2).round(1)}" y="#{HEIGHT - 4}" text-anchor="#{last ? 'end' : 'middle'}" fill="currentColor" fill-opacity="0.65">#{day.strftime('%-d %b')}</text>)
    end.join
  end

  # a bar: its top corners rounded (4px, the data end) when it's the top
  # one, a hit area the whole column high for its tooltip
  def bar(x, w, y, h, fill, tip, round:)
    r = round ? [ 4, w / 2, h ].min : 0
    path = "M#{x.round(1)},#{(y + h).round(1)} V#{(y + r).round(1)} Q#{x.round(1)},#{y.round(1)} #{(x + r).round(1)},#{y.round(1)} " \
           "H#{(x + w - r).round(1)} Q#{(x + w).round(1)},#{y.round(1)} #{(x + w).round(1)},#{(y + r).round(1)} V#{(y + h).round(1)} Z"
    %(<g><title>#{ERB::Util.h(tip)}</title><path d="#{path}" fill="#{fill}"/></g>)
  end

  def slot(i, count)
    step = (WIDTH - LEFT).to_f / count
    [ LEFT + i * step + step * 0.15, step * 0.7 ]
  end

  def base_y = HEIGHT - BOTTOM
  def scale(value, top) = top.to_f.zero? ? 0 : value.to_f / top * (base_y - TOP)

  # the axis top: the largest value rounded up to 1, 2 or 5 times a power of ten
  def nice(value)
    return 1 if value.to_f <= 0

    power = 10**Math.log10(value).floor
    [ 1, 2, 5, 10 ].map { it * power }.find { it >= value }
  end

  # in bytes: rounded up as above in the unit it's shown in (KB, MB, GB:
  # powers of 1024), so the axis reads 20 GB, not 18.6 GB
  def nice_bytes(value)
    return 1024**3 if value.to_f <= 0

    unit = 1024**[ (Math.log(value) / Math.log(1024)).floor, 0 ].max
    nice(value.to_f / unit) * unit
  end

  def color(nodes, node) = SERIES[nodes.index(node)] || OTHER
  def size(bytes) = bytes.to_i.zero? ? '0' : ActiveSupport::NumberHelper.number_to_human_size(bytes)
end
