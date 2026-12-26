# Home's Usage (admins): the last DAYS days, as two bar charts in plain
# SVG (an html widget: the gem's sanitizer keeps SVG, drops scripts). As
# postgrid's Mail by the hour: the SVG holds the bars and gridlines alone,
# stretched to the widget's width at a fixed height (preserveAspectRatio
# none: wider bars on a wider screen, never taller), its text around it in
# HTML (the axes, the legend: never stretched):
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
  HEIGHT = 140 # px, whatever the width
  SLOT = 10     # a day's width in the SVG's units (stretched to fit)
  TOP = 4       # the SVG's units (100 high) above the top gridline
  LINE = 1.2   # an axis label's line height (em): the label column a line taller than the chart
  GAP = 1.4     # between stacked segments: about 2px at HEIGHT

  module_function

  def html(now = Time.current)
    days = (0...DAYS).map { |ago| (now - ago.days).to_date }.reverse
    nodes = Node.order(:name).to_a
    usage = traffic_by_day(days, nodes)
    users = users_by_day(days, now)
    peaks = peaks_by_day(days)
    return '<p style="opacity:.7">No usage recorded yet: each exit node writes its hours as they end.</p>' if usage.values.all? { it.values.sum.zero? } && users.values.all?(&:zero?)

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
      x, w = slot(i)
      h = scale(count, top)
      tip = "#{day.strftime('%a %-d %b')}: #{count} #{'user'.pluralize(count)} connected, at most #{peaks[day]} #{'device'.pluralize(peaks[day])} at once"
      bar(x, w, 100 - h, h, SERIES[0], tip)
    end
    figure('Users connected each day', days, top, bars.join, &:to_s)
  end

  def traffic_chart(days, nodes, usage)
    return empty('Traffic through each exit node, each day', "No traffic recorded in the last #{DAYS} days") if usage.values.all? { it.values.sum.zero? }

    top = nice_bytes(usage.values.map { it.values.sum }.max)
    bars = days.each_with_index.map do |day, i|
      x, w = slot(i)
      y = 100
      nodes.select { usage[day][it.id].positive? }.each_with_index.map do |node, k|
        bytes = usage[day][node.id]
        h = scale(bytes, top)
        y -= h
        gap = k.zero? ? 0 : GAP # (a surface gap between segments)
        tip = "#{node.name}, #{day.strftime('%a %-d %b')}: #{size(bytes)}"
        bar(x, w, y, [ h - gap, 0.4 ].max, color(nodes, node), tip)
      end.join
    end
    legend = nodes.map { |node| %(<span style="margin-right:1em;white-space:nowrap"><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#{color(nodes, node)};margin-right:4px"></span>#{ERB::Util.h(node.name)}</span>) }.join
    figure('Traffic through each exit node, each day', days, top, bars.join, legend) { size(it) }
  end

  def table(days, nodes, usage, users, peaks)
    head = [ 'Day', 'Users', 'Most devices at once', *nodes.map(&:name), 'Traffic' ].map { "<th>#{ERB::Util.h(it)}</th>" }.join
    rows = days.reverse.map do |day|
      cells = [ day.strftime('%a %-d %b'), users[day], peaks[day], *nodes.map { size(usage[day][it.id]) }, size(usage[day].values.sum) ]
      "<tr>#{cells.map { "<td>#{ERB::Util.h(it)}</td>" }.join}</tr>"
    end
    # (the gem's dashboard table, as the other widgets': the theme's text and
    # row shade, no background of its own, Bulma's .table's white)
    %(<details style="margin-top:.5em"><summary style="opacity:.7;cursor:pointer">Table</summary><div style="overflow-x:auto"><table class="vs-dashboard-table vs-dashboard-striped vs-dashboard-numeric"><thead><tr>#{head}</tr></thead><tbody>#{rows.join}</tbody></table></div></details>)
  end

  # a chart with nothing to draw: its title and why, not empty axes
  def empty(title, message)
    %(<p class="is-size-7 has-text-weight-semibold" style="margin:.25em 0">#{ERB::Util.h(title)}</p>) +
      %(<p class="is-size-7" style="opacity:.7;margin-bottom:.75em">#{ERB::Util.h(message)}</p>)
  end

  # a chart: its title, legend, the axis values on the left (HTML), the
  # bars and gridlines (SVG, stretched to the width at HEIGHT), the dates
  # under them (HTML)
  def figure(title, days, top, bars, legend = nil, &label)
    ticks = [ 0, top / 2.0, top ]
    lines = ticks.map do |value|
      y = (100 - scale(value, top)).round(2)
      %(<line x1="0" x2="#{days.size * SLOT}" y1="#{y}" y2="#{y}" stroke="currentColor" stroke-opacity="#{value.zero? ? 0.35 : 0.12}" stroke-width="1" vector-effect="non-scaling-stroke"/>)
    end
    # the values down its left (top first), in a flex column: the gem's
    # sanitizer drops positioning (position, top...), so they'd run together
    # inline ("012"). The column is a line taller than the chart, its labels
    # spread from top to bottom, and the chart a half line lower: each label's
    # middle then on its gridline (the top one TOP units down: padding)
    values = ticks.reverse.map do |value|
      %(<span style="line-height:#{LINE}em;white-space:nowrap">#{ERB::Util.h(label.call(value.round))}</span>)
    end
    %(<p class="is-size-7 has-text-weight-semibold" style="margin:.25em 0">#{ERB::Util.h(title)}</p>) +
      (legend ? %(<p class="is-size-7" style="margin-bottom:.25em">#{legend}</p>) : '') +
      %(<div style="display:flex;align-items:flex-start;font-size:.75rem">) +
      %(<div style="flex:0 0 4.5em;box-sizing:border-box;height:calc(#{HEIGHT}px + #{LINE}em);padding-top:#{(HEIGHT * TOP / 100.0).round(2)}px;display:flex;flex-direction:column;justify-content:space-between;align-items:flex-end;opacity:.65">#{values.join}</div>) +
      %(<div style="flex:1 1 auto;min-width:0;margin-left:6px;padding-top:#{LINE / 2.0}em">) +
      %(<svg viewBox="0 0 #{days.size * SLOT} 100" preserveAspectRatio="none" role="img" aria-label="#{ERB::Util.h(title)}" style="display:block;width:100%;height:#{HEIGHT}px">#{lines.join}#{bars}</svg>) +
      x_labels(days) + '</div></div>'
  end

  # a date under every 7th bar (the last one's always), each under its bar.
  # A day's slot is narrower than its date: text wider than its box spills
  # to the right whatever its text-align (the last date past the widget's
  # edge: a scrollbar), so each is a flex item instead, centred (spilling
  # evenly both sides), the last one's against the right edge (spilling left)
  def x_labels(days)
    cells = days.each_with_index.map do |day, i|
      shown = (days.size - 1 - i) % 7 == 0
      last = i == days.size - 1
      %(<span style="flex:1 1 0;min-width:0;display:flex;justify-content:#{last ? 'flex-end' : 'center'};#{'visibility:hidden' unless shown}"><span style="white-space:nowrap">#{day.strftime('%-d %b')}</span></span>)
    end
    %(<div style="display:flex;opacity:.65;margin-top:2px;overflow:hidden">#{cells.join}</div>) # (a spill never past its edges)
  end

  # a bar (square: stretched with the chart, a rounded corner wouldn't stay
  # round), its tooltip its numbers
  def bar(x, w, y, h, fill, tip)
    %(<rect x="#{x.round(2)}" y="#{y.round(2)}" width="#{w.round(2)}" height="#{h.round(2)}" fill="#{fill}"><title>#{ERB::Util.h(tip)}</title></rect>)
  end

  # a day's bar: 70% of its slot, centred
  def slot(i) = [ i * SLOT + SLOT * 0.15, SLOT * 0.7 ]

  # a value's height in the SVG's units (100 high, TOP of it above the top value)
  def scale(value, top) = top.to_f.zero? ? 0 : value.to_f / top * (100 - TOP)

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
