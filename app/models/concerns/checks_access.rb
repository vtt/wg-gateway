# "Access check" on a server's menu (pick the user) and on a device's (pick
# the server): a form with one select, then AccessCheck's steps in a
# message, as the Tunnel check's. The model declares ACTION (in vs_config
# actions:) and its access_check_authorized_for?, and puts Actions in its
# ScaffoldActions.
module ChecksAccess
  ACTION = { access_check: { type: :member, label: 'Access check', icon: 'fa-user-check' } }.freeze

  ICONS = { ok: [ 'fa-check-circle', 'has-text-success' ], fail: [ 'fa-times-circle', 'has-text-danger' ],
            warn: [ 'fa-exclamation-triangle', 'has-text-warning-dark' ], info: [ 'fa-info-circle', 'has-text-grey' ] }.freeze

  module_function

  # steps ([ state, text, hint HTML or nil ]) as a list, and the message's colour
  def checklist_html(steps, lead = nil)
    items = steps.map do |state, text, hint|
      icon, css = ICONS.fetch(state)
      %(<li style="margin-bottom: .5em"><span class="icon #{css}"><i class="fas #{icon}"></i></span> #{ERB::Util.h(text)}) +
        (hint ? %(<br><span class="has-text-grey" style="margin-left: 2em; display: inline-block">#{hint}</span>) : '') + '</li>'
    end
    %(#{"<p style=\"margin-bottom: .75em\"><strong>#{ERB::Util.h(lead)}</strong></p>" if lead}<ul>#{items.join}</ul>)
  end

  def checklist_css(steps)
    states = steps.map(&:first)
    states.include?(:fail) ? 'is-danger' : (states.include?(:warn) ? 'is-warning' : 'is-success')
  end

  # the check's verdict, in a line
  def verdict(check)
    who = check.device ? "#{check.user.to_label}'s #{check.device.name}" : check.user.to_label
    ready = check.ready_devices
    if !check.reached? then "#{who} can't reach #{check.server.name}"
    elsif check.device then ready.any? ? "#{who} reaches #{check.server.name}" : "#{check.user.to_label} is granted #{check.server.name}, but this device isn't ready"
    elsif ready.empty? then "#{who} is granted #{check.server.name}, but no device of theirs is ready"
    else "#{who} reaches #{check.server.name} (from #{ready.to_sentence})"
    end
  end

  # (ScaffoldActions: run by the request's handler, with its @model, @record,
  # @user, params and helpers)
  module Actions
    private

    # GET: the form, its one select (searched or paged as the gem's)
    def access_check_panel(model:, query:, column:, label:, description:, title:)
      refreshed = params['_refresh_'].is_a?(String) ? (JSON.parse(params['_refresh_']) rescue {}) : {}
      value = refreshed[column].then { it['value'] if it.is_a?(Hash) }
      options = refreshed.transform_values { it.is_a?(Hash) ? it : {} }
      key = "#{column}_id"
      query = model.vs_select_scope(query) if model.respond_to?(:vs_select_scope)
      choices = select_records(model, query, value:,
                                             search: select_search({ search: options.transform_values { it['search'] }.compact }, key),
                                             offset: select_offset({ offset: options.transform_values { it['offset'] }.compact }, key))
      field = { 'batched' => nil, 'column' => column, 'label' => label, 'value' => value, 'ui' => 'select',
                'options' => { 'description' => description, 'required' => true, 'error' => nil, 'input' => false }.merge(choices).merge('column' => key), 'validated' => true }
      path = @model.vs_member_path('access_check', id: @record.id)
      @json['_panel_'] = {
        id: @record.id, model: @model.name, path:, refresh_params: {},
        buttons: [ { label: 'Check', method: 'POST', url: path, primary: true }, { label: I18n.t('scaffold.buttons.cancel'), cancel: true } ],
        components: [ field ], label: title, groups: []
      }
      respond(@json, :ok)
    end

    # POST: the steps, in a message (the panel closes)
    def access_check_result(check)
      @status = ChecksAccess.verdict(check)
      @json['_message_'] = { label: "Access check: #{check.server.name}", text: ChecksAccess.checklist_html(check.steps, @status), css_class: ChecksAccess.checklist_css(check.steps) }
      respond(@json, :ok)
    end

    def access_check_refused(column, text)
      @json['errors'] = { column => [ text ] }
      respond(@json, :not_acceptable)
    end
  end
end
