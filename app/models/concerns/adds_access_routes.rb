# "Add access route" in a Team's context menu: a form for a new AccessRoute
# to that team (granted to a group: its enabled members reach the team's
# servers), made without leaving the list.
#
# The model declares the action (ACTION, in vs_config actions:) and puts
# Actions in its ScaffoldActions. Offered to whoever may create grants, on
# the rows they may read; the grant itself is checked as any AccessRoute
# create (its rules, and its columns').
module AddsAccessRoutes
  extend ActiveSupport::Concern

  ACTION = { add_access_route: { type: :member, label: 'Add access route', icon: 'fa-user-lock' } }.freeze

  class_methods do
    def add_access_route_authorized_for?(user, record = nil, options = {})
      return false unless AccessRoute.authorized_for?(user, 'create')

      record ? record.authorized_for?(user, 'read') : authorized_for?(user, 'read')
    end
  end

  # (ScaffoldActions: run by the request's handler, with its @model, @record,
  # @user, params and helpers)
  module Actions
    GRANT_FIELDS = %w[group_id enabled starts_at expires_at description].freeze

    # GET: the form (or some of its fields, refreshed: the group select
    # searched or paged); POST: the grant made from it
    def action_add_access_route
      access = AccessRoute.new(enabled: true, team: @record)
      if @verb == 'POST'
        fields = GRANT_FIELDS.select { AccessRoute.authorized_column_for?(@user, 'create', it) }
        access.assign_attributes(params.permit(*fields).to_h)
        return unauthorized unless access.authorized_for?(@user, 'create')

        if access.save
          @status = "Access route added: #{access.to_label}"
          @json['_refresh_'] = true # (its Access count)
          respond(@json, :created)
        else
          @json['errors'] = access.errors
          respond(@json, :not_acceptable)
        end
      else
        refreshed = params['_refresh_'].is_a?(String) ? (JSON.parse(params['_refresh_']) rescue {}) : {}
        refreshed.each { |column, value| access[column] = value['value'] if GRANT_FIELDS.include?(column) && value.is_a?(Hash) && value.key?('value') }
        refreshed['group'].then { access.group_id = it['value'] if it.is_a?(Hash) && it.key?('value') } # (the select's column)
        only = form_only
        path = @model.vs_member_path('add_access_route', id: @record.id)
        @json['_panel_'] = {
          id: @record.id, model: @model.name, path: path, refresh_params: {},
          buttons: [ { label: I18n.t('scaffold.buttons.create'), method: 'POST', url: path, primary: true }, { label: I18n.t('scaffold.buttons.cancel'), cancel: true } ],
          components: add_access_route_fields(access).select { only.nil? || only.include?(it['column']) },
          label: "New access route to #{@record.to_label}", groups: []
        }
        respond(@json, :ok)
      end
    end

    private

    def add_access_route_fields(access)
      [ add_access_route_group(access),
        add_access_route_field(access, 'enabled', 'checkbox', required: true),
        add_access_route_field(access, 'starts_at', 'datetime', description: 'None: from now'),
        add_access_route_field(access, 'expires_at', 'datetime', description: 'None: until revoked'),
        add_access_route_field(access, 'description', 'string', description: 'Why it was granted (a ticket, a project)') ]
        .select { AccessRoute.authorized_column_for?(@user, 'create', it['options']['column']) }
    end

    # one of the groups the user may read: the gem's select, searched and paged
    def add_access_route_group(access)
      query = VueScaffold::Group.authorized_query(@user)
      query = VueScaffold::Group.vs_select_scope(query) if VueScaffold::Group.respond_to?(:vs_select_scope)
      choices = select_records(VueScaffold::Group, query, value: access.group_id, search: select_search(params_select_options, 'group_id'), offset: select_offset(params_select_options, 'group_id'))
      { 'batched' => nil, 'column' => 'group', 'label' => 'Group', 'value' => access.group_id, 'ui' => 'select',
        'options' => { 'description' => 'Its enabled members reach it', 'required' => true, 'error' => nil, 'input' => false }.merge(choices).merge('column' => 'group_id'), 'validated' => true }
    end

    def add_access_route_field(access, column, ui, required: false, description: nil)
      value = VueScaffold::Model.client_value(AccessRoute, column, access[column])
      { 'batched' => nil, 'column' => column, 'label' => AccessRoute.human_attribute_name(column), 'value' => value, 'ui' => ui,
        'options' => { 'description' => description, 'required' => required, 'error' => nil, 'input' => false, 'column' => column }, 'validated' => true }
    end

    # a select's search and page, as a refresh sends them ({ column => { search:, offset: } })
    def params_select_options
      refreshed = params['_refresh_'].is_a?(String) ? (JSON.parse(params['_refresh_']) rescue {}) : {}
      { search: refreshed.transform_values { it.is_a?(Hash) ? it['search'] : nil }.compact,
        offset: refreshed.transform_values { it.is_a?(Hash) ? it['offset'] : nil }.compact }
    end
  end
end
