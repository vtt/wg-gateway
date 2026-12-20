# VueScaffold keeps sessions in admin.sessions (it sets the table and the
# serializer); the WebSocket authenticates from them.
Rails.application.config.session_store(:active_record_store, key: '_session')
