module ApplicationCable
  class Connection < ActionCable::Connection::Base
    # authenticates sockets from the session cookie (VueScaffold)
    include VueScaffold::Connection
  end
end
