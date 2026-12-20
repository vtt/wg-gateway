class ApplicationController < ActionController::Base
  # current user, locale and per-request audit data (VueScaffold)
  include VueScaffold::RequestContext
  # state-changing requests must come from this site (instead of CSRF tokens)
  include VueScaffold::OriginCheck
  # Only allow modern browsers supporting webp images, web push, badges, import maps, CSS nesting, and CSS :has.
  allow_browser versions: :modern
end
