require_relative "boot"

require "rails"
# Pick the frameworks you want:
require "active_model/railtie"
require "active_job/railtie"
require "active_record/railtie"
# require "active_storage/engine"
require "action_controller/railtie"
require "action_mailer/railtie"
# require "action_mailbox/engine"
# require "action_text/engine"
require "action_view/railtie"
require "action_cable/engine"
require "rails/test_unit/railtie"

# Require the gems listed in Gemfile, including any gems
# you've limited to :test, :development, or :production.
Bundler.require(*Rails.groups)

module VPN
  class Application < Rails::Application
    # db/structure.sql: VueScaffold's tables are in their own PostgreSQL
    # schema (admin), which db/schema.rb would leave out
    config.active_record.schema_format = :sql
    # Initialize configuration defaults for originally generated Rails version.
    config.load_defaults 8.1
    # Rails 6.1+ defaults mail to the 'default' queue; keep the dedicated
    # 'mailers' queue so config/skiplock.yml queue priorities still apply.
    config.action_mailer.deliver_later_queue_name = :mailers
    # Forgery protection checks the request origin (VueScaffold::OriginCheck in
    # ApplicationController) instead of CSRF tokens.
    config.action_controller.default_protect_from_forgery = false
    config.generators do |g|
      g.orm :active_record, primary_key_type: :uuid
    end

    # Settings in config/environments/* take precedence over those specified here.
    # Application configuration can go into files in config/initializers
    # -- all .rb files in that directory are automatically loaded after loading
    # the framework and any gems in your application.

    # Don't generate system test files.
    config.generators.system_tests = nil
    config.cache_store = :redis_cache_store, { url: "redis://localhost:6379/0" }
    config.active_job.queue_adapter = :skiplock
    config.action_cable.mount_path = nil # vue_scaffold mounts it under /admin (config.cable_path: /admin/ws)
    config.i18n.default_locale = :en
    config.action_mailer.delivery_method = :sendmail
    config.active_record.dump_schema_after_migration = false
    config.action_dispatch.rescue_responses = {
      'ActionController::RoutingError'               => :not_found,
      'AbstractController::ActionNotFound'           => :not_found,
      'ActionController::MethodNotAllowed'           => :method_not_allowed,
      'ActionController::UnknownHttpMethod'          => :method_not_allowed,
      'ActionController::NotImplemented'             => :not_implemented,
      'ActionController::UnknownFormat'              => :not_acceptable,
      'ActionController::InvalidAuthenticityToken'   => :unprocessable_entity,
      'ActionController::InvalidCrossOriginRequest'  => :unprocessable_entity,
      'ActionDispatch::Http::Parameters::ParseError' => :bad_request,
      'ActionController::BadRequest'                 => :bad_request,
      'ActionController::ParameterMissing'           => :bad_request,
      'Rack::QueryParser::ParameterTypeError'        => :bad_request,
      'Rack::QueryParser::InvalidParameterError'     => :bad_request,
      'Mime::Type::InvalidMimeType'                  => :bad_request,
      'ActiveRecord::RecordNotFound'                 => :not_found,
      'ActiveRecord::StaleObjectError'               => :conflict,
      'ActiveRecord::RecordInvalid'                  => :unprocessable_entity,
      'ActiveRecord::RecordNotSaved'                 => :unprocessable_entity
    }
  end
end
