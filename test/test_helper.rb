ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"
Dir[File.expand_path('support/**/*.rb', __dir__)].each { require it }

module ActiveSupport
  class TestCase
    # One process: parallel workers each need their own database, loaded
    # from a schema dump, and this app keeps none (the migrations build it:
    # the gem's schemas and triggers aren't in a dump). The suite is quick.
    parallelize(workers: 1)

    # Setup all fixtures in test/fixtures/*.yml for all tests in alphabetical order.
    fixtures :all

    # Add more helper methods to be used by all tests here...
  end
end
