ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"
require "webmock/minitest" # (no real HTTP: IP2Location's download stubbed)
Dir[File.expand_path('support/**/*.rb', __dir__)].each { require it }

# a write the cluster would refuse (a claimed unique index set by upsert,
# update_columns, raw SQL, without a claim) fails its test here, not on the
# nodes (vue_scaffold's replication: vs_unique_after_the_fact, Claiming)
VueScaffold::Replication::WriteCheck.enable!

module ActiveSupport
  class TestCase
    # One process: parallel workers each need their own database, loaded
    # from a schema dump, and this app keeps none (the migrations build it:
    # the gem's schemas and triggers aren't in a dump). The suite is quick.
    parallelize(workers: 1)

    # Setup all fixtures in test/fixtures/*.yml for all tests in alphabetical order.
    fixtures :all

    # a group of these users (enabled members): access is granted to groups only
    def group_of(*users, name: "#{users.map(&:login).join('+')} #{SecureRandom.hex(3)}")
      VueScaffold::Group.create!(name:).tap { |group| users.each { VueScaffold::Membership.create!(group:, user: it) } }
    end

    # access to these servers granted to the group (VPNPermission), as Add to
    # security group grants it
    def grant_access(group, *servers, enabled: true)
      servers.flatten.map { VueScaffold::Permission.create!(group:, name: VPNPermission::ACCESS, item: it, permissible_self: true, enabled:) }
    end
  end
end
