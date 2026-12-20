# Where the gem's screens live (default '/admin'; '/' for the site's root).
# Read when routes are drawn, so set here rather than in to_prepare.
# VueScaffold.config.mount_path = '/admin'

# VueScaffold settings. App classes are reloadable, so configure after boot
# (and again on every reload in development).
Rails.application.config.to_prepare do
  VueScaffold.configure do |config|
    # layout of the page shell that boots the Vue client
    config.layout = 'scaffold'
    # base class of the gem's mailers (login, password reset notices)
    config.parent_mailer = 'ApplicationMailer'

    # Where an IP address is, for the audit trail, sessions and security
    # emails: "City, Region (CC)", or nil when unknown. Set up an IP2Location
    # database (free LITE edition available) as the README's "IP locations"
    # section shows, then:
    # config.ip2location = ->(ip) { IpLocation.lookup(ip) }

    # Single sign-on with any OpenID Connect provider (README: Single sign-on).
    # Register https://<your host>/admin/sessions/authorize as the redirect URI
    # (the mount path, then sessions/authorize).
    # config.sso = VueScaffold::SSO::OpenIDConnect.new(
    #   issuer: 'https://login.example.com',
    #   client_id: Rails.application.credentials.dig(:sso, :client_id),
    #   client_secret: Rails.application.credentials.dig(:sso, :client_secret))
    # config.sso_email_claim = 'email' # the claim that matches users
    # config.sso_signup = false        # create users for unknown emails

    # Origins besides this site allowed to make POST/PUT/DELETE requests.
    # config.allowed_origins = [ 'https://admin.example.com' ]

    # The dashboard at the root path.
    config.dashboard do |d|
      d.values('Application', area: :left, admin: true) do
        { 'Rails' => Rails.version, 'Ruby' => RUBY_VERSION, 'Environment' => Rails.env }
      end
      # d.scaffold 'Recent activity', model: 'VueScaffold::Audit' # a model's list (docs/actions.md: the widgets)
    end

    # `User` as a short name for VueScaffold::User in the app's code
    # (associations still say class_name: 'VueScaffold::User'); see the
    # README's "Integrating an app with existing users".
    # config.alias_user = 'User'
  end
end
