class ApplicationMailer < ActionMailer::Base
  # from noreply@ the site_host, named after the site; replies to the site
  # admin (site_email), as vue_scaffold's notices
  default from: -> { email_address_with_name(VueScaffold.noreply_email, VueScaffold.site_title) },
          reply_to: -> { VueScaffold.site_admin_email }
  layout "mailer"
end
