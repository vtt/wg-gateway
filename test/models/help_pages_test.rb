require 'test_helper'

# The app's help pages (config/helps): they load, links between pages lead
# somewhere, and each is stored as its file says (what the sanitizer would
# change on save leaves a page looking edited, so later syncs skip it).
class HelpPagesTest < ActiveSupport::TestCase
  APP_DIR = Rails.root.join('config/helps').to_s

  test 'every page loads, and is stored as its file says' do
    VueScaffold::Helps.sync!(force: true)
    names = VueScaffold::Helps.pages([ APP_DIR ]).keys
    assert_includes names, 'vpn.connecting'

    names.each do |name|
      help = VueScaffold::Help.unscoped.find_by(name:)
      assert help, "#{name} not loaded"
      assert_equal help.data['vs_help'], VueScaffold::Helps.current(help), "#{name} changed when saved (the sanitizer rewrote it)"
    end
  end

  test 'links between pages lead to a page' do
    all = VueScaffold::Helps.pages
    VueScaffold::Helps.pages([ APP_DIR ]).each_value do |page|
      page.content.scan(/#help:([\w.]+)/).flatten.each do |target|
        assert all.key?(target), "#{page.name} links to #{target}, which is no page"
      end
      assert all.key?(page.meta['parent']), "#{page.name}'s parent #{page.meta['parent']} is no page" if page.meta['parent']
    end
  end
end
