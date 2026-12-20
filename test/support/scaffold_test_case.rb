# Integration tests of scaffold screens, as vue_scaffold's reference shows:
# sign in over HTTP, then call screens through the socket's dispatcher.
class ScaffoldTestCase < ActionDispatch::IntegrationTest
  Result = Struct.new(:status, :body)

  def sign_in(user, password)
    post '/en/admin/sessions', params: { login: user.login, password: password }, as: :json
    assert_response :ok
  end

  # One scaffold command, as the browser sends it over the socket.
  # _searching_, _sorting_, _pagination_ and _nesting_ are JSON-encoded like the client does.
  def scaffold(method, path, params = {})
    params = params.to_h { |k, v| [ k.to_s, k.to_s.match?(/\A_(searching|sorting|pagination|nesting|refresh)_\z/) && !v.is_a?(String) ? v.to_json : v ] }
    session = VueScaffold::Cable.session_record(cookies[VueScaffold::Cable.session_key])
    result = VueScaffold::Cable::Dispatcher.new(session_record: session, ip: '127.0.0.1', base_url: 'http://www.example.com', client: nil)
                                           .call(path: path, verb: method.to_s.upcase, params: params)
    Result.new(result.status, JSON.parse(result.json.to_json))
  end
end
