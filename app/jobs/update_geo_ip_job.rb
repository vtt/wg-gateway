# IP2Location's DB3 LITE database, its IPv6 edition, which holds the IPv4
# ranges too (storage/ip2location/IP2LOCATION-LITE-DB3.IPV6.BIN: GeoIP's
# sign-in places), fetched when it's missing or a month old: checked daily,
# so a new server has it within a day and the rest a month apart.
# IP2Location allows 5 downloads a day per token; a refusal (it answers 200
# with a sentence, not a zip) or anything else wrong leaves the database there
# as it was, and the next attempt waits ATTEMPT_EVERY. The download goes to a
# file of its own, is unpacked into another, and replaces the database only
# whole (a rename: GeoIP opens the new one at its next lookup); the IPv4-only
# edition used before is deleted then. The token travels in the request
# alone, never on a command line.
class UpdateGeoIPJob < ApplicationJob
  queue_as :default
  CRON = '30 4 * * *' # daily (only fetched when missing or older than REFRESH_AFTER)
  URL = 'https://www.ip2location.com/download'.freeze # (no trailing slash: IP2Location answers that with 404 since late Dec 2026)
  CODE = 'DB3LITEBINIPV6'.freeze # (IP2Location's name for it in the download)
  FILE = 'IP2LOCATION-LITE-DB3.IPV6.BIN'.freeze
  OLD_FILES = %w[IP2LOCATION-LITE-DB3.BIN].freeze # (the IPv4-only edition, before)
  REFRESH_AFTER = 30.days
  ATTEMPT_EVERY = 12.hours # (a refused or failed download: not again before this)
  MIN_SIZE = 10.megabytes   # (the real file is larger than the IPv4 edition's 48 MB; anything smaller isn't it)
  MUTEX = Mutex.new

  class << self
    attr_writer :dir, :token # (tests: a folder and a token of their own)
    def dir = @dir || Rails.root.join('storage', 'ip2location')
    def token = @token || Rails.application.credentials.ip2location_token
  end
  def self.path = dir.join(FILE)

  def perform(force: false)
    return unless MUTEX.try_lock
    return unless force || due?
    token = self.class.token.presence or return Rails.logger.warn('GeoIP: no ip2location_token in the credentials: not fetched')
    FileUtils.mkdir_p(self.class.dir)
    attempted!
    zip = self.class.dir.join('db3lite.zip.part')
    bin = self.class.dir.join("#{FILE}.part")
    download(token, zip) or return
    unpack(zip, bin) or return
    File.rename(bin, self.class.path)
    OLD_FILES.each { FileUtils.rm_f(self.class.dir.join(it)) }
    Rails.logger.info "GeoIP: #{FILE} updated (#{File.size(self.class.path) / 1.megabyte} MB)"
  ensure
    [ zip, bin ].compact.each { |file| FileUtils.rm_f(file) }
    MUTEX.unlock if MUTEX.owned?
  end

  private

  # missing or old, and not tried lately
  def due?
    path = self.class.path
    stale = !File.exist?(path) || File.mtime(path) < REFRESH_AFTER.ago
    tried = (Time.zone.parse(File.read(attempt_file)) rescue nil)
    stale && (tried.nil? || tried < ATTEMPT_EVERY.ago)
  end

  def attempt_file = self.class.dir.join('.geoip_attempt')
  def attempted! = File.write(attempt_file, Time.current.iso8601)

  REDIRECTS = 3 # (IP2Location answers 302: the file from another address)

  # the zip, or false (said why: IP2Location's sentence, never the token).
  # A redirect followed (https only, a few at most): the file is served
  # from elsewhere; the address it names never said (it may carry the token)
  def download(token, to)
    uri = URI(URL)
    uri.query = URI.encode_www_form(token: token, file: CODE)
    (REDIRECTS + 1).times do
      location = nil
      Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 30, read_timeout: 300) do |http|
        http.request(Net::HTTP::Get.new(uri)) do |response|
          if response.is_a?(Net::HTTPRedirection)
            location = response['location'].to_s
          else
            return refused("HTTP #{response.code}") unless response.is_a?(Net::HTTPSuccess)
            File.open(to, 'wb') { |file| response.read_body { |chunk| file.write(chunk) } }
          end
        end
      end
      break unless location
      next_uri = (URI.join(uri.to_s, location) rescue nil)
      return refused('a redirect elsewhere than https') unless next_uri.is_a?(URI::HTTPS)
      uri = next_uri
    end
    return refused("more than #{REDIRECTS} redirects") unless File.exist?(to)
    head = File.binread(to, 4).to_s
    return true if head == "PK\x03\x04".b
    refused(File.read(to, 300).to_s.scrub.strip.presence || 'an empty answer')
  rescue SystemCallError, SocketError, Timeout::Error, OpenSSL::SSL::SSLError, Net::HTTPError => e
    refused("#{e.class}: #{e.message}")
  end

  # its database out of the zip, whole, or false
  def unpack(zip, to)
    return refused("unzip: no #{FILE} in it") unless system('unzip', '-p', zip.to_s, FILE, out: to.to_s, err: File::NULL)
    return refused("#{FILE} only #{File.size(to)} bytes") if File.size(to) < MIN_SIZE
    true
  rescue SystemCallError => e
    refused("unzip: #{e.message}")
  end

  def refused(why)
    Rails.logger.warn "GeoIP: #{FILE} not updated (kept as it was): #{why.to_s.squish.first(200)}"
    false
  end
end
