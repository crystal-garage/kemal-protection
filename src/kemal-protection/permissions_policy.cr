module Kemal::Protection
  # Permissions-Policy: which browser features the page may use. An empty list
  # turns a feature off.
  #
  # ```
  # use Kemal::Protection::PermissionsPolicy.new({"camera" => [] of String, "fullscreen" => ["self"]})
  # # Permissions-Policy: camera=(), fullscreen=(self)
  # ```
  class PermissionsPolicy < HeaderHandler
    FEATURE = /\A[a-z][a-z0-9-]*\z/

    getter headers : Hash(String, String)

    def initialize(features : Hash(String, Array(String)) = {"camera" => [] of String, "geolocation" => [] of String, "microphone" => [] of String})
      value = features.join(", ") do |feature, allowlist|
        raise Error.new("Permissions-Policy: #{feature.inspect} is not a feature name") unless feature.matches?(FEATURE)
        allowlist.each { |origin| Protection.check_token(origin, feature, /[\r\n;,()\s]/) }
        "#{feature}=(#{allowlist.join(' ')})"
      end
      @headers = {"Permissions-Policy" => value}
    end
  end
end
