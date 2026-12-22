module Kemal::Protection
  # Content-Security-Policy: what a page may load and run.
  #
  # ```
  # use Kemal::Protection::ContentSecurityPolicy.new({
  #   "default-src" => ["'self'"],
  #   "object-src"  => ["'none'"],
  #   "sandbox"     => [] of String,
  # })
  # ```
  class ContentSecurityPolicy < HeaderHandler
    DIRECTIVES = %w[
      default-src script-src script-src-elem script-src-attr style-src style-src-elem style-src-attr
      img-src font-src connect-src media-src object-src frame-src child-src worker-src manifest-src
      frame-ancestors base-uri form-action sandbox upgrade-insecure-requests report-uri report-to
    ]

    getter headers : Hash(String, String)

    # `report_only`: the browser reports violations and blocks nothing.
    def initialize(policy : Hash(String, Array(String)), report_only : Bool = false)
      name = report_only ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy"
      @headers = {name => self.class.build(policy)}
    end

    # The header value, such as "default-src 'self'; sandbox". A route can use
    # it to set its own policy.
    def self.build(policy : Hash(String, Array(String))) : String
      raise Error.new("Content-Security-Policy: no directives") if policy.empty?

      policy.join("; ") do |directive, sources|
        raise Error.new("Content-Security-Policy: unknown directive #{directive.inspect}") unless DIRECTIVES.includes?(directive)
        sources.each { |source| Protection.check_token(source, directive, /[\r\n;,\s]/) }
        ([directive] + sources).join(' ')
      end
    end
  end
end
