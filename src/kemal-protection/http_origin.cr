module Kemal::Protection
  # Refuses a POST, PUT, PATCH or DELETE sent by a page of another site: a
  # second line of defense against CSRF, next to form tokens.
  #
  # Browsers send `Sec-Fetch-Site`; it decides when present. Without it, the
  # `Origin` header must be the origin of the request. A request with neither,
  # such as one from curl or another server, passes.
  #
  # ```
  # use Kemal::Protection::HttpOrigin.new(permitted_origins: ["https://app.example.com"])
  # ```
  class HttpOrigin < RequestCheck
    SAFE_METHODS = %w[GET HEAD OPTIONS TRACE]

    @permitted_origins : Array(String)

    # `permitted_origins`: other origins that may send these requests, such as
    # "https://admin.example.com". `same_site`: also allow other subdomains of
    # the same site (Sec-Fetch-Site: same-site).
    def initialize(permitted_origins : Array(String) = [] of String, @same_site : Bool = false)
      @permitted_origins = permitted_origins.map { |origin| normalize(origin) }
    end

    def reject_reason(env : HTTP::Server::Context) : String?
      request = env.request
      return if SAFE_METHODS.includes?(request.method)

      origin = request.headers["Origin"]?
      return if origin && permitted?(origin)

      case request.headers["Sec-Fetch-Site"]?.try(&.downcase)
      when "same-origin", "none"
        nil
      when "same-site"
        "Sec-Fetch-Site is same-site" unless @same_site
      when "cross-site"
        "Sec-Fetch-Site is cross-site"
      else
        "Origin #{origin} is not #{request_origins(request).join(" or ")}" if origin && !request_origins(request).includes?(normalize(origin))
      end
    end

    private def permitted?(origin : String) : Bool
      @permitted_origins.includes?(normalize(origin))
    end

    # Behind a proxy, X-Forwarded-Proto gives the scheme; without it, Kemal may
    # serve HTTP or HTTPS itself, so both are the request's own origin.
    private def request_origins(request : HTTP::Request) : Array(String)
      host = request.headers["Host"]?.try(&.downcase)
      return [] of String if host.nil?

      if proto = request.headers["X-Forwarded-Proto"]?
        ["#{proto.strip.downcase}://#{host}"]
      else
        ["http://#{host}", "https://#{host}"]
      end
    end

    private def normalize(origin : String) : String
      origin.strip.downcase.rchop('/')
    end
  end
end
