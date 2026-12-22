module Kemal::Protection
  # Strict-Transport-Security: the browser uses only HTTPS for this host.
  # Set only on HTTPS requests, as RFC 6797 asks. Behind a proxy, the proxy
  # must set X-Forwarded-Proto, and clients must not reach Kemal directly.
  class StrictTransport < HeaderHandler
    getter headers : Hash(String, String)

    def initialize(max_age : Time::Span = 365.days, include_subdomains : Bool = false, preload : Bool = false)
      value = "max-age=#{max_age.total_seconds.to_i64}"
      value += "; includeSubDomains" if include_subdomains
      value += "; preload" if preload
      @headers = {"Strict-Transport-Security" => value}
    end

    def call(env : HTTP::Server::Context)
      apply(env) if https?(env.request)
      call_next(env)
    end

    private def https?(request : HTTP::Request) : Bool
      request.headers["X-Forwarded-Proto"]?.try(&.strip.downcase) == "https"
    end
  end
end
