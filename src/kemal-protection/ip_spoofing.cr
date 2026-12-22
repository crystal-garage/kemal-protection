module Kemal::Protection
  # Refuses a request whose Client-IP or X-Real-IP is not in X-Forwarded-For.
  # A client can send any of these headers; when they disagree, one of them is
  # forged, and code that trusts the client IP (rate limits, logs) would be fooled.
  class IpSpoofing < RequestCheck
    def reject_reason(env : HTTP::Server::Context) : String?
      headers = env.request.headers
      forwarded = headers["X-Forwarded-For"]?
      return if forwarded.nil?

      ips = forwarded.split(',').map(&.strip)
      {"Client-IP", "X-Real-IP"}.each do |name|
        value = headers[name]?
        return "#{name} #{value} is not in X-Forwarded-For" if value && !ips.includes?(value.strip)
      end
      nil
    end
  end
end
