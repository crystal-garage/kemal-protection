module Kemal::Protection
  # Refuses a request for a host name that the app does not serve. This stops
  # DNS rebinding, and links or redirects built from a forged Host header.
  #
  # A name that starts with "." also allows its subdomains; a Regex must match
  # the whole host name. Ports are ignored. X-Forwarded-Host, when present, is
  # checked too.
  #
  # ```
  # use Kemal::Protection::HostAuthorization.new(["example.com", ".example.com", "localhost"])
  # ```
  class HostAuthorization < RequestCheck
    @hosts : Array(String | Regex)

    def initialize(hosts : Array(String | Regex))
      raise Error.new("HostAuthorization: no hosts") if hosts.empty?

      @hosts = hosts.map { |host| (host.is_a?(String) ? host.downcase : host).as(String | Regex) }
    end

    def reject_reason(env : HTTP::Server::Context) : String?
      host = env.request.headers["Host"]?
      return "no Host header" if host.nil? || host.empty?
      return "host #{host} is not allowed" unless allowed?(host)

      forwarded = env.request.headers["X-Forwarded-Host"]?
      return if forwarded.nil?

      # A proxy chain lists one host for each proxy; the first one is the client's.
      forwarded.split(',').each do |name|
        return "forwarded host #{name.strip} is not allowed" unless allowed?(name.strip)
      end
      nil
    end

    private def allowed?(host_with_port : String) : Bool
      host = hostname(host_with_port)
      return false if host.empty?

      @hosts.any? do |allowed|
        case allowed
        in String
          allowed.starts_with?('.') ? host == allowed.lchop('.') || host.ends_with?(allowed) : host == allowed
        in Regex
          allowed.match(host).try(&.[0]) == host
        end
      end
    end

    # "example.com:8080" gives "example.com"; "[::1]:3000" gives "::1".
    private def hostname(host_with_port : String) : String
      value = host_with_port.strip.downcase
      if value.starts_with?('[')
        value[1...(value.index(']') || value.size)]
      else
        value.split(':', 2).first
      end
    end
  end
end
