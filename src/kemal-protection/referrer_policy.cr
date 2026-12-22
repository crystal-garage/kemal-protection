module Kemal::Protection
  # Referrer-Policy: how much of the page URL other sites get in the Referer header.
  class ReferrerPolicy < HeaderHandler
    POLICIES = %w[
      no-referrer no-referrer-when-downgrade origin origin-when-cross-origin
      same-origin strict-origin strict-origin-when-cross-origin unsafe-url
    ]

    getter headers : Hash(String, String)

    def initialize(policy : String = "strict-origin-when-cross-origin")
      raise Error.new("Referrer-Policy: unknown policy #{policy.inspect}") unless POLICIES.includes?(policy)

      @headers = {"Referrer-Policy" => policy}
    end
  end
end
