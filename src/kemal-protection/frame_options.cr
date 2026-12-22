module Kemal::Protection
  # X-Frame-Options: whether other pages may show this one in a frame
  # (clickjacking). For new browsers, also set `frame-ancestors` in the CSP.
  class FrameOptions < HeaderHandler
    enum Option
      Deny
      SameOrigin
    end

    getter headers : Hash(String, String)

    def initialize(option : Option = :deny)
      @headers = {"X-Frame-Options" => option.deny? ? "DENY" : "SAMEORIGIN"}
    end
  end
end
