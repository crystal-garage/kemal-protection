module Kemal::Protection
  # Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy and
  # Cross-Origin-Embedder-Policy. Nil leaves a header out.
  class CrossOrigin < HeaderHandler
    OPENER   = %w[unsafe-none same-origin-allow-popups same-origin noopener-allow-popups]
    RESOURCE = %w[same-site same-origin cross-origin]
    EMBEDDER = %w[unsafe-none require-corp credentialless]

    getter headers : Hash(String, String) = {} of String => String

    def initialize(opener : String? = "same-origin", resource : String? = "same-origin", embedder : String? = nil)
      add("Cross-Origin-Opener-Policy", opener, OPENER)
      add("Cross-Origin-Resource-Policy", resource, RESOURCE)
      add("Cross-Origin-Embedder-Policy", embedder, EMBEDDER)
    end

    private def add(name : String, value : String?, allowed : Array(String)) : Nil
      return if value.nil?
      raise Error.new("#{name}: unknown value #{value.inspect}") unless allowed.includes?(value)

      @headers[name] = value
    end
  end
end
