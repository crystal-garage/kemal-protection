module Kemal::Protection
  # Removes "." and ".." segments from the request path, also when they are
  # percent-encoded, before the route runs: "/files/../admin" becomes "/admin".
  # The request goes on with the clean path, so no route sees a path that
  # leaves its own folder. Add it before the other handlers.
  class PathTraversal < Kemal::Handler
    def call(env : HTTP::Server::Context)
      path = env.request.path
      clean = self.class.clean(path)
      if clean != path
        Log.info { "PathTraversal changed #{path} to #{clean}" }
        env.request.path = clean
        env.invalidate_route_cache
      end
      call_next(env)
    end

    def self.clean(path : String) : String
      decoded = path.gsub(/%2e/i, ".").gsub(/%2f/i, "/").gsub(/%5c/i, "\\")
      return path unless decoded.split(/[\/\\]/).any?(&.in?(".", ".."))

      parts = [] of String
      decoded.split(/[\/\\]/).each do |part|
        case part
        when "", "."
          next
        when ".."
          parts.pop?
        else
          parts << part
        end
      end
      clean = "/" + parts.join('/')
      clean += "/" if path.ends_with?('/') && clean != "/"
      clean
    end
  end
end
