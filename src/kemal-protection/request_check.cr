require "log"

module Kemal::Protection
  Log = ::Log.for("kemal.protection")

  # Refuses a request that fails the check: 403 Forbidden, and a warning in the
  # log with the reason. Change the response with `on_reject`.
  abstract class RequestCheck < Kemal::Handler
    # The reason to refuse the request, or nil to let it through.
    abstract def reject_reason(env : HTTP::Server::Context) : String?

    @on_reject : (HTTP::Server::Context, String ->)? = nil

    # Writes the response for a refused request instead of the plain 403.
    #
    # ```
    # check = Kemal::Protection::HostAuthorization.new(["example.com"])
    # check.on_reject do |env, reason|
    #   env.response.status_code = 421
    #   env.response.print "Unknown host"
    # end
    # ```
    def on_reject(&block : HTTP::Server::Context, String ->) : self
      @on_reject = block
      self
    end

    def call(env : HTTP::Server::Context)
      if reason = reject_reason(env)
        Log.warn { "#{self.class.name.split("::").last} refused #{env.request.method} #{env.request.path}: #{reason}" }
        reject(env, reason)
      else
        call_next(env)
      end
    end

    private def reject(env : HTTP::Server::Context, reason : String) : Nil
      if handler = @on_reject
        handler.call(env, reason)
      else
        env.response.status_code = 403
        env.response.content_type = "text/plain; charset=utf-8"
        env.response.print "Forbidden"
      end
    end
  end
end
