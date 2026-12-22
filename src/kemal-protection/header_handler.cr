module Kemal::Protection
  # Sets fixed response headers on every request. A header that the response
  # already has stays as it is.
  abstract class HeaderHandler < Kemal::Handler
    # Name and value of each header; built once, when the app starts.
    abstract def headers : Hash(String, String)

    def call(env : HTTP::Server::Context)
      apply(env)
      call_next(env)
    end

    private def apply(env : HTTP::Server::Context) : Nil
      response_headers = env.response.headers
      headers.each do |name, value|
        response_headers[name] = value unless response_headers.has_key?(name)
      end
    end
  end
end
