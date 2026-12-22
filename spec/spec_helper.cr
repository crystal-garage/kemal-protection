require "spec"
require "../src/kemal-protection"

# Runs the handler, then a route that may set its own headers; returns the response headers.
def run(handler : HTTP::Handler, request_headers = HTTP::Headers.new, &route : HTTP::Server::Context ->) : HTTP::Headers
  context = HTTP::Server::Context.new(HTTP::Request.new("GET", "/", request_headers), HTTP::Server::Response.new(IO::Memory.new))
  handler.next = route
  handler.call(context)
  context.response.headers
end

def run(handler : HTTP::Handler, request_headers = HTTP::Headers.new) : HTTP::Headers
  run(handler, request_headers) { }
end
