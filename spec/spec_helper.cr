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

# The result of a request check: whether the request reached the route, and the response.
record CheckResult, passed : Bool, status : Int32, body : String, context : HTTP::Server::Context

def check(handler : HTTP::Handler, method : String = "POST", path : String = "/", headers = HTTP::Headers.new) : CheckResult
  io = IO::Memory.new
  context = HTTP::Server::Context.new(HTTP::Request.new(method, path, headers), HTTP::Server::Response.new(io))
  passed = false
  handler.next = ->(_env : HTTP::Server::Context) { passed = true }
  handler.call(context)
  context.response.close
  CheckResult.new(passed, context.response.status_code, io.to_s.split("\r\n\r\n", 2).last, context)
end
