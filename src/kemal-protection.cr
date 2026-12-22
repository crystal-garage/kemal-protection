require "kemal"

# Protection for Kemal apps, in the spirit of Rack::Protection: one handler for
# each protection, added with `use`.
#
# ```
# use Kemal::Protection::NoSniff.new
# use Kemal::Protection::FrameOptions.new(:deny)
# use Kemal::Protection::ContentSecurityPolicy.new({"default-src" => ["'self'"]})
# ```
#
# The header handlers set their headers before the route runs, so a route can
# replace one for its own response.
module Kemal::Protection
  VERSION = {{ `shards version #{__DIR__}`.chomp.stringify }}

  class Error < Exception
  end

  # Raises when a value would break the header, such as a line break or a separator.
  def self.check_token(value : String, where : String, forbidden : Regex = /[\r\n;,]/) : String
    raise Error.new("#{where}: #{value.inspect} is not allowed") if value.empty? || value.matches?(forbidden)
    value
  end
end

require "./kemal-protection/header_handler"
require "./kemal-protection/request_check"
require "./kemal-protection/*"
