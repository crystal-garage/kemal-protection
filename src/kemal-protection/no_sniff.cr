module Kemal::Protection
  # X-Content-Type-Options: the browser uses the Content-Type as sent and does
  # not guess another one, such as HTML in a text/plain response.
  class NoSniff < HeaderHandler
    getter headers : Hash(String, String) = {"X-Content-Type-Options" => "nosniff"}
  end
end
