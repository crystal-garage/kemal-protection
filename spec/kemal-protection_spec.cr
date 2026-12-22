require "yaml"
require "./spec_helper"

describe Kemal::Protection do
  it "has the version of shard.yml" do
    shard_version = YAML.parse(File.read("#{__DIR__}/../shard.yml"))["version"].as_s

    Kemal::Protection::VERSION.should eq(shard_version)
  end
end

describe Kemal::Protection::ContentSecurityPolicy do
  it "builds the header from the directives, in order" do
    handler = Kemal::Protection::ContentSecurityPolicy.new({
      "default-src" => ["'self'"],
      "img-src"     => ["'self'", "data:"],
      "sandbox"     => [] of String,
    })

    run(handler)["Content-Security-Policy"].should eq("default-src 'self'; img-src 'self' data:; sandbox")
  end

  it "uses the report-only header" do
    handler = Kemal::Protection::ContentSecurityPolicy.new({"default-src" => ["'self'"]}, report_only: true)
    headers = run(handler)

    headers["Content-Security-Policy-Report-Only"].should eq("default-src 'self'")
    headers.has_key?("Content-Security-Policy").should be_false
  end

  it "keeps a policy that the route sets" do
    handler = Kemal::Protection::ContentSecurityPolicy.new({"default-src" => ["'self'"]})
    headers = run(handler) { |env| env.response.headers["Content-Security-Policy"] = "default-src 'none'" }

    headers["Content-Security-Policy"].should eq("default-src 'none'")
  end

  it "refuses an unknown directive, a source that breaks the header, and no directives" do
    expect_raises(Kemal::Protection::Error, /unknown directive "script"/) do
      Kemal::Protection::ContentSecurityPolicy.build({"script" => ["'self'"]})
    end
    ["'self'; script-src *", "a\r\nX-Evil: 1", "a b", ""].each do |source|
      expect_raises(Kemal::Protection::Error) do
        Kemal::Protection::ContentSecurityPolicy.build({"default-src" => [source]})
      end
    end
    expect_raises(Kemal::Protection::Error, /no directives/) do
      Kemal::Protection::ContentSecurityPolicy.build({} of String => Array(String))
    end
  end
end

describe Kemal::Protection::FrameOptions do
  it "denies by default and allows the same origin when asked" do
    run(Kemal::Protection::FrameOptions.new)["X-Frame-Options"].should eq("DENY")
    run(Kemal::Protection::FrameOptions.new(:same_origin))["X-Frame-Options"].should eq("SAMEORIGIN")
  end
end

describe Kemal::Protection::NoSniff do
  it "sets nosniff" do
    run(Kemal::Protection::NoSniff.new)["X-Content-Type-Options"].should eq("nosniff")
  end
end

describe Kemal::Protection::ReferrerPolicy do
  it "sets a known policy and refuses another" do
    run(Kemal::Protection::ReferrerPolicy.new("same-origin"))["Referrer-Policy"].should eq("same-origin")
    expect_raises(Kemal::Protection::Error) { Kemal::Protection::ReferrerPolicy.new("never") }
  end
end

describe Kemal::Protection::CrossOrigin do
  it "sets the opener and resource policies, and the embedder policy only when given" do
    headers = run(Kemal::Protection::CrossOrigin.new)

    headers["Cross-Origin-Opener-Policy"].should eq("same-origin")
    headers["Cross-Origin-Resource-Policy"].should eq("same-origin")
    headers.has_key?("Cross-Origin-Embedder-Policy").should be_false
    run(Kemal::Protection::CrossOrigin.new(embedder: "require-corp"))["Cross-Origin-Embedder-Policy"].should eq("require-corp")
  end

  it "refuses an unknown value" do
    expect_raises(Kemal::Protection::Error) { Kemal::Protection::CrossOrigin.new(resource: "anywhere") }
  end
end

describe Kemal::Protection::PermissionsPolicy do
  it "turns features off by default" do
    run(Kemal::Protection::PermissionsPolicy.new)["Permissions-Policy"].should eq("camera=(), geolocation=(), microphone=()")
  end

  it "lists allowed origins and refuses a bad feature name or origin" do
    handler = Kemal::Protection::PermissionsPolicy.new({"fullscreen" => ["self", %("https://example.com")]})

    run(handler)["Permissions-Policy"].should eq(%(fullscreen=(self "https://example.com")))
    expect_raises(Kemal::Protection::Error) { Kemal::Protection::PermissionsPolicy.new({"Camera!" => [] of String}) }
    expect_raises(Kemal::Protection::Error) { Kemal::Protection::PermissionsPolicy.new({"camera" => ["self), x=(*"]}) }
  end
end

describe Kemal::Protection::StrictTransport do
  it "is sent on HTTPS requests only" do
    handler = Kemal::Protection::StrictTransport.new
    https = HTTP::Headers{"X-Forwarded-Proto" => "https"}

    run(handler, https)["Strict-Transport-Security"].should eq("max-age=31536000")
    run(handler).has_key?("Strict-Transport-Security").should be_false
  end

  it "adds includeSubDomains and preload when asked" do
    handler = Kemal::Protection::StrictTransport.new(max_age: 2.days, include_subdomains: true, preload: true)

    run(handler, HTTP::Headers{"X-Forwarded-Proto" => "https"})["Strict-Transport-Security"]
      .should eq("max-age=172800; includeSubDomains; preload")
  end
end
