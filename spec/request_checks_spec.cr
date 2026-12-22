require "./spec_helper"

private def headers(**values) : HTTP::Headers
  result = HTTP::Headers.new
  values.each { |name, value| result[name.to_s.gsub('_', '-')] = value }
  result
end

describe Kemal::Protection::HttpOrigin do
  it "lets safe methods through, also from another site" do
    check(Kemal::Protection::HttpOrigin.new, "GET", headers: headers(Sec_Fetch_Site: "cross-site")).passed.should be_true
  end

  it "decides by Sec-Fetch-Site when the browser sends it" do
    handler = Kemal::Protection::HttpOrigin.new

    check(handler, headers: headers(Sec_Fetch_Site: "same-origin")).passed.should be_true
    check(handler, headers: headers(Sec_Fetch_Site: "none")).passed.should be_true
    check(handler, headers: headers(Sec_Fetch_Site: "same-site")).passed.should be_false
    check(handler, headers: headers(Sec_Fetch_Site: "cross-site")).passed.should be_false
  end

  it "allows same-site requests when asked" do
    check(Kemal::Protection::HttpOrigin.new(same_site: true), headers: headers(Sec_Fetch_Site: "same-site")).passed.should be_true
  end

  it "compares Origin with the request origin when Sec-Fetch-Site is missing" do
    handler = Kemal::Protection::HttpOrigin.new

    check(handler, headers: headers(Host: "app.test", Origin: "http://app.test")).passed.should be_true
    check(handler, headers: headers(Host: "app.test", Origin: "https://APP.test/")).passed.should be_true
    check(handler, headers: headers(Host: "app.test", Origin: "https://evil.test")).passed.should be_false
    check(handler, headers: headers(Host: "app.test", Origin: "null")).passed.should be_false
  end

  it "uses X-Forwarded-Proto for the scheme behind a proxy" do
    handler = Kemal::Protection::HttpOrigin.new
    proxied = headers(Host: "app.test", X_Forwarded_Proto: "https", Origin: "http://app.test")

    check(handler, headers: proxied).passed.should be_false
    proxied["Origin"] = "https://app.test"
    check(handler, headers: proxied).passed.should be_true
  end

  it "lets permitted origins through, also cross-site" do
    handler = Kemal::Protection::HttpOrigin.new(permitted_origins: ["https://admin.test/"])

    check(handler, headers: headers(Origin: "https://admin.test", Sec_Fetch_Site: "cross-site")).passed.should be_true
  end

  it "lets requests without Origin and Sec-Fetch-Site through, such as curl" do
    check(Kemal::Protection::HttpOrigin.new, headers: headers(Host: "app.test")).passed.should be_true
  end

  it "answers 403 Forbidden" do
    result = check(Kemal::Protection::HttpOrigin.new, headers: headers(Sec_Fetch_Site: "cross-site"))

    result.status.should eq(403)
    result.body.should eq("Forbidden")
  end
end

describe Kemal::Protection::HostAuthorization do
  handler = Kemal::Protection::HostAuthorization.new(["app.test", ".example.com", /\Atenant-\d+\.test\z/, "::1"])

  it "allows listed hosts, with any port" do
    ["app.test", "APP.test:8080", "example.com", "a.example.com", "a.b.example.com", "tenant-42.test", "[::1]:3000"].each do |host|
      check(handler, "GET", headers: headers(Host: host)).passed.should be_true
    end
  end

  it "refuses other hosts, a missing Host, and a partial Regex match" do
    ["evil.test", "app.test.evil.test", "notexample.com", "tenant-1.test.evil", ""].each do |host|
      check(handler, "GET", headers: headers(Host: host)).passed.should be_false
    end
    check(handler, "GET").passed.should be_false
    check(Kemal::Protection::HostAuthorization.new([/tenant/]), "GET", headers: headers(Host: "tenant.evil")).passed.should be_false
  end

  it "checks every X-Forwarded-Host" do
    check(handler, "GET", headers: headers(Host: "app.test", X_Forwarded_Host: "app.test, a.example.com")).passed.should be_true
    check(handler, "GET", headers: headers(Host: "app.test", X_Forwarded_Host: "evil.test")).passed.should be_false
  end

  it "needs at least one host" do
    expect_raises(Kemal::Protection::Error) { Kemal::Protection::HostAuthorization.new([] of String | Regex) }
  end
end

describe Kemal::Protection::IpSpoofing do
  handler = Kemal::Protection::IpSpoofing.new

  it "lets requests through when the IP headers agree or are missing" do
    check(handler, "GET").passed.should be_true
    check(handler, "GET", headers: headers(X_Forwarded_For: "1.1.1.1, 2.2.2.2", X_Real_IP: "2.2.2.2")).passed.should be_true
    check(handler, "GET", headers: headers(X_Real_IP: "9.9.9.9")).passed.should be_true
  end

  it "refuses a Client-IP or X-Real-IP that is not in X-Forwarded-For" do
    check(handler, "GET", headers: headers(X_Forwarded_For: "1.1.1.1", Client_IP: "9.9.9.9")).passed.should be_false
    check(handler, "GET", headers: headers(X_Forwarded_For: "1.1.1.1", X_Real_IP: "9.9.9.9")).passed.should be_false
  end
end

describe Kemal::Protection::PathTraversal do
  it "removes dot segments, also percent-encoded ones" do
    {
      "/files/../admin"         => "/admin",
      "/a/./b"                  => "/a/b",
      "/../../etc/passwd"       => "/etc/passwd",
      "/files/%2e%2e/admin"     => "/admin",
      "/files/..%2fadmin"       => "/admin",
      "/files/..%5cadmin"       => "/admin",
      "/a/b/../"                => "/a/",
      "/files/report..2026.pdf" => "/files/report..2026.pdf",
      "/messages/1"             => "/messages/1",
    }.each do |path, clean|
      Kemal::Protection::PathTraversal.clean(path).should eq(clean)
    end
  end

  it "passes the request on with the clean path" do
    result = check(Kemal::Protection::PathTraversal.new, "GET", "/files/../admin?x=1")

    result.passed.should be_true
    result.context.request.path.should eq("/admin")
    result.context.request.query.should eq("x=1")
  end
end

describe Kemal::Protection::RequestCheck do
  it "writes the response of on_reject with the reason" do
    handler = Kemal::Protection::HostAuthorization.new(["app.test"]).on_reject do |env, reason|
      env.response.status_code = 421
      env.response.print reason
    end
    result = check(handler, "GET", headers: headers(Host: "evil.test"))

    result.status.should eq(421)
    result.body.should eq("host evil.test is not allowed")
  end
end
