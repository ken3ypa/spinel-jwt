# frozen_string_literal: true

require "jwt"

def assert(cond, msg)
  raise "FAIL: #{msg}" unless cond
end

def assert_raises(klass, msg)
  yield
  raise "FAIL: #{msg} (no exception raised)"
rescue klass
  true
end

none_token = JWT.encode({ "sub" => "anon" }, nil, "none")
assert_raises(JWT::IncorrectAlgorithm, "reject alg=none when verify is true") do
  JWT.decode(none_token, nil, true, algorithm: "none")
end

p_none, h_none = JWT.decode(none_token, nil, false)
assert(p_none["sub"] == "anon" && h_none["alg"] == "none", "decode alg=none with verify false")
puts "alg_none: ok"

hs256_token = JWT.encode({ "sub" => "u1" }, "secret", "HS256")
assert_raises(JWT::IncorrectAlgorithm, "algorithm mismatch") do
  JWT.decode(hs256_token, "secret", true, algorithm: "HS384")
end
JWT.decode(hs256_token, "secret", true, algorithms: ["HS256", "HS384"])
puts "alg_whitelist: ok"

assert_raises(JWT::DecodeError, "nil token") { JWT.decode(nil, "secret") }
assert_raises(JWT::DecodeError, "two segments") { JWT.decode("a.b", "secret") }
assert_raises(JWT::DecodeError, "four segments") { JWT.decode("a.b.c.d", "secret") }
assert_raises(JWT::Base64DecodeError, "padded base64url") { JWT.decode("eyJhbGciOiJIUzI1NiJ9==.e30.abc", "secret", false) }
assert_raises(JWT::DecodeError, "non-object json payload") do
  bad = "#{JWT::Base64.url_encode('{"alg":"none"}')}.#{JWT::Base64.url_encode('[1,2,3]')}."
  JWT.decode(bad, nil, false)
end
puts "malformed_inputs: ok"
