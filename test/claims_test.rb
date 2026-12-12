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

secret = "claims-secret"
now = Time.now.to_i

valid = JWT.encode({
  "exp" => now + 60,
  "nbf" => now - 10,
  "iat" => now - 5,
  "iss" => "https://issuer.example",
  "sub" => "user-1",
  "aud" => ["api", "web"],
  "jti" => "tok-123"
}, secret, "HS256")

payload, _ = JWT.decode(valid, secret, true, {
  algorithm: "HS256",
  verify_iat: true,
  verify_iss: true, iss: "https://issuer.example",
  verify_sub: true, sub: "user-1",
  verify_aud: true, aud: "api",
  verify_jti: true,
  required_claims: ["exp", "sub"]
})
assert(payload["sub"] == "user-1", "valid claims")
puts "valid_claims: ok"

expired = JWT.encode({ "exp" => now - 10 }, secret, "HS256")
assert_raises(JWT::ExpiredSignature, "expired") do
  JWT.decode(expired, secret, true, algorithm: "HS256")
end
JWT.decode(expired, secret, true, algorithm: "HS256", leeway: 20)
JWT.decode(expired, secret, true, algorithm: "HS256", verify_expiration: false)
puts "exp: ok"

future = JWT.encode({ "nbf" => now + 30 }, secret, "HS256")
assert_raises(JWT::ImmatureSignature, "nbf") do
  JWT.decode(future, secret, true, algorithm: "HS256")
end
JWT.decode(future, secret, true, algorithm: "HS256", leeway: 60)
puts "nbf: ok"

future_iat = JWT.encode({ "iat" => now + 30 }, secret, "HS256")
assert_raises(JWT::InvalidIatError, "future iat") do
  JWT.decode(future_iat, secret, true, algorithm: "HS256", verify_iat: true)
end
puts "iat: ok"

assert_raises(JWT::InvalidIssuerError, "wrong iss") do
  JWT.decode(valid, secret, true, algorithm: "HS256", verify_iss: true, iss: "other")
end
JWT.decode(valid, secret, true, algorithm: "HS256", verify_iss: true, iss: ["other", "https://issuer.example"])
puts "iss: ok"

assert_raises(JWT::InvalidSubError, "wrong sub") do
  JWT.decode(valid, secret, true, algorithm: "HS256", verify_sub: true, sub: "user-2")
end
puts "sub: ok"

assert_raises(JWT::InvalidAudError, "wrong aud") do
  JWT.decode(valid, secret, true, algorithm: "HS256", verify_aud: true, aud: "mobile")
end
puts "aud: ok"

assert_raises(JWT::InvalidJtiError, "jti proc reject") do
  JWT.decode(valid, secret, true, algorithm: "HS256", verify_jti: ->(jti) { jti == "other" })
end
JWT.decode(valid, secret, true, algorithm: "HS256", verify_jti: ->(jti) { jti == "tok-123" })
puts "jti: ok"

assert_raises(JWT::MissingRequiredClaim, "missing required claim") do
  JWT.decode(valid, secret, true, algorithm: "HS256", required_claims: ["email"])
end
puts "required_claims: ok"
