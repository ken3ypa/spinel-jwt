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

secret = "super-secret-key"

%w[HS256 HS384 HS512].each do |alg|
  payload = { "sub" => "user-42", "admin" => true, "roles" => ["editor", "viewer"] }
  token = JWT.encode(payload, secret, alg, { "kid" => "key-1", "typ" => "JWT" })
  decoded_payload, decoded_header = JWT.decode(token, secret, true, algorithm: alg)

  assert(decoded_payload == payload, "#{alg} payload mismatch")
  assert(decoded_header["alg"] == alg, "#{alg} header alg mismatch")
  assert(decoded_header["kid"] == "key-1", "#{alg} header kid mismatch")
  assert(decoded_header["typ"] == "JWT", "#{alg} header typ mismatch")

  assert_raises(JWT::VerificationError, "#{alg} wrong secret") do
    JWT.decode(token, "wrong-secret", true, algorithm: alg)
  end

  tampered = token.sub(/\.[A-Za-z0-9_-]+\z/, ".AAAA")
  assert_raises(JWT::VerificationError, "#{alg} tampered signature") do
    JWT.decode(tampered, secret, true, algorithm: alg)
  end

  puts "#{alg}: ok"
end

rfc_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
p_rfc, h_rfc = JWT.decode(rfc_token, "your-256-bit-secret", true, algorithm: "HS256")
assert(p_rfc["sub"] == "1234567890", "rfc sub")
assert(p_rfc["name"] == "John Doe", "rfc name")
assert(h_rfc["alg"] == "HS256", "rfc alg")
puts "rfc_vector: ok"
