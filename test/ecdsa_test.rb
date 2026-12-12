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

CURVES = [
  ["ES256", "prime256v1"],
  ["ES384", "secp384r1"],
  ["ES512", "secp521r1"]
]

keys = {}
CURVES.each do |alg, curve|
  priv = OpenSSL::PKey::EC.generate(curve)
  pub = OpenSSL::PKey.read(priv.public_to_der)
  keys[alg] = [priv, pub]

  payload = { "sub" => "ec-user", "alg_test" => alg }
  token = JWT.encode(payload, priv, alg)
  decoded_payload, decoded_header = JWT.decode(token, pub, true, algorithm: alg)

  assert(decoded_payload == payload, "#{alg} payload mismatch")
  assert(decoded_header["alg"] == alg, "#{alg} header alg mismatch")

  assert_raises(JWT::EncodeError, "#{alg} sign with public key") do
    JWT.encode(payload, pub, alg)
  end

  tampered = token.sub(/\.[A-Za-z0-9_-]+\z/, ".AAAA")
  assert_raises(JWT::VerificationError, "#{alg} tampered signature") do
    JWT.decode(tampered, pub, true, algorithm: alg)
  end

  puts "#{alg}: ok"
end

assert_raises(JWT::EncodeError, "curve mismatch ES256 with P-384 key") do
  JWT.encode({ "sub" => "x" }, keys["ES384"][0], "ES256")
end

raw64 = ("\x01".b * 32) + ("\x80".b + "\x02".b * 31)
der = JWT::Alg.raw_to_der(raw64, 32)
roundtrip = JWT::Alg.der_to_raw(der, 32)
assert(roundtrip == raw64, "der roundtrip mismatch")
puts "ecdsa_der_roundtrip: ok"
