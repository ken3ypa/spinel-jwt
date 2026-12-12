# frozen_string_literal: true

require "jwt"

def bench(label, iterations)
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  i = 0
  while i < iterations
    yield
    i += 1
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  ops = (iterations / elapsed).to_i
  puts "#{label}: #{iterations} ops in #{format('%.4f', elapsed)}s (#{ops} ops/s)"
end

secret = "benchmark-secret-key-256-bits-long"
payload = { "sub" => "user-12345", "name" => "Alice", "role" => "admin", "exp" => Time.now.to_i + 3600 }
hs_token = JWT.encode(payload, secret, "HS256")

puts "Engine: #{RUBY_ENGINE} #{RUBY_VERSION}"
bench("HS256 encode", 50_000) { JWT.encode(payload, secret, "HS256") }
bench("HS256 decode", 50_000) { JWT.decode(hs_token, secret, true, algorithm: "HS256") }

ec_priv = OpenSSL::PKey::EC.generate("prime256v1")
ec_pub = OpenSSL::PKey.read(ec_priv.public_to_der)
es_token = JWT.encode(payload, ec_priv, "ES256")

bench("ES256 encode", 2_000) { JWT.encode(payload, ec_priv, "ES256") }
bench("ES256 decode", 2_000) { JWT.decode(es_token, ec_pub, true, algorithm: "ES256") }
