<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img src="assets/logo-light.svg" alt="spinel-jwt" width="420">
</picture>

<p>JSON Web Token (RFC 7519) signing, verification, and claim validation in Ruby for <a href="https://github.com/matz/spinel">Spinel</a> and CRuby 4.0.</p>

<p>
  <a href="https://datatracker.ietf.org/doc/html/rfc7519"><img src="https://img.shields.io/badge/RFC-7519-e11d48?style=for-the-badge" alt="RFC 7519"></a>
  <a href="https://github.com/matz/spinel"><img src="https://img.shields.io/badge/Spinel-CRuby%204.0-0f172a?style=for-the-badge" alt="Spinel and CRuby 4.0"></a>
  <img src="https://img.shields.io/badge/External%20deps-0-16a34a?style=for-the-badge" alt="Zero external dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569?style=for-the-badge" alt="MIT License"></a>
</p>

<p>
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#supported-algorithms">Algorithms</a> ·
  <a href="#claims-and-errors">Claims</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#testing">Testing</a>
</p>

</div>

spinel-jwt uses only the bundled openssl, base64, and json packages, with no external C dependencies. The same source compiles to native code under Spinel and runs unchanged on CRuby 4.0.

## Install

Add jwt from git:

```sh
spin add jwt --git https://github.com/ken3ypa/spinel-jwt
```

Once published to spin-index:

```sh
spin add jwt --version "~> 0.1"
```

## Quick start

Sign and verify an HMAC token:

```ruby
require "jwt"

payload = { "sub" => "user-42", "exp" => Time.now.to_i + 3600 }
token = JWT.encode(payload, "your-256-bit-secret", "HS256")

decoded_payload, decoded_header = JWT.decode(
  token,
  "your-256-bit-secret",
  true,
  algorithm: "HS256"
)
```

Sign and verify with RSA or ECDSA keys:

```ruby
require "jwt"

rsa_private = OpenSSL::PKey.read(File.read("private.pem"))
rsa_public = rsa_private.public_key

token = JWT.encode({ "sub" => "user-42" }, rsa_private, "RS256")
payload, header = JWT.decode(token, rsa_public, true, algorithm: "RS256")

ec_private = OpenSSL::PKey::EC.generate("prime256v1")
ec_public = OpenSSL::PKey.read(ec_private.public_to_der)

es_token = JWT.encode({ "sub" => "user-42" }, ec_private, "ES256")
payload, header = JWT.decode(es_token, ec_public, true, algorithm: "ES256")
```

Verify standard claims:

```ruby
payload, header = JWT.decode(
  token,
  secret,
  true,
  algorithm: "HS256",
  leeway: 30,
  verify_iat: true,
  verify_iss: true, iss: "https://issuer.example",
  verify_sub: true, sub: "user-42",
  verify_aud: true, aud: ["api", "web"],
  verify_jti: true,
  required_claims: ["exp", "sub"]
)
```

Decode without signature verification:

```ruby
payload, header = JWT.decode(token, nil, false)
```

## Supported algorithms

| Family | Algorithms | Key type | Notes |
|---|---|---|---|
| HMAC | HS256, HS384, HS512 | String | Constant-time comparison via OpenSSL.fixed_length_secure_compare |
| RSA PKCS#1 v1.5 | RS256, RS384, RS512 | OpenSSL::PKey::RSA | Private key to sign, public or private key to verify |
| RSA-PSS | PS256, PS384, PS512 | OpenSSL::PKey::RSA | MGF1 hash and salt length match the digest |
| ECDSA | ES256, ES384, ES512 | OpenSSL::PKey::EC | Curves prime256v1, secp384r1, secp521r1 with RFC 7518 raw R\|\|S signatures |
| Unsecured | none | nil | Rejected whenever verify is true |

## Claims and errors

| Claim / option | Default | Behavior |
|---|---|---|
| exp (verify_expiration) | Enabled | Rejects expired tokens with JWT::ExpiredSignature; supports leeway and exp_leeway |
| nbf (verify_not_before) | Enabled | Rejects tokens before nbf with JWT::ImmatureSignature; supports leeway and nbf_leeway |
| iat (verify_iat) | Disabled | Rejects missing, non-numeric, or future iat with JWT::InvalidIatError |
| iss (verify_iss, iss) | Disabled | Matches a String or an Array of allowed issuers; raises JWT::InvalidIssuerError |
| sub (verify_sub, sub) | Disabled | Matches an exact subject string; raises JWT::InvalidSubError |
| aud (verify_aud, aud) | Disabled | Matches when any expected audience intersects the token aud; raises JWT::InvalidAudError |
| jti (verify_jti) | Disabled | Checks for a non-empty String or calls a Proc; raises JWT::InvalidJtiError |
| required_claims | Disabled | Verifies every listed claim key is present; raises JWT::MissingRequiredClaim |

<details>
<summary>Exception hierarchy</summary>

```text
StandardError
├── JWT::EncodeError
└── JWT::DecodeError
    ├── JWT::VerificationError
    ├── JWT::ExpiredSignature
    ├── JWT::ImmatureSignature
    ├── JWT::InvalidIssuerError
    ├── JWT::InvalidIatError
    ├── JWT::InvalidAudError
    ├── JWT::InvalidSubError
    ├── JWT::InvalidJtiError
    ├── JWT::IncorrectAlgorithm
    ├── JWT::MissingRequiredClaim
    └── JWT::Base64DecodeError
```

</details>

## Benchmarks

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-dark.svg">
  <img src="assets/benchmark-light.svg" alt="HS256 benchmark comparing Spinel and CRuby 4.0.10" width="720">
</picture>
</div>

| Operation | CRuby 4.0.10 | Spinel | Speedup |
|---|---:|---:|---:|
| HS256 encode (50k ops) | 265,794 ops/s | 1,202,935 ops/s | 4.5x |
| HS256 decode (50k ops) | 199,801 ops/s | 1,009,652 ops/s | 5.1x |
| ES256 encode (2k ops) | 61,001 ops/s | 55,936 ops/s | 0.9x |
| ES256 decode (2k ops) | 25,363 ops/s | 24,725 ops/s | 1.0x |

Run the benchmark locally:

```sh
ruby -I . bench/benchmark.rb
spinel -I . bench/benchmark.rb -o build/bench && ./build/bench
```

## Testing

Run all tests under Spinel:

```sh
spin test
```

Tested on Spinel 2026.11.29+4873 (4e3d1a2b4) and CRuby 4.0.10.

## License

MIT. See [LICENSE](LICENSE).
