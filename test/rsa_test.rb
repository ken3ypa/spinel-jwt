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

TEST_RSA_PEM = <<~PEM
  -----BEGIN RSA PRIVATE KEY-----
  MIIEogIBAAKCAQEAvYoTerFjqMSW1151i9dCTAm3dHr6stV/9d+V79LsxQ7ZchSl
  1Nroa0DpFt8Z9fpHXdztxiMpVgGb7yqtLrYS++xL0oRYEKnt1rMEXboGWNWb+IFP
  2cGh3oD9uzN7SoZzMPuK5JSYrlAQOEE2nUPCSS+qXJi6Olkzm6Crp3E5ou9IsCod
  sZK0NcEGVmHNLotThtkXhYHyrNFngxvPY/o4NFfyayrTYu+Fm/IKVYuuGbLav8Mh
  sKaOgdCWytuUdxU0WvuedYuzmI0Un82vFsC1Q3JbswkYVcYruMztRqmcST4fqasN
  /MfZ8lG39iCgSiV9mcsQ5KRNhjURhA0pYLyHbQIDAQABAoIBAA2Edaeu03/zh0Ye
  /TdG1+T9iL55+nulvigTn56Yi8dxAUEsJ6Mteoe9pnH5tsuuuLIWbG8Qo7p3x75v
  7CUe70MquBdF1imtaMzX/GQlJ8iO8WjwwKMJIXQcKHGroKvGY3GMmvxQJwRq1Cv4
  O1QjbeLTegJREm+mBsgfARGibFJ06p4EYjtdbO9+f1C/BobEQzfsctV9sOL4PISd
  IxxIVs8oAufrngzqL3GJxEdb1cSXMgUjrnQpQn4R3aHl4L6px6i/df1RqLwkoT8C
  JZWr7YG2O54ecSdfPEmAn/nGQNN0cQHg/WOJsZtgK1iiaVuFOoaO5Y4yvf8f4f04
  TKsDylECgYEA6rF78Dopak9UZBgJxuAGumeeivtaJpIaNnWZlsrrkteYAxAlc0GO
  51Lw39Povdh+0TdR5rzp8X1iGEQknIDYsfCDkLxIbpbGRk37wPQXCZtnVsHFYMk0
  zzoe0lg1wXmEl0IJUt58Eos8jAVPViKYd/qqVqiv6DuOERSG8elOTnECgYEAzr8q
  5e8paHL0cT7no+k12bX6yObbFQBw63RvY9lwoMxYDBiq/n0B3H1KjWd2gJZy56k0
  BaBd2D+5vpmClcMv/XSJLytlH/boPJT1S07by6K55cWFbbL8wrWTXSuJyj2YtUu4
  kxCUiSCqz3gFnHGwcqSyLp/Jrlnj4RGGMgbhfr0CgYBvQ6F8bDaCPgXGRlcsP70w
  1jslrLA6pP1kYDBmeuFgBnH80cTPdX8oT/v+QVqP1nmY+l8LwvguEsFUu8mXoMYa
  5emZzomQVE6/uezmt1HMri45xTesAPfWXrmKA2PIy7F+fEIrVWsA553WzBWmwlQC
  XYYv+10Z/lIF6vNm8LK9IQKBgHvaEXzFFO05UC43HNUYc+YEGkQX585hAURL8B7E
  t6/cOjKk5GqnwGGxvOOQw3CssBEPT9a/Bvjw0/jWRWAqGamgEj5rpJzNcLo6EegX
  SZxn0y1OcmwQ+VI7LBh4aIb692xD/EI9gH3VT/4RTGs3wBgtiYBcwJjtyJGfyeBW
  NueRAoGASCgcK9F9ZztvzmMR3SESDH5NpXSS7qTx9wc/g8AThIthZWBpDJIQqa9f
  ECxjXYGkZtywNJfcjPYqrpSq78O5eAXJFiIrSMRUis+M/xz+CmS9Ogwp2miFuAPf
  sWg99i5qwg2PO1JBgH5eXYrBraG/Dy9GltetlPaQCKr6java6xs=
  -----END RSA PRIVATE KEY-----
PEM

priv = OpenSSL::PKey.read(TEST_RSA_PEM)
pub = priv.public_key

%w[RS256 RS384 RS512 PS256 PS384 PS512].each do |alg|
  payload = { "sub" => "rsa-user", "scope" => "read:all" }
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
