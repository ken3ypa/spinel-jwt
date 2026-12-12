# frozen_string_literal: true

require "json"
require_relative "jwt/version"
require_relative "jwt/error"
require_relative "jwt/base64"
require_relative "jwt/alg"
require_relative "jwt/claims"

module JWT
  def self.encode(payload, key, algorithm = "HS256", header_fields = {})
    raise EncodeError, "Payload must be a Hash" unless payload.is_a?(Hash)
    raise EncodeError, "Header fields must be a Hash" unless header_fields.is_a?(Hash)

    alg = algorithm.to_s
    raise EncodeError, "Unsupported signing algorithm: #{alg}" unless Alg.supported?(alg)

    header = {}
    header_fields.each do |k, v|
      header[k.to_s] = v
    end
    header["alg"] = alg

    encoded_header = Base64.url_encode(JSON.generate(header))
    encoded_payload = Base64.url_encode(JSON.generate(payload))
    signing_input = "#{encoded_header}.#{encoded_payload}"
    signature = Alg.sign(alg, signing_input, key)
    encoded_signature = Base64.url_encode(signature)

    "#{signing_input}.#{encoded_signature}"
  end

  def self.decode(jwt, key = nil, verify = true, options = {})
    raise DecodeError, "Nil JSON web token" if jwt.nil?
    raise DecodeError, "Invalid segment encoding" unless jwt.is_a?(String)

    segments = jwt.split(".", -1)
    raise DecodeError, "Not enough or too many segments" unless segments.length == 3

    header = decode_json_segment(segments[0], "header")
    payload = decode_json_segment(segments[1], "payload")
    signature = Base64.url_decode(segments[2])

    if verify
      alg = header["alg"]
      raise IncorrectAlgorithm, "Missing algorithm in header" unless alg.is_a?(String) && !alg.empty?
      raise IncorrectAlgorithm, "Algorithm none is not allowed when verifying" if alg == "none"

      allowed = allowed_algorithms(options)
      unless allowed.include?(alg)
        raise IncorrectAlgorithm, "Expected a different algorithm"
      end

      signing_input = "#{segments[0]}.#{segments[1]}"
      unless Alg.verify(alg, signing_input, signature, key)
        raise VerificationError, "Signature verification failed"
      end

      Claims.verify(payload, options)
    end

    [payload, header]
  end

  def self.decode_json_segment(segment, label)
    raw = Base64.url_decode(segment)
    parsed = JSON.parse(raw)
    raise DecodeError, "Invalid #{label}: expected JSON object" unless parsed.is_a?(Hash)
    parsed
  rescue JSON::ParserError
    raise DecodeError, "Invalid #{label} JSON"
  end

  def self.allowed_algorithms(options)
    if options[:algorithms]
      options[:algorithms].map(&:to_s)
    elsif options[:algorithm]
      [options[:algorithm].to_s]
    else
      ["HS256"]
    end
  end
end
