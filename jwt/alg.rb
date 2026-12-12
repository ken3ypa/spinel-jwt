# frozen_string_literal: true

require "openssl"
require_relative "error"

module JWT
  module Alg
    HMAC_DIGESTS = {
      "HS256" => "SHA256",
      "HS384" => "SHA384",
      "HS512" => "SHA512"
    }.freeze

    RSA_DIGESTS = {
      "RS256" => "SHA256",
      "RS384" => "SHA384",
      "RS512" => "SHA512"
    }.freeze

    PSS_DIGESTS = {
      "PS256" => "SHA256",
      "PS384" => "SHA384",
      "PS512" => "SHA512"
    }.freeze

    ECDSA_SPECS = {
      "ES256" => ["SHA256", 32, "prime256v1"],
      "ES384" => ["SHA384", 48, "secp384r1"],
      "ES512" => ["SHA512", 66, "secp521r1"]
    }.freeze

    def self.supported?(algorithm)
      algorithm == "none" ||
        HMAC_DIGESTS.key?(algorithm) ||
        RSA_DIGESTS.key?(algorithm) ||
        PSS_DIGESTS.key?(algorithm) ||
        ECDSA_SPECS.key?(algorithm)
    end

    def self.sign(algorithm, signing_input, key)
      return "" if algorithm == "none"

      if (digest = HMAC_DIGESTS[algorithm])
        raise EncodeError, "HMAC key must be a String" unless key.is_a?(String)
        return OpenSSL::HMAC.digest(digest, key, signing_input)
      end

      if (digest = RSA_DIGESTS[algorithm])
        raise EncodeError, "RSA private key required" unless key.is_a?(OpenSSL::PKey::RSA) && key.private?
        return key.sign(digest, signing_input)
      end

      if (digest = PSS_DIGESTS[algorithm])
        raise EncodeError, "RSA private key required" unless key.is_a?(OpenSSL::PKey::RSA) && key.private?
        return key.sign_pss(digest, signing_input, salt_length: :digest, mgf1_hash: digest)
      end

      if (spec = ECDSA_SPECS[algorithm])
        raise EncodeError, "EC private key required" unless key.is_a?(OpenSSL::PKey::EC) && key.private?
        check_ec_curve!(key, spec[2], EncodeError)
        return sign_ecdsa(key, spec[0], spec[1], signing_input)
      end

      raise EncodeError, "Unsupported signing algorithm: #{algorithm}"
    end

    def self.verify(algorithm, signing_input, signature, key)
      if (digest = HMAC_DIGESTS[algorithm])
        raise VerificationError, "HMAC key must be a String" unless key.is_a?(String)
        expected = OpenSSL::HMAC.digest(digest, key, signing_input)
        return signature.bytesize == expected.bytesize &&
               OpenSSL.fixed_length_secure_compare(signature, expected)
      end

      if (digest = RSA_DIGESTS[algorithm])
        raise VerificationError, "RSA key required" unless key.is_a?(OpenSSL::PKey::RSA)
        return key.verify(digest, signature, signing_input)
      end

      if (digest = PSS_DIGESTS[algorithm])
        raise VerificationError, "RSA key required" unless key.is_a?(OpenSSL::PKey::RSA)
        return key.verify_pss(digest, signature, signing_input, salt_length: :digest, mgf1_hash: digest)
      end

      if (spec = ECDSA_SPECS[algorithm])
        raise VerificationError, "EC key required" unless key.is_a?(OpenSSL::PKey::EC)
        check_ec_curve!(key, spec[2], VerificationError)
        return false unless signature.bytesize == spec[1] * 2
        return verify_ecdsa(key, spec[0], spec[1], signature, signing_input)
      end

      raise IncorrectAlgorithm, "Unsupported verification algorithm: #{algorithm}"
    end

    def self.check_ec_curve!(key, expected_curve, error_class)
      actual = key.group.curve_name
      return if actual == expected_curve
      raise error_class, "EC key curve #{actual} does not match expected #{expected_curve}"
    end

    def self.sign_ecdsa(key, digest, coord_len, signing_input)
      if RUBY_ENGINE == "spinel"
        if digest == "SHA256"
          key.sign_raw(digest, signing_input)
        else
          hashed = OpenSSL::Digest.digest(digest, signing_input)
          der_to_raw(key.dsa_sign_asn1(hashed), coord_len)
        end
      else
        der = key.sign(digest, signing_input)
        der_to_raw(der, coord_len)
      end
    end

    def self.verify_ecdsa(key, digest, coord_len, signature, signing_input)
      if RUBY_ENGINE == "spinel"
        if digest == "SHA256"
          key.verify_raw(digest, signature, signing_input)
        else
          hashed = OpenSSL::Digest.digest(digest, signing_input)
          key.dsa_verify_asn1(hashed, raw_to_der(signature, coord_len))
        end
      else
        der = raw_to_der(signature, coord_len)
        key.verify(digest, der, signing_input)
      end
    rescue OpenSSL::PKey::PKeyError
      false
    end

    def self.der_to_raw(der, coord_len)
      raise EncodeError, "Invalid DER signature" unless der.getbyte(0) == 0x30
      pos = 1
      seq_len, pos = read_der_length(der, pos)
      raise EncodeError, "Invalid DER signature" unless pos + seq_len == der.bytesize

      r, pos = read_der_int(der, pos)
      s, pos = read_der_int(der, pos)
      raise EncodeError, "Invalid DER signature" unless pos == der.bytesize

      pad_coord(r, coord_len) + pad_coord(s, coord_len)
    end

    def self.raw_to_der(raw, coord_len)
      r = encode_der_int(raw.byteslice(0, coord_len))
      s = encode_der_int(raw.byteslice(coord_len, coord_len))
      body = r + s
      "\x30".b + encode_der_length(body.bytesize) + body
    end

    def self.read_der_length(der, pos)
      first = der.getbyte(pos)
      raise EncodeError, "Invalid DER length" if first.nil?
      if first < 0x80
        [first, pos + 1]
      else
        count = first & 0x7f
        raise EncodeError, "Invalid DER length" if count == 0 || pos + 1 + count > der.bytesize
        len = 0
        i = 0
        while i < count
          len = (len << 8) | der.getbyte(pos + 1 + i)
          i += 1
        end
        [len, pos + 1 + count]
      end
    end

    def self.read_der_int(der, pos)
      raise EncodeError, "Invalid DER integer" unless der.getbyte(pos) == 0x02
      len, pos = read_der_length(der, pos + 1)
      raise EncodeError, "Invalid DER integer" if pos + len > der.bytesize
      bytes = der.byteslice(pos, len)
      [bytes, pos + len]
    end

    def self.pad_coord(bytes, coord_len)
      offset = 0
      while offset < bytes.bytesize && bytes.getbyte(offset) == 0
        offset += 1
      end
      stripped = bytes.byteslice(offset, bytes.bytesize - offset)
      raise EncodeError, "ECDSA coordinate overflow" if stripped.bytesize > coord_len
      ("\x00".b * (coord_len - stripped.bytesize)) + stripped
    end

    def self.encode_der_int(bytes)
      offset = 0
      while offset < bytes.bytesize - 1 && bytes.getbyte(offset) == 0
        offset += 1
      end
      trimmed = bytes.byteslice(offset, bytes.bytesize - offset)
      if (trimmed.getbyte(0) & 0x80) != 0
        trimmed = "\x00".b + trimmed
      end
      "\x02".b + encode_der_length(trimmed.bytesize) + trimmed
    end

    def self.encode_der_length(len)
      if len < 0x80
        len.chr.b
      elsif len < 0x100
        "\x81".b + len.chr.b
      else
        "\x82".b + ((len >> 8) & 0xff).chr.b + (len & 0xff).chr.b
      end
    end
  end
end
