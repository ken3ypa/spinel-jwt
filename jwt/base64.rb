# frozen_string_literal: true

require "base64"

module JWT
  module Base64
    def self.url_encode(str)
      ::Base64.urlsafe_encode64(str, padding: false)
    end

    def self.url_decode(str)
      raise Base64DecodeError, "Invalid base64 encoding" unless str.is_a?(String)
      raise Base64DecodeError, "Invalid base64 encoding" if str.include?("=") || str.include?("+") || str.include?("/")

      rem = str.bytesize % 4
      raise Base64DecodeError, "Invalid base64 encoding" if rem == 1

      padded = rem == 0 ? str : str + ("=" * (4 - rem))
      ::Base64.urlsafe_decode64(padded)
    rescue ArgumentError
      raise Base64DecodeError, "Invalid base64 encoding"
    end
  end
end
