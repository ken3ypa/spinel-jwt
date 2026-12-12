# frozen_string_literal: true

require_relative "error"

module JWT
  module Claims
    def self.verify(payload, options)
      now = Time.now.to_i
      leeway = (options[:leeway] || 0).to_i

      verify_required_claims(payload, options[:required_claims]) if options[:required_claims]
      verify_exp(payload, now, (options[:exp_leeway] || leeway).to_i) if options.fetch(:verify_expiration, true)
      verify_nbf(payload, now, (options[:nbf_leeway] || leeway).to_i) if options.fetch(:verify_not_before, true)
      verify_iat(payload, now, (options[:iat_leeway] || leeway).to_i) if options[:verify_iat]
      verify_iss(payload, options[:iss]) if options[:verify_iss]
      verify_sub(payload, options[:sub]) if options[:verify_sub]
      verify_aud(payload, options[:aud]) if options[:verify_aud]
      verify_jti(payload, options[:verify_jti]) if options[:verify_jti]
    end

    def self.verify_required_claims(payload, required)
      required.each do |claim|
        key = claim.to_s
        unless payload.key?(key)
          raise MissingRequiredClaim, "Missing required claim #{key}"
        end
      end
    end

    def self.verify_exp(payload, now, leeway)
      return unless payload.key?("exp")
      exp = payload["exp"]
      unless exp.is_a?(Integer) || exp.is_a?(Float)
        raise ExpiredSignature, "Invalid exp claim"
      end
      if exp.to_i <= now - leeway
        raise ExpiredSignature, "Signature has expired"
      end
    end

    def self.verify_nbf(payload, now, leeway)
      return unless payload.key?("nbf")
      nbf = payload["nbf"]
      unless nbf.is_a?(Integer) || nbf.is_a?(Float)
        raise ImmatureSignature, "Invalid nbf claim"
      end
      if nbf.to_i > now + leeway
        raise ImmatureSignature, "Signature nbf has not been reached"
      end
    end

    def self.verify_iat(payload, now, leeway)
      unless payload.key?("iat")
        raise InvalidIatError, "Invalid iat"
      end
      iat = payload["iat"]
      unless iat.is_a?(Integer) || iat.is_a?(Float)
        raise InvalidIatError, "Invalid iat"
      end
      if iat.to_i > now + leeway
        raise InvalidIatError, "Invalid iat"
      end
    end

    def self.verify_iss(payload, expected)
      actual = payload["iss"]
      matched = if expected.is_a?(Array)
                  expected.any? { |item| item.to_s == actual }
                else
                  !expected.nil? && expected.to_s == actual
                end
      unless matched
        raise InvalidIssuerError, "Invalid issuer. Expected #{expected.inspect}, received #{actual.inspect}"
      end
    end

    def self.verify_sub(payload, expected)
      actual = payload["sub"]
      unless !expected.nil? && expected.to_s == actual
        raise InvalidSubError, "Invalid subject. Expected #{expected.inspect}, received #{actual.inspect}"
      end
    end

    def self.verify_aud(payload, expected)
      actual = payload["aud"]
      expected_list = expected.is_a?(Array) ? expected.map(&:to_s) : [expected.to_s]
      actual_list = if actual.is_a?(Array)
                      actual.map(&:to_s)
                    elsif actual.is_a?(String)
                      [actual]
                    else
                      []
                    end
      matched = expected_list.any? { |item| actual_list.include?(item) }
      unless matched
        raise InvalidAudError, "Invalid audience. Expected #{expected.inspect}, received #{actual.inspect}"
      end
    end

    def self.verify_jti(payload, verifier)
      jti = payload["jti"]
      if verifier.respond_to?(:call)
        unless verifier.call(jti)
          raise InvalidJtiError, "Invalid jti"
        end
      else
        unless jti.is_a?(String) && !jti.empty?
          raise InvalidJtiError, "Missing jti"
        end
      end
    end
  end
end
