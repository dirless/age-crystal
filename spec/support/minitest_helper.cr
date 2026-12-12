require "minitest/autorun"
require "../../src/age-crystal"

module Minitest
  class Test
    # Skip a test that needs an external CLI (age, ssh-keygen) the machine does
    # not have. With AGE_REQUIRE_CLI set (the CI interop job) the same
    # condition fails the test instead, so a missing or too-old CLI can never
    # turn the live interop checks into silent skips.
    def skip_cli(message : String) : NoReturn
      if ENV["AGE_REQUIRE_CLI"]?.try { |value| !value.empty? && value != "0" }
        flunk "AGE_REQUIRE_CLI is set but: #{message}"
      end
      skip message
    end
  end
end
