# frozen_string_literal: true

lib = File.expand_path('lib', __dir__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require 'lan_scanner/version'

Gem::Specification.new do |spec|
  spec.name          = 'lan_scanner'
  spec.version       = LanScanner::VERSION
  spec.authors       = ['Matthäus J. N. Beyrle']
  spec.email         = ['lan_scanner.gemspec@mail.magynhard.de']

  spec.summary       = 'Ruby gem to scan your LAN for online devices and check device states via nmap'
  spec.description   = 'Scan local IPv4/IPv6 networks for active devices or query the online/offline state of specific IP addresses and hostnames using nmap XML output.'
  spec.homepage      = 'https://github.com/magynhard/lan_scanner'
  spec.license       = 'MIT'

  spec.metadata = {
    'allowed_push_host' => 'https://rubygems.org',
    'homepage_uri'      => spec.homepage,
    'source_code_uri'   => spec.homepage,
    'changelog_uri'     => "#{spec.homepage}/blob/master/CHANGELOG.md",
    'bug_tracker_uri'   => "#{spec.homepage}/issues"
  }

  spec.files = Dir.chdir(__dir__) do
    `git ls-files -z`.split("\x0").reject do |f|
      f.match?(%r{\A(?:test|spec|features|bin|playground|pkg)/}) ||
        f.match?(%r{\A\.(?:git|rspec|idea|vscode)}) ||
        f.match?(%r{\A(?:AGENTS\.md|Gemfile|Rakefile$)}) ||
        f.end_with?('.gem')
    end
  end

  spec.executables   = []
  spec.require_paths = ['lib']

  spec.required_ruby_version = '>= 3.0'

  spec.add_runtime_dependency 'rexml', '>= 3.3.9'

  spec.add_development_dependency 'bundler', '>= 2.0'
  spec.add_development_dependency 'rake',    '>= 10.0'
  spec.add_development_dependency 'rspec',   '>= 3.0'
end
