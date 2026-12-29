# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added

- `LanScanner.nmap_available?` helper to check if `nmap` is executable on `PATH`.
- Optional `dns_discovery: true`, `timeout:`, and `expensive: false` keyword parameters on `LanScanner.scan_devices`, and optional `timeout:` on `LanScanner.scan_device_states` (alongside `expensive: false`).
- `LanScanner::EXPENSIVE_DISCOVERY_PORTS` constant defining common LAN TCP ports probed with `-sn -PS...` when `expensive: true` is used.
- Optional `mac_address` and `vendor` attributes on `LanScanner::Device` parsed from `nmap` XML `<address addrtype="mac"/>` entries.
- Helper methods on `LanScanner::Device`: `#up?`, `#down?`, `#to_h`, `#==`, `#eql?`, `#hash`, and `#to_s`.
- Dedicated error hierarchy in `lib/lan_scanner/errors.rb`: `LanScanner::Error`, `LanScanner::NmapNotFoundError`, `LanScanner::InvalidTargetError`, and `LanScanner::NmapExecutionError` (exposing `exit_status`, `stderr`, and `command`).
- Optional RBS type signatures in `sig/lan_scanner.rbs` validated via `bundle exec rake rbs`.
- Project logo (`doc/_assets/logo.svg` and `doc/_assets/logo.png`) embedded in `README.md`.
- Comprehensive RSpec unit suite (`spec/device_spec.rb`, `spec/lan_scanner_spec.rb`) and opt-in `LIVE_TESTS=1` integration specs (`spec/live_spec.rb`).

### Changed

- Streamed `nmap` XML output directly via `Open3.capture3('nmap', ..., '-oX', '-', ...)` without shell invocation or temporary files.
- Replaced `nokogiri`, `tmpdir`, `tty-which`, and `ostruct` with Ruby stdlib (`open3`, `ipaddr`, `socket`) plus `rexml >= 3.3.9` as the only runtime dependency (no native extensions).
- Updated `LanScanner.my_networks` to compute deduplicated CIDR subnets from real interface netmasks via `Socket.getifaddrs` and `IPAddr`.
- Renamed `lan_sacnner.gemspec` to `lan_scanner.gemspec`, bumped `required_ruby_version` to `>= 3.0`, added gemspec metadata URIs, and fixed `bin/console` to require `lan_scanner`.
- Upgraded `expensive: true` fallback in `scan_device_states` (and added it to `scan_devices`) from deprecated `-sP` (alias for `-sn`) to extended TCP ping discovery (`-sn -PS...` over `EXPENSIVE_DISCOVERY_PORTS`), supporting IPv6 `-6`, skipping retries when all targets are already `up`, working without root, and avoiding `-Pn` false positives.
- Updated `README.md` with full API, options, error handling, and RBS documentation; added `AGENTS.md`.

### Fixed

- Fixed command/argument injection vulnerabilities from backtick shell execution by enforcing strict `Open3.capture3` argument arrays and target validation (`SAFE_TARGET_REGEX`).
- Fixed temp XML file leaks and missing `nmap` exit status/stderr error handling.
- Fixed `scan_device_states` returning `OpenStruct` instead of `LanScanner::Device` for offline hosts and skipping the `nmap` availability check.
- Fixed `_parse_nmap_hosts` overwriting `'up'` hosts with `'down'`/`'unknown'` on duplicate entries and mistakenly returning `'down'`/`'unknown'` hosts with reverse DNS names as online.
- Fixed `scan_devices` and `scan_device_states` invoking `nmap -sn` with empty target lists; batched large target lists (`MAX_TARGETS_PER_RUN = 256`).
- Removed stray debug `puts` in XML parsing and made internal class helper methods genuinely private.
- Removed unused global `::CustomError` class from `lib/custom_errors/custom_error.rb`.

## [0.0.5] - 2024-01-01

### Changed

- Switched `expensive: true` fallback scan in `LanScanner.scan_device_states` from `-Pn` to `-sP`.

## [0.0.4] - 2024-01-01

### Added

- Added `expensive: false` option to `LanScanner.scan_device_states`.

## [0.0.3] - 2023-10-31

### Added

- `LanScanner.scan_device_states` to query online/offline state of specified addresses.

## [0.0.2] - 2023-10-31

### Changed

- Refactored scanning logic to focus on active (`up`) devices.

## [0.0.1] - 2023-10-21

### Added

- Initial release.

[0.1.0]: https://github.com/magynhard/lan_scanner/compare/v0.0.5...v0.1.0
[0.0.5]: https://github.com/magynhard/lan_scanner/compare/v0.0.4...v0.0.5
