# Repository Instructions

## Setup And Checks

- Install dependencies with `bundle install`.
- Run the unit test suite with `bundle exec rspec --order rand`.
- Run live `nmap` integration specs with `LIVE_TESTS=1 bundle exec rspec --order rand` (requires local `nmap` on `PATH`).
- Validate optional RBS signatures with `bundle exec rake rbs`.

## Architecture And Conventions

- Pure-Ruby library gem (no CLI `exe/`): `rexml >= 3.2` is the only runtime dependency; never introduce `ostruct`, `tmpdir`, `nokogiri`, or `tty-which`.
- Always invoke `nmap` via `Open3.capture3('nmap', *args)` with `-oX -` (never backticks/shell strings, never temp files) and validate all targets against `LanScanner::SAFE_TARGET_REGEX`.
- Keep internal class helper methods truly private inside `class << self; private`.
- Keep `lib/lan_scanner*.rb`, `sig/lan_scanner.rbs`, `README.md`, and specs in sync when changing public APIs.
- Brand logo assets live in `doc/_assets/` (`logo.svg`, `logo.png`) once selected and are referenced from `README.md`.
