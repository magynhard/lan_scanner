<div align="center">
  <img src="doc/_assets/logo.png" alt="lan_scanner logo" width="160">
</div>

# lan_scanner

[![Gem](https://img.shields.io/gem/v/lan_scanner?color=default&style=plastic&logo=ruby&logoColor=red)](https://rubygems.org/gems/lan_scanner)
![downloads](https://img.shields.io/gem/dt/lan_scanner?color=blue&style=plastic)
[![License: MIT](https://img.shields.io/badge/License-MIT-gold.svg?style=plastic&logo=mit)](LICENSE)

> Pure-Ruby gem to scan your LAN for online devices and query device states via `nmap`.

Streams `nmap` XML output directly over STDOUT using `Open3.capture3` (no shell interpolation, no temporary files, no native C extensions).

# Contents

* [Usage](#usage)
* [API Reference](#api)
* [Error Handling](#errors)
* [RBS Types](#rbs)
* [Installation](#installation)
* [Documentation](#documentation)
* [Contributing](#contributing)

<a name="usage"></a>
## Usage

### Find online devices in LAN

```ruby
require 'lan_scanner'

# Auto-detect local CIDR networks from interface netmasks
devices = LanScanner.scan_devices
# Or specify one or multiple networks/targets:
devices = LanScanner.scan_devices(network: '192.168.178.0/24')
# Optional flags: skip -sL hostname discovery, set a per-host timeout (seconds), or enable TCP-ping discovery
fast = LanScanner.scan_devices(network: '192.168.178.0/24', dns_discovery: false, timeout: 2)
deep = LanScanner.scan_devices(network: '192.168.178.0/24', expensive: true, timeout: 2)

devices.each do |d|
  puts "#{d.remote_address} -> #{d.host_name || 'unknown'} (#{d.state}) MAC: #{d.mac_address} #{d.vendor}"
end
# 192.168.178.20 -> Windows-PC (up) MAC: AA:BB:CC:DD:EE:FF Example Vendor
```

### Get state of specific devices

```ruby
require 'lan_scanner'

# Retry devices not found by the initial fast ping using TCP ping probes (works without root)
devices = LanScanner.scan_device_states(%w[192.168.178.1 192.168.178.22 192.168.178.44], timeout: 2, expensive: true)
# => [LanScanner::Device, LanScanner::Device, LanScanner::Device]

devices.each do |d|
  puts "#{d} (online? #{d.up?})"
end
# 192.168.178.1 (server.domain) [up] (online? true)
# 192.168.178.22 (mycomputer.domain) [up] (online? true)
# 192.168.178.44 [down] (online? false)
```

<a name="api"></a>
## API Reference

### Module methods (`LanScanner`)

| Method | Description |
| --- | --- |
| `LanScanner.scan_devices(network: nil, dns_discovery: true, timeout: nil, expensive: false)` | Returns `Array<LanScanner::Device>` containing only hosts confirmed `up`. Defaults `network:` to `LanScanner.my_networks`. Automatically passes `-6` for IPv6 targets. With `expensive: true`, probes common LAN TCP ports (`-sn -PS...` via `EXPENSIVE_DISCOVERY_PORTS`). |
| `LanScanner.scan_device_states(addresses, timeout: nil, expensive: false)` | Queries a `String` or `Array<String>` of IPs/hostnames (deduplicated case-insensitively / by canonical IP, preserving order) and returns one `LanScanner::Device` per target (`state: 'down'` if unreachable). Automatically passes `-6` for IPv6 targets. With `expensive: true`, retries targets not found `up` using `-sn -PS...` over `EXPENSIVE_DISCOVERY_PORTS` (works without root and avoids `-Pn` false positives). |
| `LanScanner.my_networks` | Detects unique local non-loopback IPv4 networks in CIDR notation using actual interface netmasks (`Socket.getifaddrs` + `IPAddr`). |
| `LanScanner.my_ip_addresses` | Returns unique local non-loopback IPv4 addresses. |
| `LanScanner.nmap_available?` | Returns `true` if an executable `nmap` binary is found on `PATH`. |

### `LanScanner::Device`

* Readers: `remote_address`, `host_name`, `state`, `mac_address`, `vendor`
* Predicates: `up?`, `down?`
* Helpers: `to_h`, `==` / `eql?` / `hash`, `to_s`

*Note:* `mac_address` and `vendor` are only populated when `nmap` runs on a local Layer-2 Ethernet scan with sufficient privileges.

<a name="errors"></a>
## Error Handling

All gem errors inherit from `LanScanner::Error < StandardError`:

* `LanScanner::NmapNotFoundError` — `nmap` executable is missing or not on `PATH`.
* `LanScanner::InvalidTargetError` — target is not a valid `String` / `Array<String>`, is empty, starts with `-`, or contains disallowed characters.
* `LanScanner::NmapExecutionError` — `nmap` exited with a non-zero status or returned malformed XML (exposes `exit_status`, `stderr`, and `command`).

Invalid `timeout:` values (non-numeric, `Complex`, `NaN`, `Infinity`, `<= 0`, or `> LanScanner::MAX_TIMEOUT_SECONDS`) raise `ArgumentError`. Non-ASCII hostnames must be passed in punycode (ASCII) form.

<a name="rbs"></a>
## RBS Types

Optional RBS signatures are shipped in `sig/lan_scanner.rbs`. Validate them locally with:

```bash
bundle exec rake rbs
```

<a name="installation"></a>
## Installation

### Nmap

This gem depends on [`nmap`](https://nmap.org/download.html). Install `nmap` and make sure it is available in `PATH`:

```bash
nmap --version
```

### Gem

Requires Ruby `>= 3.0`. Add this line to your application's `Gemfile`:

```ruby
gem 'lan_scanner'
```

And then execute:

```bash
bundle install
```

Or install it yourself:

```bash
gem install lan_scanner
```

<a name="documentation"></a>
## Documentation

Check out the API docs at [RubyDoc](https://www.rubydoc.info/gems/lan_scanner).

<a name="contributing"></a>
## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/magynhard/lan_scanner. This project is intended to be a safe, welcoming space for collaboration, and contributors are expected to adhere to the [Contributor Covenant](https://contributor-covenant.org) code of conduct.
