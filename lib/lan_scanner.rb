# frozen_string_literal: true

require 'ipaddr'
require 'open3'
require 'rexml/document'
require 'socket'

require_relative 'lan_scanner/errors'
require_relative 'lan_scanner/device'
require_relative 'lan_scanner/version'

# Ruby library to scan local networks for active devices and check host online
# states using `nmap` XML output streamed over STDOUT (no shell interpolation,
# no temporary files).
#
# @example Scan your local networks for online devices
#   devices = LanScanner.scan_devices
#   devices.each { |d| puts d }
#
# @example Check online/offline state of specific hosts
#   states = LanScanner.scan_device_states(%w[192.168.178.1 192.168.178.44])
#   states.map(&:up?) # => [true, false]
module LanScanner
  # Strict allow-list regex for `nmap` target arguments (rejects whitespace,
  # shell metacharacters, control characters, non-ASCII characters, and leading `-` flags).
  # Pass internationalized domain names in punycode (ASCII) form.
  SAFE_TARGET_REGEX = /\A[0-9A-Za-z:][0-9A-Za-z.:\/,\-%_]*\z/

  # Maximum number of explicit targets passed to a single `nmap -sn` invocation.
  MAX_TARGETS_PER_RUN = 256

  # Maximum `--host-timeout` supported by `nmap` (`2_147_483_647ms`, ~24.85 days).
  MAX_TIMEOUT_SECONDS = 2_147_483.647

  # Common LAN TCP ports probed with `nmap -sn -PS...` when `expensive: true` is enabled.
  EXPENSIVE_DISCOVERY_PORTS = '22,53,80,135,139,443,445,548,631,3389,5000,8080,8443,9100'

  # State merge precedence so an `'up'` observation is never overwritten by `'down'` or `'unknown'`.
  STATE_PRIORITY = {
    'up'      => 3,
    'down'    => 2,
    'unknown' => 1
  }.freeze

  # Check whether the `nmap` executable is available on `PATH`.
  #
  # @return [Boolean] `true` if `nmap` can be executed from `PATH`
  #
  # @example
  #   LanScanner.nmap_available? # => true
  def self.nmap_available?
    !_find_nmap_executable.nil?
  end

  # Scan one or more networks for active (`up`) devices using `nmap`.
  #
  # IPv4 and IPv6 targets are automatically partitioned so IPv6 scans pass `-6`.
  # When `dns_discovery` is `true` (default), a list scan (`nmap -sL`) is run
  # first to pick up hostnames from local DNS/router caches; any discovered IPs
  # with hostnames are then explicitly ping-scanned alongside the full network
  # scan. Only hosts confirmed as `state == 'up'` are returned.
  #
  # @param network [String, Array<String>, nil] CIDR network(s) or target(s);
  #   defaults to {.my_networks} when `nil`
  # @param dns_discovery [Boolean] whether to run the `-sL` hostname discovery step first
  # @param timeout [Numeric, nil] optional per-host timeout in seconds (`> 0` and `<= MAX_TIMEOUT_SECONDS`)
  # @param expensive [Boolean] when `true`, probes common LAN TCP ports (`-sn -PS...`) to detect hosts blocking default ping probes
  # @return [Array<LanScanner::Device>] discovered online devices
  # @raise [LanScanner::NmapNotFoundError] if `nmap` is not installed or not in `PATH`
  # @raise [LanScanner::InvalidTargetError] if any network target is invalid
  # @raise [LanScanner::NmapExecutionError] if `nmap` exits non-zero, fails to execute, or emits invalid XML
  # @raise [ArgumentError] if `timeout` is not `nil` or a positive finite `Integer`, `Float`, `Rational`, or `BigDecimal` within `MAX_TIMEOUT_SECONDS`
  #
  # @example Scan a specific CIDR subnet
  #   LanScanner.scan_devices(network: '192.168.178.0/24')
  #
  # @example Fast scan without `-sL` discovery and with a 2-second host timeout
  #   LanScanner.scan_devices(network: ['192.168.178.0/24', '10.0.0.0/24'], dns_discovery: false, timeout: 2)
  #
  # @example Thorough scan probing common LAN TCP ports (works without root)
  #   LanScanner.scan_devices(network: '192.168.178.0/24', expensive: true)
  def self.scan_devices(network: nil, dns_discovery: true, timeout: nil, expensive: false)
    _validate_timeout(timeout)
    networks = _validate_targets(_normalize_networks(network))
    networks = networks.uniq { |target| _canonicalize_target(target) }
    return [] if networks.empty?

    nmap_bin = _ensure_nmap_available!
    timeout_args = _timeout_args(timeout)
    ipv4_networks, ipv6_networks = networks.partition { |target| !_ipv6_target?(target) }

    sn_xml_results = []
    sl_hostnames = {}

    [
      [ipv4_networks, false],
      [ipv6_networks, true]
    ].each do |group_networks, ipv6|
      next if group_networks.empty?

      group_xml, group_hostnames = _scan_network_group(
        group_networks,
        ipv6: ipv6,
        dns_discovery: dns_discovery,
        timeout_args: timeout_args,
        nmap_bin: nmap_bin,
        expensive: expensive
      )
      sn_xml_results.concat(group_xml)
      sl_hostnames.merge!(group_hostnames)
    end

    _parse_nmap_hosts(sn_xml_results).select { |host| host[:state] == 'up' }.map do |host|
      canonical_addr = _canonicalize_target(host[:remote_address])
      sl_entry = sl_hostnames[canonical_addr]
      resolved_name = if sl_entry && (host[:host_name].nil? || (!host[:host_name_is_ptr] && sl_entry[:host_name_is_ptr]))
                        sl_entry[:host_name]
                      else
                        host[:host_name]
                      end
      Device.new(
        remote_address: host[:remote_address],
        host_name: resolved_name,
        state: host[:state],
        mac_address: host[:mac_address],
        vendor: host[:vendor]
      )
    end
  end

  # Query the online/offline state of specific IP addresses or hostnames.
  #
  # IPv4 and IPv6 targets are automatically partitioned so IPv6 queries pass `-6`.
  # Targets are deduplicated case-insensitively (and by canonical IP form) while
  # preserving caller order. Targets not reported as responding by `nmap` are
  # returned with `state: 'down'`.
  #
  # Note: pass individual IP addresses or hostnames (CIDR blocks and ranges are
  # accepted by target validation for `scan_devices` but will not match a single
  # queried key in `scan_device_states`).
  #
  # @param addresses [String, Array<String>] IP address(es) or hostname(s) to probe
  # @param timeout [Numeric, nil] optional per-host timeout in seconds (`> 0` and `<= MAX_TIMEOUT_SECONDS`)
  # @param expensive [Boolean] when `true`, retries targets not found `'up'` with TCP ping probes (`-sn -PS...`) over {EXPENSIVE_DISCOVERY_PORTS}
  # @return [Array<LanScanner::Device>] state record for each unique queried address
  # @raise [LanScanner::NmapNotFoundError] if `nmap` is not installed or not in `PATH`
  # @raise [LanScanner::InvalidTargetError] if `addresses` or any entry is invalid
  # @raise [LanScanner::NmapExecutionError] if `nmap` exits non-zero, fails to execute, or emits invalid XML
  # @raise [ArgumentError] if `timeout` is not `nil` or a positive finite `Integer`, `Float`, `Rational`, or `BigDecimal` within `MAX_TIMEOUT_SECONDS`
  #
  # @example Check multiple devices
  #   LanScanner.scan_device_states(%w[192.168.178.1 192.168.178.22 192.168.178.44])
  #
  # @example Retry offline devices using extended TCP ping probes (works without root)
  #   LanScanner.scan_device_states(%w[192.168.178.1 192.168.178.44], expensive: true, timeout: 2)
  #
  # @example Check a single hostname with a timeout
  #   LanScanner.scan_device_states('localhost', timeout: 1.5)
  def self.scan_device_states(addresses, timeout: nil, expensive: false)
    _validate_timeout(timeout)
    list = _validate_targets(_normalize_target_list(addresses))
    unique_addresses = list.uniq { |target| _canonicalize_target(target) }
    return [] if unique_addresses.empty?

    nmap_bin = _ensure_nmap_available!
    timeout_args = _timeout_args(timeout)
    ipv4_targets, ipv6_targets = unique_addresses.partition { |target| !_ipv6_target?(target) }

    xml_results = []
    [
      [ipv4_targets, []],
      [ipv6_targets, ['-6']]
    ].each do |group_targets, family_args|
      next if group_targets.empty?

      group_targets.each_slice(MAX_TARGETS_PER_RUN) do |batch|
        xml_results << _run_nmap([*family_args, '-sn', *timeout_args, '-oX', '-', *batch], executable: nmap_bin)
      end
    end

    parsed_hosts = _parse_nmap_hosts(xml_results)
    host_index = _index_hosts(parsed_hosts)

    if expensive
      offline_targets = unique_addresses.reject do |addr|
        (host_index[_canonicalize_target(addr)] || host_index[addr.downcase])&.[](:state) == 'up'
      end

      if offline_targets.any?
        offline_ipv4, offline_ipv6 = offline_targets.partition { |target| !_ipv6_target?(target) }
        [
          [offline_ipv4, []],
          [offline_ipv6, ['-6']]
        ].each do |group_targets, family_args|
          next if group_targets.empty?

          group_targets.each_slice(MAX_TARGETS_PER_RUN) do |batch|
            xml_results << _run_nmap(
              [*family_args, '-sn', "-PS#{EXPENSIVE_DISCOVERY_PORTS}", *timeout_args, '-oX', '-', *batch],
              executable: nmap_bin
            )
          end
        end

        parsed_hosts = _parse_nmap_hosts(xml_results)
        host_index = _index_hosts(parsed_hosts)
      end
    end

    unique_addresses.map do |address|
      matched = host_index[_canonicalize_target(address)] || host_index[address.downcase]
      if matched
        Device.new(
          remote_address: matched[:remote_address],
          host_name: matched[:host_name],
          state: matched[:state] || 'down',
          mac_address: matched[:mac_address],
          vendor: matched[:vendor]
        )
      else
        Device.new(remote_address: address, host_name: nil, state: 'down')
      end
    end
  end

  # Detect local non-loopback IPv4 networks in CIDR notation using actual interface netmasks.
  #
  # Interfaces that are down (when `IFF_UP` is available), unspecified (`0.0.0.0`),
  # or have a `/0` netmask (`0.0.0.0`) are skipped to avoid unintended unbounded scans.
  #
  # @return [Array<String>] unique CIDR network strings (e.g. `['192.168.178.0/24']`)
  #
  # @example
  #   LanScanner.my_networks # => ['192.168.178.0/24']
  def self.my_networks
    Socket.getifaddrs.each_with_object([]) do |ifaddr, networks|
      next if defined?(Socket::IFF_UP) && ifaddr.flags && (ifaddr.flags & Socket::IFF_UP).zero?

      addr = ifaddr.addr
      next unless addr&.ipv4? && !addr.ipv4_loopback?

      ip = addr.ip_address
      next if ip == '0.0.0.0'

      netmask = ifaddr.netmask
      cidr = if netmask&.ipv4?
               begin
                 network = IPAddr.new("#{ip}/#{netmask.ip_address}")
                 next if network.prefix.zero?

                 "#{network}/#{network.prefix}"
               rescue IPAddr::Error
                 "#{ip.split('.')[0..2].join('.')}.0/24"
               end
             else
               "#{ip.split('.')[0..2].join('.')}.0/24"
             end
      networks << cidr unless networks.include?(cidr)
    end
  end

  # List local non-loopback IPv4 addresses.
  #
  # @return [Array<String>] unique IPv4 address strings
  #
  # @example
  #   LanScanner.my_ip_addresses # => ['192.168.178.22']
  def self.my_ip_addresses
    Socket.ip_address_list.select { |ai| ai.ipv4? && !ai.ipv4_loopback? }.map(&:ip_address).uniq
  end

  class << self
    private

    def _find_nmap_executable
      path_env = ENV['PATH']
      return nil if path_env.nil? || path_env.empty?

      extensions = if Gem.win_platform?
                     raw = ENV['PATHEXT']
                     raw = '.EXE;.BAT;.CMD' if raw.nil? || raw.empty?
                     raw.split(';').reject(&:empty?)
                   else
                     ['']
                   end

      path_env.split(File::PATH_SEPARATOR).each do |dir|
        next if dir.empty?

        extensions.each do |ext|
          candidate = File.join(dir, "nmap#{ext}")
          return candidate if File.file?(candidate) && File.executable?(candidate)
        end
      end

      nil
    end

    def _ensure_nmap_available!
      executable = _find_nmap_executable
      return executable unless executable.nil?

      raise NmapNotFoundError,
            "Command 'nmap' not available. Ensure nmap is installed and added to your PATH variable (https://nmap.org)."
    end

    def _normalize_networks(network)
      return my_networks if network.nil?

      _normalize_target_list(network)
    end

    def _normalize_target_list(targets)
      return [targets] if targets.is_a?(String)
      return targets.dup if targets.is_a?(Array)

      raise InvalidTargetError, "Target must be a String or Array of Strings, got #{targets.class}."
    end

    def _validate_targets(targets)
      targets.map do |target|
        unless target.is_a?(String)
          raise InvalidTargetError, "Target must be a String, got #{target.class}."
        end

        frozen = String.new(target).freeze
        unless SAFE_TARGET_REGEX.match?(frozen)
          raise InvalidTargetError, "Invalid target #{frozen.inspect}."
        end

        if frozen.end_with?('-', ',', '/', '%', '.') || frozen.include?('//') || frozen.include?(',,') || frozen.include?('%')
          raise InvalidTargetError, "Invalid target #{frozen.inspect}."
        end

        if frozen.include?(':')
          begin
            IPAddr.new(frozen)
          rescue IPAddr::Error
            raise InvalidTargetError, "Invalid target #{frozen.inspect}."
          end
        end

        frozen
      end
    end

    def _ipv6_target?(target)
      return false unless target.include?(':')

      IPAddr.new(target).ipv6?
    rescue IPAddr::Error
      false
    end

    def _canonicalize_target(target)
      addr = IPAddr.new(target)
      if target.include?('/')
        "#{addr}/#{addr.prefix}"
      else
        addr.to_s
      end
    rescue IPAddr::Error
      target.downcase
    end

    def _validate_timeout(timeout)
      return if timeout.nil?

      supported = timeout.is_a?(Integer) ||
                  timeout.is_a?(Float) ||
                  timeout.is_a?(Rational) ||
                  (defined?(BigDecimal) && timeout.is_a?(BigDecimal))
      unless supported
        raise ArgumentError, "Timeout must be nil or a positive finite Numeric, got #{timeout.inspect}."
      end

      if (timeout.is_a?(Float) || (defined?(BigDecimal) && timeout.is_a?(BigDecimal))) && !timeout.finite?
        raise ArgumentError, "Timeout must be finite, got #{timeout.inspect}."
      end

      if timeout <= 0 || timeout > MAX_TIMEOUT_SECONDS
        raise ArgumentError, "Timeout must be > 0 and <= #{MAX_TIMEOUT_SECONDS}, got #{timeout.inspect}."
      end
    end

    def _timeout_args(timeout)
      return [] if timeout.nil?

      ms = [(timeout * 1000).round, 1].max
      ['--host-timeout', "#{ms}ms"]
    end

    def _scan_network_group(group_networks, ipv6:, dns_discovery:, timeout_args:, nmap_bin:, expensive: false)
      family_args = ipv6 ? ['-6'] : []
      sn_flags = expensive ? ['-sn', "-PS#{EXPENSIVE_DISCOVERY_PORTS}"] : ['-sn']
      sn_xml_results = []
      sl_hostnames = {}

      if dns_discovery
        sl_xml_results = group_networks.map { |net| _run_nmap([*family_args, '-sL', '-oX', '-', net], executable: nmap_bin) }
        _parse_nmap_hosts(sl_xml_results).each do |host|
          next if host[:host_name].nil? || host[:host_name].empty?

          canonical = _canonicalize_target(host[:remote_address])
          sl_hostnames[canonical] = { host_name: host[:host_name], host_name_is_ptr: host[:host_name_is_ptr] }
        end

        sl_hostnames.keys.each_slice(MAX_TARGETS_PER_RUN) do |batch|
          sn_xml_results << _run_nmap([*family_args, *sn_flags, *timeout_args, '-oX', '-', *batch], executable: nmap_bin)
        end
      end

      group_networks.each do |net|
        sn_xml_results << _run_nmap([*family_args, *sn_flags, *timeout_args, '-oX', '-', net], executable: nmap_bin)
      end

      [sn_xml_results, sl_hostnames]
    end

    def _run_nmap(args, executable: 'nmap')
      command = [executable, *args]
      stdout, stderr, status = Open3.capture3(*command)
      unless status.success?
        detail = stderr.to_s.strip
        reason = if status.exitstatus.nil?
                   "nmap terminated by signal #{status.termsig}"
                 else
                   "nmap failed with exit status #{status.exitstatus}"
                 end
        message = detail.empty? ? reason : "#{reason}: #{detail}"
        raise NmapExecutionError.new(message, exit_status: status.exitstatus, stderr: stderr, command: command)
      end

      stdout
    rescue Errno::ENOENT
      raise NmapNotFoundError,
            "Command 'nmap' not available. Ensure nmap is installed and added to your PATH variable (https://nmap.org)."
    rescue SystemCallError => e
      raise NmapExecutionError.new("Failed to execute nmap: #{e.message}", stderr: e.message, command: [executable, *args])
    end

    def _parse_nmap_hosts(xml_contents)
      results = {}

      xml_contents.each do |xml_data|
        next if xml_data.nil? || xml_data.strip.empty?

        begin
          doc = REXML::Document.new(xml_data)
          doc.elements.each('nmaprun/host') do |host_el|
            record = _extract_host_record(host_el)
            next if record.nil?

            key = _canonicalize_target(record[:remote_address])
            existing = results[key]
            results[key] = existing ? _merge_host_records(existing, record) : record
          end
        rescue REXML::ParseException, Encoding::CompatibilityError, ArgumentError => e
          raise NmapExecutionError.new("Failed to parse nmap XML output: #{e.message}", stderr: e.message)
        rescue RuntimeError => e
          raise unless e.message.include?('entity expansion')

          raise NmapExecutionError.new("Failed to parse nmap XML output: #{e.message}", stderr: e.message)
        end
      end

      results.values
    end

    def _extract_host_record(host_el)
      addresses = host_el.get_elements('address')
      ip_el = addresses.find { |el| %w[ipv4 ipv6].include?(el.attributes['addrtype']) } ||
              addresses.find { |el| el.attributes['addrtype'] != 'mac' }
      remote_address = ip_el&.attributes&.[]('addr')
      return nil if remote_address.nil? || remote_address.empty?

      mac_el = addresses.find { |el| el.attributes['addrtype'] == 'mac' }
      mac_address = mac_el&.attributes&.[]('addr')
      mac_address = nil if mac_address&.empty?
      vendor = mac_el&.attributes&.[]('vendor')
      vendor = nil if vendor&.empty?

      hostname_els = host_el.get_elements('hostnames/hostname')
      all_names = hostname_els.map { |el| el.attributes['name'] }.compact.reject(&:empty?).uniq
      ptr_el = hostname_els.find { |el| el.attributes['type'] == 'PTR' && !el.attributes['name'].to_s.empty? }
      host_name = ptr_el ? ptr_el.attributes['name'] : all_names.first
      host_name_is_ptr = !ptr_el.nil?

      state = host_el.elements['status']&.attributes&.[]('state')

      {
        remote_address: remote_address,
        host_name: host_name,
        host_name_is_ptr: host_name_is_ptr,
        hostnames: all_names,
        state: state,
        mac_address: mac_address,
        vendor: vendor
      }
    end

    def _merge_host_records(existing, incoming)
      existing_priority = STATE_PRIORITY.fetch(existing[:state], 0)
      incoming_priority = STATE_PRIORITY.fetch(incoming[:state], 0)
      merged_state = incoming_priority > existing_priority ? incoming[:state] : existing[:state]

      if incoming[:host_name_is_ptr] && !existing[:host_name_is_ptr]
        merged_name = incoming[:host_name]
        merged_is_ptr = true
      elsif existing[:host_name]
        merged_name = existing[:host_name]
        merged_is_ptr = existing[:host_name_is_ptr]
      else
        merged_name = incoming[:host_name]
        merged_is_ptr = incoming[:host_name_is_ptr]
      end

      {
        remote_address: existing[:remote_address],
        host_name: merged_name,
        host_name_is_ptr: merged_is_ptr,
        hostnames: (existing[:hostnames] + incoming[:hostnames]).uniq,
        state: merged_state,
        mac_address: existing[:mac_address] || incoming[:mac_address],
        vendor: existing[:vendor] || incoming[:vendor]
      }
    end

    def _index_hosts(parsed_hosts)
      index = {}
      parsed_hosts.each do |host|
        addr_key = _canonicalize_target(host[:remote_address])
        _store_indexed_host(index, addr_key, host)
        host[:hostnames].each do |name|
          _store_indexed_host(index, name.downcase, host)
        end
      end
      index
    end

    def _store_indexed_host(index, key, host)
      existing = index[key]
      if existing.nil? || STATE_PRIORITY.fetch(host[:state], 0) > STATE_PRIORITY.fetch(existing[:state], 0)
        index[key] = host
      end
    end
  end
end
