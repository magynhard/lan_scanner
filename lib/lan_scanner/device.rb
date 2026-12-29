# frozen_string_literal: true

module LanScanner
  # Represents a single network device returned by {LanScanner.scan_devices}
  # or {LanScanner.scan_device_states}.
  #
  # @example Inspect a discovered device
  #   device = LanScanner::Device.new(
  #     remote_address: '192.168.178.20',
  #     host_name: 'workstation.local',
  #     state: 'up',
  #     mac_address: 'AA:BB:CC:DD:EE:FF',
  #     vendor: 'Example Vendor'
  #   )
  #   device.up? # => true
  #   device.to_s # => "192.168.178.20 (workstation.local) [up]"
  class Device
    # @return [String] IPv4 or IPv6 address (or queried target string when unresolved)
    attr_reader :remote_address

    # @return [String, nil] resolved hostname, if known
    attr_reader :host_name

    # @return [String, nil] host state such as `'up'`, `'down'`, or `'unknown'`
    attr_reader :state

    # @return [String, nil] MAC address reported by `nmap` on local Ethernet scans, if available
    attr_reader :mac_address

    # @return [String, nil] hardware vendor reported by `nmap`, if available
    attr_reader :vendor

    # @param remote_address [String] IP address or unresolved target identifier
    # @param host_name [String, nil] optional hostname
    # @param state [String, nil] optional state (`'up'`, `'down'`, `'unknown'`)
    # @param mac_address [String, nil] optional MAC address
    # @param vendor [String, nil] optional NIC vendor name
    #
    # @example Construct an offline device
    #   LanScanner::Device.new(remote_address: '192.168.178.44', state: 'down')
    def initialize(remote_address:, host_name: nil, state: nil, mac_address: nil, vendor: nil)
      @remote_address = freeze_value(remote_address)
      @host_name = freeze_value(host_name)
      @state = freeze_value(state)
      @mac_address = freeze_value(mac_address)
      @vendor = freeze_value(vendor)
    end

    # @return [Boolean] `true` if {#state} is `'up'`
    def up?
      @state == 'up'
    end

    # @return [Boolean] `true` if {#state} is `'down'`
    def down?
      @state == 'down'
    end

    # @return [Hash{Symbol => String, nil}] attribute hash representation
    def to_h
      {
        remote_address: @remote_address,
        host_name: @host_name,
        state: @state,
        mac_address: @mac_address,
        vendor: @vendor
      }
    end

    # @param other [Object] object to compare with
    # @return [Boolean] `true` when both are instances of the exact same class with identical attributes
    def ==(other)
      other.instance_of?(self.class) && to_h == other.to_h
    end
    alias eql? ==

    # @return [Integer] hash code consistent with {#eql?}
    def hash
      [self.class, @remote_address, @host_name, @state, @mac_address, @vendor].hash
    end

    # @return [String] concise human-readable description
    def to_s
      host_part = @host_name ? " (#{@host_name})" : ''
      "#{@remote_address}#{host_part} [#{@state || 'unknown'}]"
    end

    private

    def freeze_value(value)
      value.is_a?(String) ? value.dup.freeze : value
    end
  end
end
