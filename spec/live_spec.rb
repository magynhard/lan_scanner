# frozen_string_literal: true

require 'spec_helper'
require 'lan_scanner'

if ENV['LIVE_TESTS'] == '1'
  RSpec.describe 'LanScanner live nmap integration' do
    it 'reports nmap as available' do
      expect(LanScanner.nmap_available?).to be(true)
    end

    it 'scans IPv4 loopback device states with real nmap' do
      devices = LanScanner.scan_device_states(%w[127.0.0.1 localhost], timeout: 5)

      expect(devices).to all(be_a(LanScanner::Device))
      expect(devices.map(&:remote_address)).to all(eq('127.0.0.1'))
      expect(devices).to all(be_up)
    end

    it 'scans IPv6 loopback device state using -6 with real nmap' do
      devices = LanScanner.scan_device_states('0:0:0:0:0:0:0:1', timeout: 5)

      expect(devices.size).to eq(1)
      expect(devices.first).to be_a(LanScanner::Device)
      expect(devices.first.remote_address).to eq('::1')
      expect(devices.first).to be_up
    end

    it 'scans IPv4 and IPv6 loopback with scan_devices' do
      devices = LanScanner.scan_devices(network: ['127.0.0.1', '::1'], dns_discovery: false, timeout: 5)

      expect(devices).to all(be_a(LanScanner::Device))
      expect(devices.map(&:remote_address)).to contain_exactly('127.0.0.1', '::1')
      expect(devices).to all(be_up)
    end

    it 'supports expensive TCP-ping discovery with real nmap' do
      devices = LanScanner.scan_device_states('127.0.0.1', expensive: true, timeout: 5)

      expect(devices.size).to eq(1)
      expect(devices.first).to be_a(LanScanner::Device)
      expect(devices.first.remote_address).to eq('127.0.0.1')
      expect(devices.first).to be_up
    end
  end
end
