# frozen_string_literal: true

require 'spec_helper'
require 'set'
require 'lan_scanner'

RSpec.describe LanScanner::Device do
  describe 'attributes and defaults' do
    it 'sets optional fields to nil by default' do
      device = described_class.new(remote_address: '192.168.178.10')

      expect(device.remote_address).to eq('192.168.178.10')
      expect(device.host_name).to be_nil
      expect(device.state).to be_nil
      expect(device.mac_address).to be_nil
      expect(device.vendor).to be_nil
    end

    it 'stores and freezes string attributes so external mutation cannot corrupt hash/state' do
      ip = +'192.168.178.20'
      host = +'nas.local'
      device = described_class.new(
        remote_address: ip,
        host_name: host,
        state: +'up',
        mac_address: +'AA:BB:CC:DD:EE:FF',
        vendor: +'Example Corp'
      )

      ip << '.extra'
      host << '.extra'

      expect(device.remote_address).to eq('192.168.178.20')
      expect(device.host_name).to eq('nas.local')
      expect(device.remote_address).to be_frozen
      expect(device.host_name).to be_frozen
      expect(device.state).to be_frozen
      expect(device.mac_address).to be_frozen
      expect(device.vendor).to be_frozen
    end
  end

  describe '#up? and #down?' do
    it 'reports true only for matching states' do
      up = described_class.new(remote_address: '10.0.0.1', state: 'up')
      down = described_class.new(remote_address: '10.0.0.2', state: 'down')
      unknown = described_class.new(remote_address: '10.0.0.3', state: 'unknown')
      unset = described_class.new(remote_address: '10.0.0.4', state: nil)

      expect(up.up?).to be(true)
      expect(up.down?).to be(false)

      expect(down.up?).to be(false)
      expect(down.down?).to be(true)

      expect(unknown.up?).to be(false)
      expect(unknown.down?).to be(false)

      expect(unset.up?).to be(false)
      expect(unset.down?).to be(false)
    end
  end

  describe '#==, #eql?, #hash, and Set/Hash usage' do
    it 'considers instances of the same class with identical attributes equal and is symmetric for subclasses' do
      subclass = Class.new(described_class)
      a = described_class.new(
        remote_address: '192.168.1.1',
        host_name: 'router',
        state: 'up',
        mac_address: '00:11:22:33:44:55',
        vendor: 'RouterCo'
      )
      b = described_class.new(
        remote_address: '192.168.1.1',
        host_name: 'router',
        state: 'up',
        mac_address: '00:11:22:33:44:55',
        vendor: 'RouterCo'
      )
      c = described_class.new(remote_address: '192.168.1.1', host_name: 'router', state: 'down')
      sub = subclass.new(
        remote_address: '192.168.1.1',
        host_name: 'router',
        state: 'up',
        mac_address: '00:11:22:33:44:55',
        vendor: 'RouterCo'
      )

      expect(a).to eq(b)
      expect(a).to eql(b)
      expect(a.hash).to eq(b.hash)
      expect(Set[a, b, c].size).to eq(2)
      expect({ a => :ok }[b]).to eq(:ok)
      expect(a).not_to eq(c)
      expect(a).not_to eq(sub)
      expect(sub).not_to eq(a)
      expect(a.eql?(sub)).to be(false)
      expect(a).not_to eq('192.168.1.1')
    end
  end

  describe '#to_h' do
    it 'returns a hash with all device attributes' do
      device = described_class.new(
        remote_address: '192.168.1.5',
        host_name: 'laptop',
        state: 'up',
        mac_address: '11:22:33:44:55:66',
        vendor: 'LaptopCo'
      )

      expect(device.to_h).to eq(
        remote_address: '192.168.1.5',
        host_name: 'laptop',
        state: 'up',
        mac_address: '11:22:33:44:55:66',
        vendor: 'LaptopCo'
      )
    end
  end

  describe '#to_s' do
    it 'formats with or without hostname and falls back to unknown state' do
      expect(described_class.new(remote_address: '192.168.1.1', host_name: 'gw', state: 'up').to_s)
        .to eq('192.168.1.1 (gw) [up]')
      expect(described_class.new(remote_address: '192.168.1.2', state: 'down').to_s)
        .to eq('192.168.1.2 [down]')
      expect(described_class.new(remote_address: '192.168.1.3').to_s)
        .to eq('192.168.1.3 [unknown]')
    end
  end
end
