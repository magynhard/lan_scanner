# frozen_string_literal: true

require 'spec_helper'
require 'bigdecimal'
require 'ipaddr'
require 'lan_scanner'

RSpec.describe LanScanner do
  let(:nmap_bin) { '/usr/bin/nmap' }
  let(:ok_status) { instance_double(Process::Status, success?: true, exitstatus: 0, termsig: nil) }
  let(:fail_status) { instance_double(Process::Status, success?: false, exitstatus: 2, termsig: nil) }
  let(:signal_status) { instance_double(Process::Status, success?: false, exitstatus: nil, termsig: 9) }

  def nmap_xml(hosts)
    <<~XML
      <?xml version="1.0" encoding="UTF-8"?>
      <nmaprun scanner="nmap" version="7.99">
      #{hosts}
      </nmaprun>
    XML
  end

  def mock_nmap_available(available: true)
    allow(described_class).to receive(:_find_nmap_executable).and_return(available ? nmap_bin : nil)
  end

  describe 'metadata and encapsulation' do
    it 'exposes version 0.1.0, MAX_TIMEOUT_SECONDS, and EXPENSIVE_DISCOVERY_PORTS' do
      expect(LanScanner::VERSION).to eq('0.1.0')
      expect(LanScanner::MAX_TIMEOUT_SECONDS).to eq(2_147_483.647)
      expect(LanScanner::EXPENSIVE_DISCOVERY_PORTS).to eq('22,53,80,135,139,443,445,548,631,3389,5000,8080,8443,9100')
    end

    it 'keeps internal helper methods private' do
      public_methods = described_class.methods(false)
      %i[
        _find_nmap_executable
        _ensure_nmap_available!
        _normalize_networks
        _normalize_target_list
        _validate_targets
        _ipv6_target?
        _canonicalize_target
        _validate_timeout
        _timeout_args
        _scan_network_group
        _run_nmap
        _parse_nmap_hosts
        _extract_host_record
        _merge_host_records
        _index_hosts
        _store_indexed_host
      ].each do |helper|
        expect(public_methods).not_to include(helper)
      end
    end
  end

  describe '.nmap_available?' do
    it 'returns true when an executable nmap binary exists on PATH' do
      require 'tmpdir'
      Dir.mktmpdir do |dir|
        bin = File.join(dir, 'nmap')
        File.write(bin, "#!/bin/sh\nexit 0\n")
        File.chmod(0o755, bin)
        allow(ENV).to receive(:[]).and_call_original
        allow(ENV).to receive(:[]).with('PATH').and_return(dir)

        expect(described_class.nmap_available?).to be(true)
      end
    end

    it 'returns false when nmap is missing, empty PATH, non-executable, or a directory' do
      require 'tmpdir'
      Dir.mktmpdir do |dir|
        Dir.mkdir(File.join(dir, 'nmap'))
        allow(ENV).to receive(:[]).and_call_original
        allow(ENV).to receive(:[]).with('PATH').and_return(dir)
        expect(described_class.nmap_available?).to be(false)

        allow(ENV).to receive(:[]).with('PATH').and_return('')
        expect(described_class.nmap_available?).to be(false)
      end
    end
  end

  describe '.scan_devices' do
    before { mock_nmap_available(available: true) }

    it 'runs -sL, explicit -sn for named IPs, and -sn on networks, returning only up devices without stdout noise' do
      sl_xml = nmap_xml(<<~HOSTS)
        <host><status state="unknown"/><address addr="192.168.178.10" addrtype="ipv4"/><hostnames><hostname name="printer.local" type="PTR"/></hostnames></host>
        <host><status state="unknown"/><address addr="192.168.178.11" addrtype="ipv4"/><hostnames><hostname name="offline.local" type="PTR"/></hostnames></host>
        <host><status state="unknown"/><address addr="192.168.178.12" addrtype="ipv4"/><hostnames/></host>
      HOSTS

      sn_named_xml = nmap_xml(<<~HOSTS)
        <host>
          <status state="up"/>
          <address addr="192.168.178.10" addrtype="ipv4"/>
          <address addr="AA:BB:CC:DD:EE:01" addrtype="mac" vendor="PrintCorp"/>
          <hostnames/>
        </host>
        <host>
          <status state="down"/>
          <address addr="192.168.178.11" addrtype="ipv4"/>
          <hostnames><hostname name="offline.local" type="PTR"/></hostnames>
        </host>
      HOSTS

      sn_net_xml = nmap_xml(<<~HOSTS)
        <host>
          <status state="down"/>
          <address addr="192.168.178.10" addrtype="ipv4"/>
          <hostnames><hostname name="printer.local" type="PTR"/></hostnames>
        </host>
        <host>
          <status state="up"/>
          <address addr="192.168.178.20" addrtype="ipv4"/>
          <address addr="AA:BB:CC:DD:EE:02" addrtype="mac" vendor="DeskCorp"/>
          <hostnames><hostname name="workstation.local" type="PTR"/></hostnames>
        </host>
        <host>
          <status state="up"/>
        </host>
      HOSTS

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sL', '-oX', '-', '192.168.178.0/24')
                                         .and_return([sl_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', '192.168.178.10', '192.168.178.11')
                                         .and_return([sn_named_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', '192.168.178.0/24')
                                         .and_return([sn_net_xml, '', ok_status])

      devices = nil
      expect do
        devices = described_class.scan_devices(network: '192.168.178.0/24')
      end.not_to output.to_stdout

      expect(devices).to contain_exactly(
        LanScanner::Device.new(
          remote_address: '192.168.178.10',
          host_name: 'printer.local',
          state: 'up',
          mac_address: 'AA:BB:CC:DD:EE:01',
          vendor: 'PrintCorp'
        ),
        LanScanner::Device.new(
          remote_address: '192.168.178.20',
          host_name: 'workstation.local',
          state: 'up',
          mac_address: 'AA:BB:CC:DD:EE:02',
          vendor: 'DeskCorp'
        )
      )
    end

    it 'skips intermediate -sn call when -sL finds no named hosts' do
      sl_empty = nmap_xml('<host><status state="unknown"/><address addr="10.0.0.1" addrtype="ipv4"/><hostnames/></host>')
      sn_net = nmap_xml('<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><hostnames/></host>')

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sL', '-oX', '-', '10.0.0.0/24')
                                         .and_return([sl_empty, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', '10.0.0.0/24')
                                         .and_return([sn_net, '', ok_status])

      devices = described_class.scan_devices(network: '10.0.0.0/24')
      expect(devices.map(&:remote_address)).to eq(['10.0.0.1'])
    end

    it 'skips -sL when dns_discovery: false and passes --host-timeout when timeout is set' do
      sn_xml = nmap_xml('<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><hostnames/></host>')

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '--host-timeout', '2500ms', '-oX', '-', '10.0.0.0/24')
                                         .and_return([sn_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '--host-timeout', '2500ms', '-oX', '-', '10.0.1.0/24')
                                         .and_return([nmap_xml(''), '', ok_status])

      devices = described_class.scan_devices(
        network: ['10.0.0.0/24', '10.0.1.0/24', '10.0.0.0/24'],
        dns_discovery: false,
        timeout: 2.5
      )
      expect(devices).to eq([LanScanner::Device.new(remote_address: '10.0.0.5', state: 'up')])
    end

    it 'uses my_networks by default when network is nil' do
      allow(described_class).to receive(:my_networks).and_return(['192.168.50.0/24'])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', '192.168.50.0/24')
                                         .and_return([nmap_xml(''), '', ok_status])

      expect(described_class.scan_devices(dns_discovery: false)).to eq([])
    end

    it 'returns [] without invoking nmap or requiring nmap when network list is empty' do
      mock_nmap_available(available: false)
      expect(Open3).not_to receive(:capture3)
      expect(described_class.scan_devices(network: [])).to eq([])
    end

    it 'batches more than MAX_TARGETS_PER_RUN IPs discovered during -sL' do
      sl_hosts = (1..260).map do |i|
        %(<host><status state="unknown"/><address addr="10.1.#{i / 256}.#{i % 256}" addrtype="ipv4"/><hostnames><hostname name="h#{i}.local" type="PTR"/></hostnames></host>)
      end.join("\n")

      calls = []
      allow(Open3).to receive(:capture3) do |*cmd|
        calls << cmd
        if cmd.include?('-sL')
          [nmap_xml(sl_hosts), '', ok_status]
        else
          [nmap_xml(''), '', ok_status]
        end
      end

      described_class.scan_devices(network: '10.1.0.0/16')

      batch_calls = calls.select { |c| c.include?('-sn') && !c.include?('10.1.0.0/16') }
      expect(batch_calls.size).to eq(2)
      expect(batch_calls[0].length - 4).to eq(256)
      expect(batch_calls[1].length - 4).to eq(4)
    end

    it 'passes -6 for IPv6 networks, merges IPv6 casing variants, and prefers PTR over user hostnames' do
      sl_xml = nmap_xml(<<~HOSTS)
        <host>
          <status state="unknown"/>
          <address addr="FE80::1" addrtype="ipv6"/>
          <hostnames>
            <hostname name="alias.local" type="user"/>
            <hostname name="router.local" type="PTR"/>
          </hostnames>
        </host>
      HOSTS

      sn_xml = nmap_xml(<<~HOSTS)
        <host>
          <status state="up"/>
          <address addr="fe80::1" addrtype="ipv6"/>
          <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="V6Vendor"/>
          <hostnames><hostname name="alias.local" type="user"/></hostnames>
        </host>
      HOSTS

      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sL', '-oX', '-', 'fe80::/64')
                                         .and_return([sl_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sn', '-oX', '-', 'fe80::1')
                                         .and_return([sn_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sn', '-oX', '-', 'fe80::/64')
                                         .and_return([nmap_xml(''), '', ok_status])

      devices = described_class.scan_devices(network: 'fe80::/64')
      expect(devices).to eq([
                              LanScanner::Device.new(
                                remote_address: 'fe80::1',
                                host_name: 'router.local',
                                state: 'up',
                                mac_address: 'AA:BB:CC:DD:EE:FF',
                                vendor: 'V6Vendor'
                              )
                            ])
    end

    it 'supports Rational and BigDecimal timeouts and clamps tiny positives to 1ms' do
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '--host-timeout', '1ms', '-oX', '-', '10.0.0.1')
                                         .and_return([nmap_xml(''), '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '--host-timeout', '1500ms', '-oX', '-', '10.0.0.2')
                                         .and_return([nmap_xml(''), '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '--host-timeout', '2147483647ms', '-oX', '-', '10.0.0.3')
                                         .and_return([nmap_xml(''), '', ok_status])

      described_class.scan_devices(network: '10.0.0.1', dns_discovery: false, timeout: Rational(1, 10_000))
      described_class.scan_devices(network: '10.0.0.2', dns_discovery: false, timeout: BigDecimal('1.5'))
      described_class.scan_devices(network: '10.0.0.3', dns_discovery: false, timeout: 2_147_483.647)
    end

    it 'uses -sn -PS with EXPENSIVE_DISCOVERY_PORTS when expensive: true (including -6 for IPv6)' do
      ps_flag = "-PS#{LanScanner::EXPENSIVE_DISCOVERY_PORTS}"
      v4_xml = nmap_xml('<host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/><hostnames/></host>')
      v6_xml = nmap_xml('<host><status state="up"/><address addr="fe80::5" addrtype="ipv6"/><hostnames/></host>')

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', ps_flag, '--host-timeout', '2000ms', '-oX', '-', '192.168.1.0/24')
                                         .and_return([v4_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sn', ps_flag, '--host-timeout', '2000ms', '-oX', '-', 'fe80::/64')
                                         .and_return([v6_xml, '', ok_status])

      devices = described_class.scan_devices(
        network: ['192.168.1.0/24', 'fe80::/64'],
        dns_discovery: false,
        timeout: 2,
        expensive: true
      )
      expect(devices.map(&:remote_address)).to contain_exactly('192.168.1.5', 'fe80::5')
    end
  end

  describe '.scan_device_states' do
    before { mock_nmap_available(available: true) }

    it 'returns LanScanner::Device for online, explicit down, and missing hosts with case-insensitive deduplication' do
      xml = nmap_xml(<<~HOSTS)
        <host>
          <status state="up"/>
          <address addr="192.168.178.1" addrtype="ipv4"/>
          <hostnames><hostname name="fritz.box" type="PTR"/></hostnames>
        </host>
        <host>
          <status state="down"/>
          <address addr="192.168.178.22" addrtype="ipv4"/>
          <hostnames><hostname name="sleeping.local" type="PTR"/></hostnames>
        </host>
        <host>
          <status state="up"/>
          <address addr="127.0.0.1" addrtype="ipv4"/>
          <hostnames>
            <hostname name="MyHost" type="user"/>
            <hostname name="localhost" type="PTR"/>
          </hostnames>
        </host>
      HOSTS

      expect(Open3).to receive(:capture3).with(
        nmap_bin, '-sn', '--host-timeout', '1500ms', '-oX', '-',
        '192.168.178.44', '192.168.178.1', '192.168.178.22', 'MyHost'
      ).and_return([xml, '', ok_status])

      devices = described_class.scan_device_states(
        ['192.168.178.44', '192.168.178.1', '192.168.178.22', '192.168.178.1', 'MyHost', 'myhost'],
        timeout: 1.5
      )

      expect(devices).to all(be_a(LanScanner::Device))
      expect(devices.map(&:to_h)).to eq([
                                          { remote_address: '192.168.178.44', host_name: nil, state: 'down', mac_address: nil, vendor: nil },
                                          { remote_address: '192.168.178.1', host_name: 'fritz.box', state: 'up', mac_address: nil, vendor: nil },
                                          { remote_address: '192.168.178.22', host_name: 'sleeping.local', state: 'down', mac_address: nil, vendor: nil },
                                          { remote_address: '127.0.0.1', host_name: 'localhost', state: 'up', mac_address: nil, vendor: nil }
                                        ])
    end

    it 'partitions IPv4 and IPv6 targets, passes -6 for IPv6, and canonicalizes expanded IPv6 forms' do
      v4_xml = nmap_xml('<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><hostnames/></host>')
      v6_xml = nmap_xml('<host><status state="up"/><address addr="::1" addrtype="ipv6"/><hostnames><hostname name="ip6-localhost" type="PTR"/></hostnames></host>')

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', '127.0.0.1')
                                         .and_return([v4_xml, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sn', '-oX', '-', '0:0:0:0:0:0:0:1')
                                         .and_return([v6_xml, '', ok_status])

      devices = described_class.scan_device_states(['127.0.0.1', '0:0:0:0:0:0:0:1', '::1'])
      expect(devices.map(&:to_h)).to eq([
                                          { remote_address: '127.0.0.1', host_name: nil, state: 'up', mac_address: nil, vendor: nil },
                                          { remote_address: '::1', host_name: 'ip6-localhost', state: 'up', mac_address: nil, vendor: nil }
                                        ])
    end

    it 'prefers up state over down when two hosts share a hostname in XML' do
      xml = nmap_xml(<<~HOSTS)
        <host>
          <status state="down"/>
          <address addr="192.168.1.10" addrtype="ipv4"/>
          <hostnames><hostname name="dup.local" type="user"/></hostnames>
        </host>
        <host>
          <status state="up"/>
          <address addr="192.168.1.11" addrtype="ipv4"/>
          <hostnames><hostname name="dup.local" type="user"/></hostnames>
        </host>
      HOSTS

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', 'dup.local')
                                         .and_return([xml, '', ok_status])

      devices = described_class.scan_device_states('dup.local')
      expect(devices).to eq([
                              LanScanner::Device.new(remote_address: '192.168.1.11', host_name: 'dup.local', state: 'up')
                            ])
    end

    it 'accepts a single string target and returns [] for an empty array even when nmap is missing' do
      xml = nmap_xml('<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><hostnames/></host>')
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '-oX', '-', '127.0.0.1')
                                         .and_return([xml, '', ok_status])

      expect(described_class.scan_device_states('127.0.0.1')).to eq([
                                                                      LanScanner::Device.new(remote_address: '127.0.0.1', state: 'up')
                                                                    ])

      mock_nmap_available(available: false)
      expect(described_class.scan_device_states([])).to eq([])
    end

    it 'retries only non-up targets with TCP ping probes when expensive: true (IPv4 and IPv6 -6)' do
      ps_flag = "-PS#{LanScanner::EXPENSIVE_DISCOVERY_PORTS}"
      pass1_v4 = nmap_xml('<host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/><hostnames><hostname name="gw" type="PTR"/></hostnames></host>')
      pass1_v6 = nmap_xml('<host><status state="down"/><address addr="fe80::2" addrtype="ipv6"/><hostnames><hostname name="nas6" type="PTR"/></hostnames></host>')
      pass2_v4 = nmap_xml('<host><status state="up"/><address addr="192.168.1.2" addrtype="ipv4"/><hostnames><hostname name="ssh-host" type="PTR"/></hostnames></host>')
      pass2_v6 = nmap_xml('<host><status state="up"/><address addr="fe80::2" addrtype="ipv6"/><address addr="AA:BB:CC:DD:EE:02" addrtype="mac" vendor="NasCo"/><hostnames/></host>')

      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', '--host-timeout', '2000ms', '-oX', '-', '192.168.1.1', '192.168.1.2', '192.168.1.3')
                                         .and_return([pass1_v4, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sn', '--host-timeout', '2000ms', '-oX', '-', 'fe80::2')
                                         .and_return([pass1_v6, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-sn', ps_flag, '--host-timeout', '2000ms', '-oX', '-', '192.168.1.2', '192.168.1.3')
                                         .and_return([pass2_v4, '', ok_status])
      expect(Open3).to receive(:capture3).with(nmap_bin, '-6', '-sn', ps_flag, '--host-timeout', '2000ms', '-oX', '-', 'fe80::2')
                                         .and_return([pass2_v6, '', ok_status])

      devices = described_class.scan_device_states(
        ['192.168.1.1', '192.168.1.2', '192.168.1.3', 'fe80::2'],
        timeout: 2,
        expensive: true
      )

      expect(devices.map(&:to_h)).to eq([
                                          { remote_address: '192.168.1.1', host_name: 'gw', state: 'up', mac_address: nil, vendor: nil },
                                          { remote_address: '192.168.1.2', host_name: 'ssh-host', state: 'up', mac_address: nil, vendor: nil },
                                          { remote_address: '192.168.1.3', host_name: nil, state: 'down', mac_address: nil, vendor: nil },
                                          { remote_address: 'fe80::2', host_name: 'nas6', state: 'up', mac_address: 'AA:BB:CC:DD:EE:02', vendor: 'NasCo' }
                                        ])
    end

    it 'skips the expensive retry pass when all targets are already up' do
      pass1 = nmap_xml('<host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/><hostnames/></host>')
      expect(Open3).to receive(:capture3).once.with(nmap_bin, '-sn', '-oX', '-', '192.168.1.1')
                                         .and_return([pass1, '', ok_status])

      devices = described_class.scan_device_states('192.168.1.1', expensive: true)
      expect(devices).to eq([LanScanner::Device.new(remote_address: '192.168.1.1', state: 'up')])
    end
  end

  describe 'security and input validation' do
    before { mock_nmap_available(available: true) }

    [
      '192.168.1.1; rm -rf /',
      '$(id)',
      '`id`',
      '-oN /tmp/pwn',
      '--script=vuln',
      "192.168.1.1\n192.168.1.2",
      '',
      '   ',
      '192.168.1.1 192.168.1.2',
      ':',
      '192.168.1.1:80',
      'fe80::1%eth0',
      '192.168.1.1-',
      '192.168.1.1,',
      '192.168.1.0//24',
      'bücher.de',
      123,
      nil
    ].each do |bad_target|
      it "rejects invalid target #{bad_target.inspect} in scan_device_states" do
        expect(Open3).not_to receive(:capture3)
        expect { described_class.scan_device_states(bad_target) }.to raise_error(LanScanner::InvalidTargetError)
      end
    end

    [
      '192.168.1.0/24; id',
      '-iL',
      '--exclude=1.2.3.4',
      "10.0.0.0/24\n",
      '',
      '   ',
      '192.168.1.0/24/',
      123,
      ['192.168.1.0/24', '-oG']
    ].each do |bad_network|
      it "rejects invalid network #{bad_network.inspect} in scan_devices" do
        expect(Open3).not_to receive(:capture3)
        expect { described_class.scan_devices(network: bad_network) }.to raise_error(LanScanner::InvalidTargetError)
      end
    end

    [
      0, -1, '5', Float::INFINITY, Float::NAN, Float::MAX, 1.8e305,
      2_147_483.648, BigDecimal('NaN'), BigDecimal('Infinity'),
      true, false, Complex(1, 1)
    ].each do |bad_timeout|
      it "rejects invalid timeout #{bad_timeout.inspect}" do
        expect(Open3).not_to receive(:capture3)
        expect { described_class.scan_devices(network: '127.0.0.1', timeout: bad_timeout) }.to raise_error(ArgumentError)
        expect { described_class.scan_device_states('127.0.0.1', timeout: bad_timeout) }.to raise_error(ArgumentError)
      end
    end

    it 'copies and freezes target strings during validation to prevent TOCTOU mutation' do
      target = +'127.0.0.1'
      captured_cmd = nil
      allow(Open3).to receive(:capture3) do |*cmd|
        captured_cmd = cmd
        [nmap_xml(''), '', ok_status]
      end

      described_class.scan_device_states(target)
      expect(captured_cmd.last).to eq('127.0.0.1')
      expect(captured_cmd.last).to be_frozen
    end
  end

  describe 'error handling' do
    it 'raises NmapNotFoundError when nmap is missing from PATH' do
      mock_nmap_available(available: false)

      expect { described_class.scan_devices(network: '127.0.0.1') }.to raise_error(LanScanner::NmapNotFoundError)
      expect { described_class.scan_device_states('127.0.0.1') }.to raise_error(LanScanner::NmapNotFoundError)
    end

    it 'raises NmapNotFoundError when Open3 raises Errno::ENOENT' do
      mock_nmap_available(available: true)
      allow(Open3).to receive(:capture3).and_raise(Errno::ENOENT, 'No such file or directory - nmap')

      expect { described_class.scan_device_states('127.0.0.1') }.to raise_error(LanScanner::NmapNotFoundError)
    end

    it 'raises NmapExecutionError when Open3 raises Errno::EACCES' do
      mock_nmap_available(available: true)
      allow(Open3).to receive(:capture3).and_raise(Errno::EACCES, 'Permission denied - nmap')

      expect { described_class.scan_device_states('127.0.0.1') }.to raise_error(LanScanner::NmapExecutionError, /Permission denied/)
    end

    it 'raises NmapExecutionError with diagnostics when nmap exits non-zero or dies by signal' do
      mock_nmap_available(available: true)
      allow(Open3).to receive(:capture3).and_return(['', 'Permission denied', fail_status])

      expect do
        described_class.scan_device_states('127.0.0.1')
      end.to raise_error(LanScanner::NmapExecutionError) do |err|
        expect(err.exit_status).to eq(2)
        expect(err.stderr).to eq('Permission denied')
        expect(err.command).to eq([nmap_bin, '-sn', '-oX', '-', '127.0.0.1'])
        expect(err.message).to include('Permission denied')
      end

      allow(Open3).to receive(:capture3).and_return(['', '', signal_status])
      expect do
        described_class.scan_device_states('127.0.0.1')
      end.to raise_error(LanScanner::NmapExecutionError, /signal 9/)
    end

    it 'raises NmapExecutionError on malformed XML and entity-expansion attacks' do
      mock_nmap_available(available: true)
      allow(Open3).to receive(:capture3).and_return(['<nmaprun><host>', '', ok_status])
      expect { described_class.scan_device_states('127.0.0.1') }.to raise_error(LanScanner::NmapExecutionError, /parse nmap XML/)

      billion_laughs = <<~XML
        <?xml version="1.0"?>
        <!DOCTYPE lolz [
          <!ENTITY lol "lol">
          <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
          <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
          <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
          <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
        ]>
        <nmaprun><host><status state="&lol5;"/><address addr="127.0.0.1" addrtype="ipv4"/></host></nmaprun>
      XML
      allow(Open3).to receive(:capture3).and_return([billion_laughs, '', ok_status])
      expect { described_class.scan_device_states('127.0.0.1') }.to raise_error(LanScanner::NmapExecutionError, /entity expansion/)
    end
  end

  describe '.my_networks and .my_ip_addresses' do
    def fake_ifaddr(ip:, mask: nil, ipv4: true, loopback: false, flags: Socket::IFF_UP)
      addr = instance_double(Addrinfo, ipv4?: ipv4, ipv4_loopback?: loopback, ip_address: ip)
      netmask = mask ? instance_double(Addrinfo, ipv4?: true, ip_address: mask) : nil
      instance_double(Socket::Ifaddr, addr: addr, netmask: netmask, flags: flags)
    end

    it 'computes deduplicated CIDR networks, excludes loopback/IPv6/down/0.0.0.0/0, and handles fallback masks' do
      allow(Socket).to receive(:getifaddrs).and_return([
                                                         fake_ifaddr(ip: '127.0.0.1', mask: '255.0.0.0', loopback: true),
                                                         fake_ifaddr(ip: '::1', ipv4: false),
                                                         fake_ifaddr(ip: '192.168.10.5', mask: '255.255.255.0', flags: 0),
                                                         fake_ifaddr(ip: '0.0.0.0', mask: '255.255.255.0'),
                                                         fake_ifaddr(ip: '192.168.1.5', mask: '0.0.0.0'),
                                                         fake_ifaddr(ip: '192.168.178.22', mask: '255.255.255.0'),
                                                         fake_ifaddr(ip: '192.168.178.99', mask: '255.255.255.0'),
                                                         fake_ifaddr(ip: '10.20.30.40', mask: '255.255.254.0'),
                                                         fake_ifaddr(ip: '172.16.5.4', mask: '255.255.0.0'),
                                                         fake_ifaddr(ip: '192.168.99.5', mask: nil),
                                                         fake_ifaddr(ip: '192.168.88.5', mask: 'invalid')
                                                       ])

      expect(described_class.my_networks).to eq([
                                                  '192.168.178.0/24',
                                                  '10.20.30.0/23',
                                                  '172.16.0.0/16',
                                                  '192.168.99.0/24',
                                                  '192.168.88.0/24'
                                                ])
    end

    it 'returns unique non-loopback IPv4 addresses' do
      allow(Socket).to receive(:ip_address_list).and_return([
                                                              Addrinfo.ip('127.0.0.1'),
                                                              Addrinfo.ip('::1'),
                                                              Addrinfo.ip('192.168.178.22'),
                                                              Addrinfo.ip('192.168.178.22'),
                                                              Addrinfo.ip('10.0.0.5')
                                                            ])

      expect(described_class.my_ip_addresses).to eq(['192.168.178.22', '10.0.0.5'])
    end
  end
end
