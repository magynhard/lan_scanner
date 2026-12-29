# frozen_string_literal: true

module LanScanner
  # Base error class for all errors raised by {LanScanner}.
  class Error < StandardError
  end

  # Raised when the `nmap` executable cannot be found in `PATH`.
  class NmapNotFoundError < Error
  end

  # Raised when a network or host target fails input validation.
  class InvalidTargetError < Error
  end

  # Raised when `nmap` exits with a non-zero status or returns invalid XML.
  class NmapExecutionError < Error
    # @return [Integer, nil] process exit status returned by `nmap`
    attr_reader :exit_status

    # @return [String, nil] stderr output produced by `nmap`
    attr_reader :stderr

    # @return [Array<String>, nil] command vector passed to `Open3.capture3`
    attr_reader :command

    # @param message [String] human-readable error message
    # @param exit_status [Integer, nil] process exit status
    # @param stderr [String, nil] stderr output
    # @param command [Array<String>, nil] executed command array
    #
    # @example Raise an execution error with diagnostics
    #   raise LanScanner::NmapExecutionError.new('nmap failed', exit_status: 1, stderr: 'bad target', command: ['nmap', '-sn'])
    def initialize(message, exit_status: nil, stderr: nil, command: nil)
      super(message)
      @exit_status = exit_status
      @stderr = stderr
      @command = command
    end
  end
end
