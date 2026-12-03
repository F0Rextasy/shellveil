class Shellveil < Formula
  desc "VM-less Rust zero-trust wrapper for coding agents: diskless keyring vault, selective HTTPS MITM secret proxy, PTY redactor, PATH policy shim, and multi-agent hooks"
  homepage "https://github.com/F0Rextasy/shellveil"
  version "0.3.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/F0Rextasy/shellveil/releases/download/v#{version}/shellveil-v#{version}-aarch64-apple-darwin.tar.gz"
    else
      url "https://github.com/F0Rextasy/shellveil/releases/download/v#{version}/shellveil-v#{version}-x86_64-apple-darwin.tar.gz"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/F0Rextasy/shellveil/releases/download/v#{version}/shellveil-v#{version}-x86_64-unknown-linux-musl.tar.gz"
    end
  end

  def install
    bin.install "shellveil"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/shellveil --version")
  end
end
