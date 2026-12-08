# Formule de développement. Une formule stable nécessite un tag publié et sa somme SHA-256.
class Abdns < Formula
  desc "Encrypted DNS for your computer, with captive portal support"
  homepage "https://github.com/abnd-corp/Abdns"
  license "AGPL-3.0-only"
  head "https://github.com/abnd-corp/Abdns.git", branch: "main"

  depends_on "rust" => :build
  depends_on :macos

  def install
    system "cargo", "install", *std_cargo_args
    man1.install "man/abdns.1"
    man8.install "man/abdnsd.8"
    bash_completion.install "completions/abdns.bash" => "abdns"
    zsh_completion.install "completions/_abdns"
    fish_completion.install "completions/abdns.fish"
    pkgshare.install "config.example.toml"
  end

  def post_install
    (etc/"abdns").mkpath
    cp pkgshare/"config.example.toml", etc/"abdns/config.toml" unless (etc/"abdns/config.toml").exist?
  end

  def caveats
    <<~EOS
      Edit your servers in:
        #{etc}/abdns/config.toml
      then start the service (it needs root to listen on port 53 and set the system DNS):
        sudo install -d /var/log/abdns
        sudo brew services start abdns
    EOS
  end

  service do
    run [opt_bin/"abdnsd", "--config", etc/"abdns/config.toml"]
    require_root true
    keep_alive true
    throttle_interval 30
    log_path "/var/log/abdns/abdns.log"
    error_log_path "/var/log/abdns/abdns.log"
  end

  test do
    assert_match(/^abdns \d+\.\d+\.\d+/, shell_output("#{bin}/abdns version"))
    system bin/"abdns", "--config", pkgshare/"config.example.toml", "check"
  end
end
