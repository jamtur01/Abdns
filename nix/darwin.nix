# Module nix-darwin : relais sur 127.0.0.1:53 et [::1]:53, service launchd en administrateur.
# La configuration reste un fichier modifiable (/etc/abdns/config.toml par défaut), relu à
# chaud par abdns : `initialSettings` ne sert qu'à le créer s'il n'existe pas.
# Les jetons ne sont pas gérés ici (ils finiraient lisibles par tous dans le magasin Nix) :
# `sudo abdns token` les range dans le token_file du serveur.
{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.abdns;
  package = pkgs.callPackage ./package.nix {};
  menu = pkgs.callPackage ./menu.nix {abdns = package;};
  logDir = "/var/log/abdns";
  logFile = "${logDir}/abdns.log";
  initialFile = (pkgs.formats.toml {}).generate "abdns.toml" cfg.initialSettings;
in {
  options.services.abdns = {
    enable = lib.mkEnableOption "abdns, encrypted DNS for this Mac";
    menu.enable = lib.mkEnableOption "the Abdns menu app at graphical login";
    configFile = lib.mkOption {
      type = lib.types.addCheck lib.types.str (lib.hasPrefix "/");
      default = "/etc/abdns/config.toml";
      description = ''
        Absolute path to an editable configuration file. Pass a custom path to
        the CLI with `abdns --config FILE`.
      '';
    };
    initialSettings = lib.mkOption {
      type = lib.types.nullOr (pkgs.formats.toml {}).type;
      default = null;
      example = lib.literalExpression ''
        {
          language = "en";
          local_fallback = true;
          server = [
            { name = "My resolver"; url = "https://203.0.113.5/dns-query/"; token_file = "/etc/abdns/token"; }
            { name = "Mullvad"; url = "https://dns.mullvad.net/dns-query"; ip = "194.242.2.2"; }
          ];
        }
      '';
      description = "Written to configFile only when it does not exist yet; edit the file afterwards.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [package] ++ lib.optional cfg.menu.enable menu;
    launchd.user.agents.abdns-menu = lib.mkIf cfg.menu.enable {
      serviceConfig = {
        ProgramArguments = [
          "${menu}/Applications/AbdnsMenu.app/Contents/MacOS/AbdnsMenu"
          "--config"
          cfg.configFile
        ];
        RunAtLoad = true;
        LimitLoadToSessionType = "Aqua";
      };
    };
    # Rotation à 1 Mio, 3 générations compressées.
    environment.etc."newsyslog.d/abdns.conf".text = ''
      ${logFile} 600 3 1024 * Z
    '';
    # `command` uses nix-darwin's /bin/wait4path wrapper for the Nix volume at boot.
    launchd.daemons.abdns.command = lib.escapeShellArgs ["${package}/bin/abdnsd" "--config" cfg.configFile];
    launchd.daemons.abdns.serviceConfig = {
      RunAtLoad = true;
      KeepAlive = true;
      ThrottleInterval = 30;
      SoftResourceLimits.NumberOfFiles = 1024;
      StandardOutPath = logFile;
      StandardErrorPath = logFile;
    };
    system.activationScripts.launchd.text = lib.mkBefore (''
        mkdir -p -- ${lib.escapeShellArg logDir}
        if [[ ! -e ${lib.escapeShellArg logFile} && ! -L ${lib.escapeShellArg logFile} ]]; then
          (umask 077; set -o noclobber; : > ${lib.escapeShellArg logFile})
        fi
        for abdnsLog in ${lib.escapeShellArg logFile} ${lib.escapeShellArg logFile}.*; do
          if [[ -f "$abdnsLog" && ! -L "$abdnsLog" ]]; then
            chmod 0600 -- "$abdnsLog"
          fi
        done
      ''
      + lib.optionalString (cfg.initialSettings != null) ''
        (
          set -euo pipefail
          configFile=${lib.escapeShellArg cfg.configFile}
          if [[ ! -e "$configFile" && ! -L "$configFile" ]]; then
            mkdir -p -- "$(dirname -- "$configFile")"
            stagedConfig=$(mktemp -- "$configFile.XXXXXX")
            trap 'rm -f -- "$stagedConfig"' EXIT
            install -m 644 -- ${initialFile} "$stagedConfig"
            if ! ln -T -- "$stagedConfig" "$configFile"; then
              [[ -e "$configFile" || -L "$configFile" ]]
            fi
          fi
        )
      '');
  };
}
