# Home Manager module: agent-inbox as a launchd agent, plus a reverse ssh tunnel per machine
# off the tailnet.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.agent-inbox;
  home = config.home.homeDirectory;
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./agent-inbox.py
      ./agent-inbox-secret.py
      ./agent-inbox-sign.py
      ./approve.swift
      ./helper-Info.plist
      ./helper.entitlements
      ./copy.json
      ./icon.svg
      ./deliver
      ./secrets
    ];
  };
  localLabel = if cfg.language == "nl" then "deze Mac" else "this Mac";
  defaultUrl =
    if cfg.local then
      "http://127.0.0.1:${toString cfg.port}"
    else
      (config.programs.agent-inbox-secret.url or null);
  secretCli = pkgs.writeShellScriptBin "agent-inbox-secret" ''
    export AGENT_INBOX_SRC=${lib.escapeShellArg (toString src)}
    export AGENT_INBOX_INBOX=${lib.escapeShellArg cfg.inbox}
    export AGENT_INBOX_CACHE=${lib.escapeShellArg "${home}/.cache/agent-inbox"}
    export AGENT_INBOX_PORT=${lib.escapeShellArg (toString cfg.port)}
    export AGENT_INBOX_SECRET_SERVICE=${lib.escapeShellArg cfg.secrets.service}
    export AGENT_INBOX_SIGN_IDENTIFIER=${lib.escapeShellArg cfg.secrets.signIdentifier}
    ${
      if cfg.secrets.signIdentity != null then
        "export AGENT_INBOX_SIGN_IDENTITY=${lib.escapeShellArg cfg.secrets.signIdentity}"
      else
        "unset AGENT_INBOX_SIGN_IDENTITY"
    }
    ${lib.optionalString (defaultUrl != null) ''
      if [ -z "''${AGENT_INBOX_URL:-}" ]; then
        export AGENT_INBOX_URL=${lib.escapeShellArg defaultUrl}
      fi
    ''}
    exec ${pkgs.python3}/bin/python3 -I ${src}/agent-inbox-secret.py "$@"
  '';
  signCli = pkgs.writeShellScriptBin "agent-inbox-sign" ''
    ${lib.optionalString (defaultUrl != null) ''
      if [ -z "''${AGENT_INBOX_URL:-}" ]; then
        export AGENT_INBOX_URL=${lib.escapeShellArg defaultUrl}
      fi
    ''}
    exec ${pkgs.python3}/bin/python3 -I ${src}/agent-inbox-sign.py "$@"
  '';
in
{
  options.services.agent-inbox = {
    enable = lib.mkEnableOption "agent-inbox, Touch ID approval for requests from coding agents";
    port = lib.mkOption {
      type = lib.types.port;
      default = 8740;
      description = "Port on the tailnet address (and loopback when local = true).";
    };
    tailnet = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Listen on this Mac's tailnet address, naming senders with `tailscale whois`.";
    };
    local = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Also listen on 127.0.0.1:<port> so local agents on this Mac can reach agent-inbox even offline.";
    };
    inbox = lib.mkOption {
      type = lib.types.str;
      default = "${home}/inbox";
      description = "Folder that records every request and decision as files; the agent session works here.";
    };
    deliver = lib.mkOption {
      type = lib.types.str;
      default = "hc";
      description = "Who takes an approved request up: `hc`, `claude-print`, or a command that gets `<folder> <message>`.";
    };
    model = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "opus";
      description = "Model for the agent session that takes approved requests up (claude --model); null keeps claude's default.";
    };
    language = lib.mkOption {
      type = lib.types.enum [
        "en"
        "nl"
      ];
      default = "en";
      description = "Language of the dialog and the hand-off message.";
    };
    secrets = {
      enable = lib.mkEnableOption "Touch ID gated /secrets broker endpoints";
      backend = lib.mkOption {
        type = lib.types.str;
        default = "keychain";
        description = "Secret backend: `keychain` (macOS Keychain via Touch ID helper), `1password`, or an executable path.";
      };
      service = lib.mkOption {
        type = lib.types.str;
        default = "agent-inbox";
        description = "Keychain service name (for `keychain`) or 1Password vault name (for `1password`).";
      };
      signIdentity = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "Developer ID Application: Your Name (TEAMID)";
        description = "macOS codesign identity for the Touch ID/Keychain helper so Keychain ACLs bind only to this binary across rebuilds.";
      };
      signIdentifier = lib.mkOption {
        type = lib.types.str;
        default = "nl.mthq.agent-inbox";
        description = "Bundle identifier embedded when signing the helper.";
      };
      envFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/Users/me/.config/agent-inbox/1password.env";
        description = "Optional KEY=VALUE file loaded ONLY into external secret backend subprocesses (never exposed to /requests sessions).";
      };
    };
    files.enable = lib.mkEnableOption ''
      /files: an agent asks you to sign or edit a file (PDF, .txt, .md). You approve opening it in
      the dialog; it opens next to a panel and goes back only when you send it with Touch ID.
      Also installs `agent-inbox-sign` for agents on this Mac
    '';
    path = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "${home}/.local/bin"
        "${home}/.nix-profile/bin"
        "/etc/profiles/per-user/${config.home.username}/bin"
        "/run/current-system/sw/bin"
        "/opt/homebrew/bin"
        "/usr/local/bin"
        "/usr/bin"
        "/bin"
      ];
      description = "PATH for the agent: where tailscale, swiftc (Xcode), codesign, hc and claude are found.";
    };
    tunnels = lib.mkOption {
      default = { };
      description = "Machines off the tailnet: a reverse ssh tunnel from this Mac makes their 127.0.0.1:<remotePort> reach agent-inbox.";
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            ssh = lib.mkOption {
              type = lib.types.str;
              example = "me@build.example.com";
              description = "ssh destination; needs a key that works without a prompt.";
            };
            label = lib.mkOption {
              type = lib.types.str;
              description = "How the dialog names the machine.";
            };
            localPort = lib.mkOption {
              type = lib.types.port;
              description = "Loopback port on this Mac for this machine's listener; unique per tunnel.";
            };
            remotePort = lib.mkOption {
              type = lib.types.port;
              default = 8740;
            };
          };
        }
      );
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      let
        tunnelList = lib.attrValues cfg.tunnels;
        localPorts = map (t: t.localPort) tunnelList ++ lib.optional cfg.local cfg.port;
        labels = map (t: t.label) tunnelList ++ lib.optional cfg.local localLabel;
      in
      [
        {
          assertion = pkgs.stdenv.hostPlatform.isDarwin;
          message = "agent-inbox needs macOS (Touch ID).";
        }
        {
          assertion = lib.length localPorts == lib.length (lib.unique localPorts);
          message = "services.agent-inbox: duplicate localPort across tunnels / local listener.";
        }
        {
          assertion = lib.length labels == lib.length (lib.unique labels);
          message = "services.agent-inbox: duplicate label across tunnels / local listener.";
        }
        {
          assertion =
            !(cfg.secrets.enable && cfg.secrets.backend == "keychain" && cfg.secrets.signIdentity == null);
          message = "services.agent-inbox.secrets.backend = \"keychain\" requires secrets.signIdentity (an Apple Developer ID or local Code Signing cert in Keychain Access) so rebuilds do not strand existing Keychain ACLs.";
        }
      ];

    home.packages = lib.optional cfg.secrets.enable secretCli ++ lib.optional cfg.files.enable signCli;

    launchd.agents = {
      agent-inbox = {
        enable = true;
        # Launched by name instead of through a nix wrapper shell, so macOS shows "agent-inbox"
        # and not "sh". Before /nix/store is mounted it fails once and KeepAlive retries.
        waitForNixStore = false;
        config = {
          ProgramArguments = [
            "${pkgs.python3}/bin/python3"
            "-I"
            "-u"
            "${src}/agent-inbox.py"
            "--port"
            (toString cfg.port)
            "--inbox"
            cfg.inbox
            "--deliver"
            cfg.deliver
            "--language"
            cfg.language
          ]
          ++ lib.optionals (cfg.model != null) [
            "--model"
            cfg.model
          ]
          ++ lib.optional (!cfg.tailnet) "--no-tailnet"
          ++ lib.optional cfg.files.enable "--files"
          ++ lib.optionals cfg.local [
            "--listen"
            "127.0.0.1:${toString cfg.port}=${localLabel}"
          ]
          ++ lib.optionals cfg.secrets.enable (
            [
              "--secret-backend"
              cfg.secrets.backend
              "--secret-service"
              cfg.secrets.service
              "--sign-identifier"
              cfg.secrets.signIdentifier
            ]
            ++ lib.optionals (cfg.secrets.signIdentity != null) [
              "--sign-identity"
              cfg.secrets.signIdentity
            ]
            ++ lib.optionals (cfg.secrets.envFile != null) [
              "--secret-env-file"
              cfg.secrets.envFile
            ]
          )
          ++ lib.concatLists (
            lib.mapAttrsToList (_: tunnel: [
              "--listen"
              "127.0.0.1:${toString tunnel.localPort}=${tunnel.label}"
            ]) cfg.tunnels
          );
          EnvironmentVariables.PATH = lib.concatStringsSep ":" cfg.path;
          RunAtLoad = true;
          KeepAlive = true;
          ProcessType = "Interactive";
          StandardOutPath = "${home}/Library/Logs/agent-inbox.log";
          StandardErrorPath = "${home}/Library/Logs/agent-inbox.log";
        };
      };
    }
    // lib.mapAttrs' (
      name: tunnel:
      lib.nameValuePair "agent-inbox-tunnel-${name}" {
        enable = true;
        waitForNixStore = false;
        config = {
          ProgramArguments = [
            "/usr/bin/ssh"
            "-N"
            "-o"
            "BatchMode=yes"
            "-o"
            "ExitOnForwardFailure=yes"
            "-o"
            "ServerAliveInterval=30"
            "-o"
            "ServerAliveCountMax=3"
            "-R"
            "127.0.0.1:${toString tunnel.remotePort}:127.0.0.1:${toString tunnel.localPort}"
            tunnel.ssh
          ];
          RunAtLoad = true;
          KeepAlive = true;
          # A dropped connection (sleep, network change) is retried every 30 s.
          ThrottleInterval = 30;
          StandardOutPath = "${home}/Library/Logs/agent-inbox.log";
          StandardErrorPath = "${home}/Library/Logs/agent-inbox.log";
        };
      }
    ) cfg.tunnels;
  };
}
