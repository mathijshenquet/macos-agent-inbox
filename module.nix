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
      ./approve.swift
      ./copy.json
      ./icon.svg
      ./deliver
    ];
  };
in
{
  options.services.agent-inbox = {
    enable = lib.mkEnableOption "agent-inbox, Touch ID approval for requests from coding agents";
    port = lib.mkOption {
      type = lib.types.port;
      default = 8740;
      description = "Port on the tailnet address.";
    };
    tailnet = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Listen on this Mac's tailnet address, naming senders with `tailscale whois`.";
    };
    inbox = lib.mkOption {
      type = lib.types.str;
      default = "${home}/inbox";
      description = "Git repo that records every request and decision; the agent session works here.";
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
      description = "PATH for the agent: where git, tailscale, swiftc (Xcode), hc and claude are found.";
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
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.isDarwin;
        message = "agent-inbox needs macOS (Touch ID).";
      }
    ];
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
