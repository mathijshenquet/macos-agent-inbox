# Cross-platform Home Manager module: installs the `agent-inbox-secret` and `agent-inbox-sign` CLIs
# on Linux or macOS hosts that ask a Mac running `services.agent-inbox` for secrets or signatures.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.agent-inbox-secret;
  serverProvidesCli =
    (config.services.agent-inbox.enable or false)
    && (config.services.agent-inbox.secrets.enable or false);
  serverProvidesSign =
    (config.services.agent-inbox.enable or false)
    && (config.services.agent-inbox.files.enable or false);
  # agent-inbox-sign imports agent-inbox-secret.py from its own directory.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./agent-inbox-secret.py
      ./agent-inbox-sign.py
    ];
  };
  cli =
    name:
    pkgs.writeShellScriptBin name ''
      ${lib.optionalString (cfg.url != null) ''
        if [ -z "''${AGENT_INBOX_URL:-}" ]; then
          export AGENT_INBOX_URL=${lib.escapeShellArg cfg.url}
        fi
      ''}
      exec ${pkgs.python3}/bin/python3 -I ${src}/${name}.py "$@"
    '';
in
{
  options.programs.agent-inbox-secret = {
    enable = lib.mkEnableOption "the agent-inbox client CLIs: agent-inbox-secret and agent-inbox-sign";
    url = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "http://my-mac:8740";
      description = "Default AGENT_INBOX_URL (comma-separated candidates are tried in order).";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages =
      lib.optional (!serverProvidesCli) (cli "agent-inbox-secret")
      ++ lib.optional (!serverProvidesSign) (cli "agent-inbox-sign");
  };
}
