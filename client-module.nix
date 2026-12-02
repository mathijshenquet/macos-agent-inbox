# Cross-platform Home Manager module: installs the `agent-inbox-secret` CLI on Linux or macOS
# hosts that request Touch-ID-approved secrets from a Mac running `services.agent-inbox`.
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
  clientCli = pkgs.writeShellScriptBin "agent-inbox-secret" ''
    ${lib.optionalString (cfg.url != null) ''
      if [ -z "''${AGENT_INBOX_URL:-}" ]; then
        export AGENT_INBOX_URL=${lib.escapeShellArg cfg.url}
      fi
    ''}
    exec ${pkgs.python3}/bin/python3 -I ${./agent-inbox-secret.py} "$@"
  '';
in
{
  options.programs.agent-inbox-secret = {
    enable = lib.mkEnableOption "agent-inbox-secret client CLI";
    url = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "http://my-mac:8740";
      description = "Default AGENT_INBOX_URL (comma-separated candidates are tried in order).";
    };
  };

  config = lib.mkIf (cfg.enable && !serverProvidesCli) {
    home.packages = [ clientCli ];
  };
}
