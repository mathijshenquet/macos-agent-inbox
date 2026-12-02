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
  clientCli = pkgs.writeShellScriptBin "agent-inbox-secret" ''
    ${lib.optionalString (cfg.url != null) ''
      export AGENT_INBOX_URL="''${AGENT_INBOX_URL:-${cfg.url}}"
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

  config = lib.mkIf (cfg.enable && !(config.services.agent-inbox.secrets.enable or false)) {
    home.packages = [ clientCli ];
  };
}
