{
  description = "Touch ID approval on your Mac for requests from coding agents";

  outputs = _: {
    homeManagerModules = {
      default = ./module.nix;
      client = ./client-module.nix;
    };
  };
}
