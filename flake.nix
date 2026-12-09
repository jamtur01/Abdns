{
  description = "abdns — encrypted DNS for your computer: your own DoH resolver first, private fallbacks, network DNS only for captive portals";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    # Nixpkgs 26.11 no longer supports x86_64-darwin.
    systems = ["aarch64-darwin" "aarch64-linux" "x86_64-linux"];
    eachSystem = nixpkgs.lib.genAttrs systems;
  in {
    packages = eachSystem (system: let
      pkgs = nixpkgs.legacyPackages.${system};
      abdns = pkgs.callPackage ./nix/package.nix {};
    in
      {default = abdns;}
      // nixpkgs.lib.optionalAttrs (system == "aarch64-darwin") {
        menu = pkgs.callPackage ./nix/menu.nix {inherit abdns;};
      });
    checks = eachSystem (system:
      {package = self.packages.${system}.default;}
      // nixpkgs.lib.optionalAttrs (system == "aarch64-darwin") {
        inherit (self.packages.${system}) menu;
      });
    darwinModules.default = import ./nix/darwin.nix;
  };
}
