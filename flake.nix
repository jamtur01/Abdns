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
    packages = eachSystem (system: {
      default = nixpkgs.legacyPackages.${system}.callPackage ./nix/package.nix {};
    });
    checks = eachSystem (system: {package = self.packages.${system}.default;});
    darwinModules.default = import ./nix/darwin.nix;
  };
}
