{
  abdns,
  darwin,
  darwinMinVersionHook,
  lib,
  stdenv,
  swift,
}:
stdenv.mkDerivation {
  pname = "abdns-menu";
  inherit (abdns) version;

  src = lib.fileset.toSource {
    root = ../macos;
    fileset = ../macos/AbdnsMenu;
  };

  nativeBuildInputs = [swift darwin.sigtool];
  buildInputs = [(darwinMinVersionHook "13.0")];
  strictDeps = true;

  buildPhase = ''
    runHook preBuild
    # Swift annotates the native Darwin target with its macOS deployment version.
    export NIX_CC_WRAPPER_SUPPRESS_TARGET_WARNING=1
    swiftc -O -parse-as-library -module-name AbdnsMenu \
      -o AbdnsMenuBin AbdnsMenu/Application.swift AbdnsMenu/StatusSnapshot.swift
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    app="$out/Applications/AbdnsMenu.app/Contents"
    install -Dm755 AbdnsMenuBin "$app/MacOS/AbdnsMenu"
    install -Dm755 ${abdns}/bin/abdns "$app/MacOS/abdns"
    substitute AbdnsMenu/Info.plist "$app/Info.plist" \
      --replace-fail '<string>13.0</string>' "<string>$MACOSX_DEPLOYMENT_TARGET</string>"
    install -Dm644 AbdnsMenu/AppIcon.icns "$app/Resources/AppIcon.icns"
    install -Dm644 AbdnsMenu/fr.lproj/Localizable.strings \
      "$app/Resources/fr.lproj/Localizable.strings"
    runHook postInstall
  '';

  postFixup = ''
    for executable in "$out/Applications/AbdnsMenu.app/Contents/MacOS/"*; do
      codesign --force --sign - "$executable"
    done
  '';

  meta = {
    description = "macOS menu bar status for the Abdns DNS relay";
    license = lib.licenses.agpl3Only;
    platforms = lib.platforms.darwin;
  };
}
