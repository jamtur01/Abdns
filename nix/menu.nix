{
  abdns,
  darwinMinVersionHook,
  lib,
  rcodesign,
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

  nativeBuildInputs = [swift rcodesign];
  buildInputs = [(darwinMinVersionHook "13.0")];
  strictDeps = true;

  buildPhase = ''
    runHook preBuild
    # The target below still uses the native architecture and only changes the macOS version.
    export NIX_CC_WRAPPER_SUPPRESS_TARGET_WARNING=1
    swiftc -O -parse-as-library -module-name AbdnsMenu \
      -target "${stdenv.hostPlatform.darwinArch}-apple-macosx$MACOSX_DEPLOYMENT_TARGET" \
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
    rcodesign sign "$out/Applications/AbdnsMenu.app"
  '';

  meta = {
    description = "macOS menu bar controls and status for the Abdns DNS relay";
    license = lib.licenses.agpl3Only;
    platforms = lib.platforms.darwin;
  };
}
