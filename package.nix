{ lib, rustPlatform, makeWrapper, systemd, sqlite }:

rustPlatform.buildRustPackage {
  pname = "unlisted";
  version = (lib.importTOML ./Cargo.toml).package.version;

  # Only the files the build needs, so target/ never lands in the store. brokers.toml is
  # compiled in with include_str!.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src ./brokers.toml ];
  };
  cargoLock = {
    lockFile = ./Cargo.lock;
    # Git dependencies; bump a hash when Cargo.lock moves to a new commit of that crate.
    outputHashes = {
      "flowmap-0.1.0" = "sha256-yGT37NCrU6w8lsOa79oFD5aTc/X92H/zaTU7/4xWrBA=";
      "palette-0.1.0" = "sha256-uO1kj/tAoDPqA3o95oNSUGsrIewidubhwvMMPlNp0Ng=";
      "tend-0.1.0" = "sha256-csLr0MCCUuLSQC4EVTEDv6xUombjSpMS5rKU7sJFxgU=";
    };
  };

  # The TUI's `r` key runs `systemctl --user start unlisted-scan.service`.
  postInstall = ''
    wrapProgram $out/bin/unlisted --suffix PATH : ${lib.makeBinPath [ systemd ]}
  '';
  nativeBuildInputs = [ makeWrapper ];
  # libsqlite3-sys links the system library under Nix even with `bundled`; give it one.
  buildInputs = [ sqlite ];

  meta = {
    description = "Finds where your personal information is listed online, asks the sites to remove it, and tracks the results in a TUI";
    mainProgram = "unlisted";
    platforms = lib.platforms.linux;
  };
}
