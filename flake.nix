{
  description = "computer-use-mini (mini-mcpd) — single-binary Rust MCP server for remote shell, filesystem, PTY, desktop, and signed-in Chrome automation";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs supportedSystems (system:
          f {
            inherit system;
            pkgs = import nixpkgs { inherit system; };
          });
      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
    in
    {
      packages = forAllSystems ({ pkgs, ... }:
        let
          mini-mcpd = pkgs.rustPlatform.buildRustPackage {
            pname = cargoToml.package.name;
            version = cargoToml.package.version;
            src = ./.;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            # Unit tests run cleanly inside the Nix build sandbox; live daemon E2E
            # tests require a running host service and are exercised separately.
            doCheck = true;

            postInstall = pkgs.lib.optionalString pkgs.stdenv.isLinux ''
              install -Dm644 systemd/mini-mcpd.service \
                $out/lib/systemd/user/mini-mcpd.service
              substituteInPlace $out/lib/systemd/user/mini-mcpd.service \
                --replace-quiet "%h/.local/bin/mini-mcpd" "$out/bin/mini-mcpd"
            '';

            meta = with pkgs.lib; {
              description = cargoToml.package.description;
              homepage = cargoToml.package.homepage;
              license = with licenses; [ mit asl20 ];
              mainProgram = "mini-mcpd";
              platforms = platforms.unix;
            };
          };
        in
        {
          inherit mini-mcpd;
          default = mini-mcpd;
        });

      apps = forAllSystems ({ system, ... }: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/mini-mcpd";
        };
      });

      devShells = forAllSystems ({ pkgs, ... }: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            rustc
            cargo
            rustfmt
            clippy
            python3
            nodejs_22
          ];
        };
      });

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.computer-use-mini;
        in
        {
          options.services.computer-use-mini = {
            enable = lib.mkEnableOption "computer-use-mini (mini-mcpd) user daemon";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              description = "The mini-mcpd package to run.";
            };
            host = lib.mkOption {
              type = lib.types.str;
              default = "127.0.0.1";
              description = "Bind address for mini-mcpd.";
            };
            port = lib.mkOption {
              type = lib.types.port;
              default = 8790;
              description = "Listening port for mini-mcpd.";
            };
          };

          config = lib.mkIf cfg.enable {
            systemd.user.services.mini-mcpd = {
              description = "computer-use-mini (mini-mcpd) remote MCP daemon";
              after = [ "network-online.target" ];
              wantedBy = [ "default.target" ];
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/mini-mcpd";
                Restart = "always";
                RestartSec = 2;
                Environment = [
                  "MINI_MCP_HOST=${cfg.host}"
                  "MINI_MCP_PORT=${toString cfg.port}"
                  "RUST_LOG=mini_mcpd=info"
                ];
              };
            };
          };
        };
    };
}
