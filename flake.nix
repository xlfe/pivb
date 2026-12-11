{
  description = "pivb — networkless YubiKey PIV Workload Identity Federation signer for Google Cloud";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          version = "0.5.1";
          source = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let base = builtins.baseNameOf path;
              in !builtins.elem base [ ".git" ".direnv" "result" ];
          };
          pivbCore = pkgs.buildGoModule {
            pname = "pivb";
            inherit version;
            src = source;
            # Dependencies are checked in so sandboxed builds never need a Go proxy.
            vendorHash = null;
            subPackages = [ "cmd/pivb" ];
            nativeBuildInputs = [ pkgs.pkg-config pkgs.makeWrapper ];
            buildInputs = [ pkgs.pcsclite ];
            ldflags = [
              "-s"
              "-w"
              "-X github.com/xlfe/pivb/internal/version.Value=${version}"
            ];
            checkPhase = ''
              runHook preCheck
              go test ./...
              runHook postCheck
            '';
            postInstall = ''
              install -Dm644 systemd/pivb.service "$out/lib/systemd/user/pivb.service"
              substituteInPlace "$out/lib/systemd/user/pivb.service" \
                --replace-fail '@pivb@' "$out/bin/pivb"
              # Prefer the user's matching GnuPG from the inherited PATH, but
              # retain a fallback for the systemd user service. Include busctl for
              # dismissing touch notifications after successful signing.
              wrapProgram "$out/bin/pivb" \
                --suffix PATH : ${pkgs.lib.makeBinPath [ pkgs.gnupg pkgs.systemd ]}
            '';
          };
          buildAgentHelper = name: pkgs.buildGoModule {
            pname = name;
            inherit version;
            src = source;
            vendorHash = null;
            subPackages = [ "cmd/${name}" ];
            env.CGO_ENABLED = "0";
            doCheck = false; # The main derivation runs the complete module suite.
            nativeBuildInputs = [ pkgs.binutils ];
            preBuild = ''
              if ! pivb_helper_deps="$(go list -deps ./cmd/${name})"; then
                echo "failed to inspect ${name} dependencies" >&2
                exit 1
              fi
              if printf '%s\n' "$pivb_helper_deps" \
                | grep -Eq '/internal/(awsroles|config|core|pivsigner|wifapi)$'; then
                echo "${name} acquired a forbidden host dependency" >&2
                exit 1
              fi
            '';
            ldflags = [
              "-s"
              "-w"
            ];
            postInstall = ''
              if readelf -l "$out/bin/${name}" | grep -q 'INTERP'; then
                echo "${name} must be a fully static executable" >&2
                exit 1
              fi
            '';
          };
          agentHelper = buildAgentHelper "pivb-agent-subject-token";
          awsHelper = buildAgentHelper "pivb-agent-aws-credentials";
          pivb = pkgs.symlinkJoin {
            name = "pivb-${version}";
            paths = [ pivbCore agentHelper awsHelper ];
            meta = {
              description = "Touch-gated networkless YubiKey PIV WIF signer for Google Cloud";
              mainProgram = "pivb";
              platforms = pkgs.lib.platforms.linux;
            };
          };
        in {
          default = pivb;
          inherit pivb;
          pivb-agent-subject-token = agentHelper;
          pivb-agent-aws-credentials = awsHelper;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.pivb}/bin/pivb";
        };
      });

      devShells = forAllSystems (system:
        let pkgs = import nixpkgs { inherit system; };
        in {
          default = pkgs.mkShell {
            packages = [ pkgs.go pkgs.pkg-config pkgs.pcsclite pkgs.shellcheck ];
            shellHook = ''
              # Keep fixture Unix sockets below Linux's 108-byte path limit.
              export TMPDIR=/tmp
            '';
          };
        });
    };
}
