#!/bin/sh
# Builds dist/secugen-agent.exe for the Windows tills: one file with the HMAC secret and the
# FDx SDK Pro runtime DLLs embedded. Settings come from the environment or .env.build:
#   SECUGEN_AGENT_HMAC  same value as bizwiz .env
#   SECUGEN_SDK_DIR     the SDK's bin/x64 folder
#   SECUGEN_AGENT_ORIGINS  optional, comma-separated bizwiz origins a double-click install allows
#   SECUGEN_DRIVER_MSI     optional, SecuGen x64 driver MSI (sgdrvsetupu20x64.msi); run silently by install
#   SECUGEN_DRIVER_DIR     optional, instead: SecuGen USB driver folder (with its .inf); added with pnputil
#   VC_REDIST_EXE          optional, Microsoft vc_redist.x64.exe; run silently if the runtime is missing
#   GO                  go binary (default: go on PATH)
set -eu
cd "$(dirname "$0")"
[ -f .env.build ] && . ./.env.build
: "${SECUGEN_AGENT_HMAC:?set SECUGEN_AGENT_HMAC (same value as bizwiz .env)}"
: "${SECUGEN_SDK_DIR:?set SECUGEN_SDK_DIR to the FDx SDK Pro bin/x64 folder}"
GO="${GO:-go}"
VERSION="${VERSION:-$(date +%Y.%m.%d)}"

# Bluetooth-reader modules (sgfdusdax64.dll, sgbledev.dll) are not needed for the Hamster IV.
rm -rf sdk && mkdir sdk
for dll in sgfplib.dll sgfpamx.dll sgwsqlib.dll; do
  cp "$SECUGEN_SDK_DIR/$dll" sdk/
done

# Optional prerequisites the exe installs before starting the agent (see prereqs_windows.go).
rm -rf bundle && mkdir bundle
echo "Prerequisites bundled into secugen-agent.exe by build.sh." > bundle/README.txt
if [ -n "${SECUGEN_DRIVER_MSI:-}" ]; then
  cp "$SECUGEN_DRIVER_MSI" bundle/secugen-driver.msi
fi
if [ -n "${SECUGEN_DRIVER_DIR:-}" ]; then
  find "$SECUGEN_DRIVER_DIR" -iname '*.inf' | grep -q . \
    || { echo "SECUGEN_DRIVER_DIR has no .inf file: $SECUGEN_DRIVER_DIR" >&2; exit 1; }
  cp -r "$SECUGEN_DRIVER_DIR" bundle/driver
fi
if [ -n "${VC_REDIST_EXE:-}" ]; then
  cp "$VC_REDIST_EXE" bundle/vc_redist.x64.exe
fi

"$GO" mod tidy
"$GO" vet ./...
"$GO" test ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$GO" vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$GO" build -trimpath \
  -ldflags "-s -w -X main.agentHMAC=$SECUGEN_AGENT_HMAC -X main.version=$VERSION -X main.defaultOrigins=${SECUGEN_AGENT_ORIGINS:-}" \
  -o dist/secugen-agent.exe .
echo "built dist/secugen-agent.exe ($VERSION) with $(ls sdk | tr '\n' ' ')"
[ -f bundle/secugen-driver.msi ] && echo "  + SecuGen driver MSI"
[ -d bundle/driver ] && echo "  + SecuGen driver: $(find bundle/driver -iname '*.inf' -exec basename {} \; | tr '\n' ' ')"
[ -f bundle/vc_redist.x64.exe ] && echo "  + Visual C++ Redistributable"
true
