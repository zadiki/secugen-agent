# secugen-agent

The fingerprint capture agent for the Windows tills. It serves SecuGen's WebAPI
`SGIFPCapture` call at `https://localhost:8443`, SgiBioSrv's own address, and reads the Hamster IV directly
through the FDx SDK Pro (`sgfplib.dll`). SecuGen's licensed WebAPI service (SgiBioSrv)
is not needed. Each successful capture that carries a `Challenge` is signed:

    Hmac = hex(HMAC-SHA256(SECUGEN_AGENT_HMAC, Challenge + ":" + BMPBase64))

This is the value `FingerprintChallengeService::verifyAgentHmac` checks in bizwiz. The
response keeps SgiBioSrv's shape (`ErrorCode`, `BMPBase64`, `ImageWidth`, `ImageHeight`,
`ImageDPI`, `ImageQuality`, `NFIQ`, `SerialNumber`), so the POS and enrollment pages work
unchanged. `ErrorCode` 54 means no finger was placed before the timeout. The page's
`Timeout=1` probe relies on that code.

`BMPBase64` is an 8-bit grayscale BMP, the same layout SgiBioSrv returns. fp-matcher
therefore treats new scans the same as existing enrollments.

## Build (Linux)

    ./build.sh   # -> dist/secugen-agent.exe

`build.sh` reads `.env.build` (git-ignored), which sets `SECUGEN_AGENT_HMAC` (the same value as
bizwiz `.env`) and `SECUGEN_SDK_DIR` (the FDx SDK Pro v4.21 `bin/x64` folder). The exe is a
single file containing the secret and the SDK runtime DLLs (`sgfplib.dll`, `sgfpamx.dll`,
`sgwsqlib.dll`). On start it writes those DLLs beside itself and loads them from there.
Treat the exe like the secret, and don't commit `dist/`, `sdk/` or `.env.build`.

## Install on a till

The exe installs its own prerequisites when they were bundled at build time:

- **SecuGen USB device driver** for the Hamster IV. It installs the kernel driver and
  `sgfdu04x64.dll`, which the SDK loads for this reader. Set `SECUGEN_DRIVER_MSI` in `.env.build`
  to SecuGen's x64 driver MSI: `sgdrvsetupu20x64.msi`, the x64 package inside
  `SgDrvSetupUniversal.exe` (WinDrivers v3003). Get it out with `cabextract SgDrvSetupUniversal.exe`;
  it is the payload named `a0`. Install runs it with `msiexec /qn` and logs to
  `C:\ProgramData\RetailPayFingerprintAgent\driver-install.log`.
  Alternatively set `SECUGEN_DRIVER_DIR` to a driver folder with its `.inf`, which install adds with
  `pnputil` (from a PC that has the driver: `pnputil /enum-drivers`, then
  `pnputil /export-driver oemNN.inf C:\sgdriver`).
- **Microsoft Visual C++ 2015-2022 Redistributable (x64)** (`VC_REDIST_EXE`: Microsoft's
  `vc_redist.x64.exe`, from https://aka.ms/vs/17/release/vc_redist.x64.exe). Install runs it
  silently only if `vcruntime140.dll` is missing.

If either isn't bundled, install it on the till by hand first. `install` warns if the VC++
runtime is missing.

Then:

1. Double-click `secugen-agent.exe` and click **Yes** on the Windows admin prompt (or
   right-click it and choose **Run as administrator**). A window shows the result; press
   Enter to close it. The double-click install uses the `-origins` built in from
   `SECUGEN_AGENT_ORIGINS` in `.env.build` (any origin if unset).

   To use other flags, run `secugen-agent.exe install -origins https://<your-bizwiz-host>`
   from an Administrator command prompt instead.

   Either way, install stops SecuGen's WebAPI service (SgiBioSrv) and sets it to Disabled,
   because it holds the reader and port 8443. The agent keeps it that way: whenever its service
   starts, and every 5 minutes, it stops and disables SgiBioSrv again if anything turned it back on.
   SgiBioSrv is left installed for rollback (uninstall the agent first). Install then
   checks that port 8443 is free, copies the exe to `C:\Program Files\RetailPay Fingerprint Agent\` and
   unpacks the SDK DLLs there. It creates a per-till localhost certificate and trusts it in the
   Windows root store, then registers and starts the auto-start service `RetailPayFingerprintAgent`.
2. Restart Chrome/Edge and open https://localhost:8443/healthz. It should show `"mode":"native"`.
   Then check https://localhost:8443/SGIFPCapture?Timeout=5000 with a finger on the reader.

The service starts automatically at boot. Windows restarts it after any failure, including
the agent stopping itself because it couldn't start: after 5 s, 30 s, then every minute.
Install waits until the service reports Running and fails with the log path if it doesn't.
The reader is opened on the first scan and reopened after errors, so it can be plugged in late.

To upgrade, double-click the new exe (or run `install` again). To remove, run `secugen-agent.exe uninstall`.
Logs go to `C:\ProgramData\RetailPayFingerprintAgent\agent.log`. They contain no images,
challenges or signatures.

To keep using SgiBioSrv instead, install with `-upstream https://localhost:8443`. The agent
then signs SgiBioSrv's captures and doesn't load the SDK. It leaves SgiBioSrv running and listens
on 8444, so bizwiz's `POS_FINGERPRINT_AGENT_URL` must be `https://localhost:8444` for those tills.

## bizwiz settings

- `POS_FINGERPRINT_AGENT_URL`: leave it unset, or set it to `https://localhost:8443` (the default)
- `POS_FINGERPRINT_REQUIRE_AGENT_HMAC` = on
- `.env`: `SECUGEN_AGENT_HMAC` = the same value the exe was built with

Flags: `-listen` (default `127.0.0.1:8443,[::1]:8443`; with `-upstream`, `127.0.0.1:8444,[::1]:8444`), `-origins`, `-upstream`.

`-origins` takes exact origins and wildcards: `https://*.bizwizhosting.com` allows any subdomain
of bizwizhosting.com at any depth, over https on the default port. It doesn't match the bare
domain itself or look-alike domains such as `evilbizwizhosting.com`. The tills are built with
`SECUGEN_AGENT_ORIGINS="https://*.bizwizhosting.com,https://bizwizhosting.com"`.
