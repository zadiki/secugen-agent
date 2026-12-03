# Installing the RetailPay Fingerprint Agent on a till

This guide sets up fingerprint authorization on a Windows till with a SecuGen
Hamster IV reader. The agent replaces SecuGen's licensed WebAPI service (SgiBioSrv), and it
runs at the same address, `https://localhost:8443`. It reads the scanner directly and signs
each scan, so the POS can confirm the scan is fresh.

One exe does the whole install: the SecuGen USB driver, the Microsoft Visual C++ runtime (if
missing), and the agent itself. Allow about 5 minutes per till.

---

## What you need

| Item | Notes |
|---|---|
| `secugen-agent.exe` | From whoever builds the agent (`dist/secugen-agent.exe`). It contains the agent secret. Copy it by USB stick or a private share, **never** by email or a public link, and delete loose copies afterwards. |
| Windows 10/11, 64-bit | Check with **Settings → System → About → System type**. |
| An administrator account on the till | Windows asks for it during the install. |

The bizwiz addresses the agent accepts (any `https://*.bizwizhosting.com` site) are built into
the exe.

---

## Step 1: Install

1. Plug the Hamster IV into the till.
2. Copy `secugen-agent.exe` to the till, for example to the Desktop.
3. **Double-click** it and click **Yes** when Windows asks to allow changes. (Or right-click it
   and choose **Run as administrator**.)
4. A window shows the progress:

   ```
   Installing RetailPay Fingerprint Agent <version>...
   Stopped and disabled SecuGen WebAPI (SgiBioSrv); the agent keeps it disabled.   (only if it was on)
   Installing SecuGen USB device driver...
   Installed RetailPay Fingerprint Agent <version>
     listening on [127.0.0.1:8443 [::1]:8443]
     capturing from fingerprint reader via sgfplib.dll
     logs: C:\ProgramData\RetailPayFingerprintAgent\agent.log

   Done. Restart Chrome/Edge, then open https://localhost:8443/healthz
   ```

   Press Enter to close it.
   - If it says **restart Windows before using the reader**, restart the till now.
   - Any line starting with `WARNING:` names what to fix. See *Troubleshooting*.
5. Delete the copied `secugen-agent.exe`. The installed copy now lives in
   `C:\Program Files\RetailPay Fingerprint Agent\`.

The installer has:
- installed the SecuGen USB driver and, if it was missing, the Visual C++ runtime
- stopped SecuGen's WebAPI service (SgiBioSrv) and set it to **Disabled**, if it was on the
  till. It stays disabled for good: whenever the agent starts, and every 5 minutes, it
  stops and disables SgiBioSrv again if a SecuGen update or someone in `services.msc` turned
  it back on (`agent.log` notes each time). It is left installed so you can roll back.
- registered the Windows service **RetailPay Fingerprint Agent**, which starts automatically
  at boot, even before anyone signs in. If it crashes or fails to start, Windows restarts it
  after 5 seconds, then 30 seconds, then every minute. The reader can be plugged in or
  replugged at any time: the agent reconnects on the next scan.
- created a certificate for `localhost` on this till and trusted it, so the browser accepts
  `https://localhost:8443`

## Step 2: Check it works

1. **Close every Chrome/Edge window** and open the browser again, so it picks up the new
   certificate.
2. Go to `https://localhost:8443/healthz`. You should see something like:

   ```json
   {"mode":"native","ok":true,"version":"2026.12.03"}
   ```

   There should be no certificate warning. If you get one, see *Troubleshooting*.
3. Go to `https://localhost:8443/SGIFPCapture?Timeout=8000`, then place a finger on the reader
   within 8 seconds. You should get a long response that starts with `{"BMPBase64":"Qk...`
   and contains `"ErrorCode":0`.
   - `"ErrorCode":54` means no finger was detected in time. Try again.
4. In bizwiz, open a POS sale and trigger an action that needs chief cashier authorization.
   The authorization window should offer **Scan fingerprint**. Scan an enrolled chief cashier
   finger. It should report **Fingerprint verified!**

> The first time bizwiz calls the agent, Chrome/Edge may ask to let the site
> **access devices on your local network**. Click **Allow**.

---

## One-time bizwiz settings (per bizwiz site, not per till)

| Setting | Value |
|---|---|
| `POS_FINGERPRINT_AGENT_URL` | leave unset, or `https://localhost:8443` |
| `POS_FINGERPRINT_REQUIRE_AGENT_HMAC` | on (the default) |
| `SECUGEN_AGENT_HMAC` in bizwiz `.env` | the same secret the exe was built with |

With `POS_FINGERPRINT_REQUIRE_AGENT_HMAC` on, tills still running SgiBioSrv without the agent
can't authorize by fingerprint and fall back to OTP.

---

## Troubleshooting

**Logs:** `C:\ProgramData\RetailPayFingerprintAgent\agent.log` for the agent and
`driver-install.log` in the same folder for the SecuGen driver. They never contain fingerprint
images or secrets, so you can safely send them to support.

**Service status** (Administrator command prompt):

```bat
sc query RetailPayFingerprintAgent
sc stop RetailPayFingerprintAgent
sc start RetailPayFingerprintAgent
```

| Symptom | Likely cause / fix |
|---|---|
| `INSTALL FAILED: can't listen on 127.0.0.1:8443` | Another program uses port 8443. Find it with `netstat -ano \| findstr :8443`, then look up the PID in Task Manager. Stop it and double-click the exe again. |
| `WARNING: disable SgiBioSrv: ...` | In `services.msc`, set **SgiBioSrv** to **Disabled**, click **Stop**, then double-click the exe again. |
| `agent.log`: *SgiBioSrv was enabled or running again; stopped and disabled it* | Something turned SecuGen's WebAPI back on, usually a SecuGen update. The agent has already switched it off again. No action needed. |
| `WARNING: SecuGen driver setup failed` | Read `driver-install.log`. Restart Windows and double-click the exe again. |
| `WARNING: install the Microsoft Visual C++ 2015-2022 Redistributable` | Install `vc_redist.x64.exe` from Microsoft, then double-click the exe again. |
| `INSTALL FAILED: the service stopped right after starting` | Read `agent.log` for the reason. Windows keeps retrying every minute, so the agent starts once the cause is fixed. |
| `https://localhost:8443/healthz` doesn't load | The service isn't running. Run `sc start RetailPayFingerprintAgent` and read `agent.log`. It only stays stopped if someone stopped it by hand. |
| Certificate warning on `https://localhost:8443` | Close **all** browser windows and reopen. If it persists, double-click the exe again. Firefox doesn't use the Windows certificate store by default: use Chrome/Edge, or enable `security.enterprise_roots.enabled` in `about:config`. |
| `{"ErrorCode":9000,"ErrorDescription":"Origin not allowed: ..."}` | The page isn't on a `https://*.bizwizhosting.com` address. Use the bizwiz site's normal address. |
| POS says *Scanner not connected. Use OTP instead.* | The agent isn't reachable, or the bizwiz site has `POS_FINGERPRINT_AGENT_URL` set to something other than `https://localhost:8443`. Check `/healthz` on that till. |
| `agent.log`: *load sgfplib.dll: install the Microsoft Visual C++ ...* | Install `vc_redist.x64.exe`, then run `sc start RetailPayFingerprintAgent`. |
| POS says *Capture failed (error code 55)* | Reader not found. Check the USB cable and Device Manager (the reader should show with no yellow warning icon), then restart Windows. |
| *error code 6*, *51* or *56* | The SecuGen USB driver is missing or broken. Restart Windows and double-click the exe again. |
| *error code 59* (device already open) | SgiBioSrv or another fingerprint program is using the reader. Close it, then restart the agent. |
| *error code 54* | No finger detected in time. Ask the cashier to press the finger flat and still. |
| *error code 9000*, *Fingerprint reader is busy* | Another scan is still in progress, for example in a second browser tab. Wait and retry. |
| *Fingerprint did not match* | The scan worked but didn't match the enrolled print. Rescan, or re-enroll the chief cashier. |

---

## Upgrading to a new version

Double-click the new exe and click **Yes**. This replaces the service and DLLs, and keeps the
till's certificate. Delete the copied exe afterwards.

## Removing the agent

From an Administrator command prompt:

```bat
"C:\Program Files\RetailPay Fingerprint Agent\secugen-agent.exe" uninstall
```

This removes the service and the trusted certificate. Then delete the folders
`C:\Program Files\RetailPay Fingerprint Agent\` and `C:\ProgramData\RetailPayFingerprintAgent\`.
The SecuGen driver stays installed. Remove it under **Settings → Apps** if needed.

## Rolling back to SecuGen's WebAPI

If the agent can't read the scanner on a particular till:

1. Run the uninstall command above. While the agent is installed it keeps SgiBioSrv disabled,
   so this must come first.
2. In `services.msc`, set SgiBioSrv back to **Automatic** and **Start** it.

SgiBioSrv uses the same address (`https://localhost:8443`), so bizwiz needs no change. Its
captures aren't signed, though, so with `POS_FINGERPRINT_REQUIRE_AGENT_HMAC` on, that till
falls back to OTP.

To keep the agent's signing on top of SgiBioSrv instead, start SgiBioSrv again and, from an
Administrator command prompt, run:

```bat
secugen-agent.exe install -origins "https://*.bizwizhosting.com,https://bizwizhosting.com" -upstream https://localhost:8443
```

In this mode the agent leaves SgiBioSrv alone and listens on `https://localhost:8444`, so that bizwiz site needs
`POS_FINGERPRINT_AGENT_URL` = `https://localhost:8444`.
