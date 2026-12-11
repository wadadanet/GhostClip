# GhostClip

[日本語](README.md) | **English**

A single-binary, LAN-only tool for securely sharing text, URLs, API keys, passwords, and tokens bidirectionally between your PC and Meta Quest (or smartphones and other devices on the same LAN) **without any external servers**.

Skip typing long API keys on a VR virtual keyboard — paste on your PC and one-tap copy in the Quest browser (or send text back from Quest to PC).

![GhostClip UI Screenshot](docs/screenshot.png)

---

## Key Features

- **Single Standalone Binary (No Runtime Needed)**: Just double-click `ghostclip.exe`. The web UI is fully embedded inside the executable.
- **LAN HTTPS Encryption**: Automatically generates an in-memory self-signed TLS certificate at startup (no `openssl` setup required).
- **Zero Persistence (Memory Only)**: Shared text and secrets are never written to disk or log files and are completely wiped when the process exits.
- **One-Time PIN Authentication**: Generates a random 4–6 digit PIN on every launch to block unauthorized LAN devices (`localhost` is auto-authorized; LAN clients are rate-limited for 30s after 5 failed attempts).
- **Secret Masking & Toggle**: Secrets are masked (`••••`) by default and can be toggled visible/hidden as needed.
- **One-Tap Copy with 3-Tier Fallback**: Uses `navigator.clipboard.writeText()` -> `execCommand('copy')` -> selectable manual text box so copying works reliably even in Quest Browser.
- **Burn After Reading**: Optional mode that automatically deletes an item immediately after it is copied once.
- **Auto-Expire Timer (TTL) & Clear All**: Items expire automatically after a configurable countdown (default: 5 minutes) or immediately via "Clear All".
- **Image, Video & File Sharing (RAM Only)**: Supports drag-and-drop, file picker, and `Ctrl+V` clipboard image paste (up to 100 MB per file / 250 MB total in RAM, evicting oldest files automatically). Images and videos preview inline with one-tap download.
- **Real-Time SSE Sync**: Sends, burns, deletions, and expirations sync instantaneously across all connected devices.
- **Built-in Japanese / English UI**: Automatically detects your browser language and lets you switch between English and Japanese anytime from the header.

---

## Download & Setup

### Option 1: Download Prebuilt Binary (Windows)

1. Download the latest **`ghostclip.exe`** from [GitHub Releases](https://github.com/wadadanet/GhostClip/releases).
2. Place it in any folder (no installer or config files required).
3. Double-click `ghostclip.exe` or run it from a terminal.

> **Note**: The prebuilt `ghostclip.exe` is **unsigned** (no Authenticode code-signing certificate). Windows SmartScreen will display a warning on first run. See [Notes & Troubleshooting](#notes--troubleshooting) below for details.

### Option 2: Build from Source

If you have the Rust toolchain (`cargo`) installed, you can build the single binary yourself:

```powershell
git clone https://github.com/wadadanet/GhostClip.git
cd GhostClip
cargo build --release
```

The executable will be generated at `target\release\ghostclip.exe`.

---

## Usage

### 1. Start on Your PC

Running `ghostclip.exe` prints connection details to the console and automatically opens the local web UI (`https://127.0.0.1:7443`) in your default browser:

- **PC (Local) URL**: `https://127.0.0.1:7443`
- **Quest / LAN URL**: `https://<YOUR_LAN_IP>:7443`
- **One-time PIN**: e.g. `123456`
- **QR Code**: Shown in both the console and the PC web UI

### 2. Connect from Meta Quest / Smartphone

1. On a Meta Quest or phone connected to the same Wi-Fi (LAN), open the **LAN URL** (e.g. `https://192.168.x.x:7443`) or scan the QR code.
   - Because the default port is fixed to `7443`, you can bookmark the URL in Quest Browser for quick reuse.
2. On first visit, your browser will show a **self-signed certificate warning**. Choose **"Advanced" -> "Proceed (unsafe)"** to continue.
3. Enter the **one-time PIN** displayed on your PC (includes a VR-friendly on-screen keypad) and click **Connect**.

### 3. Share & Copy Bidirectionally

- **PC -> Quest**: Paste your API key or text on PC and click **Send**. It appears in Quest immediately — tap **One-Tap Copy** (or **Select Box**).
- **Quest -> PC**: Send text from Quest and it appears immediately on your PC.
- **Exit**: Press `Ctrl + C` in the console or close the window to wipe all in-memory data and exit.

---

## CLI Options

| Option | Short | Default | Description |
|---|---|---|---|
| `--port <PORT>` | `-p` | `7443` | Listen port. If omitted and `7443` is busy, automatically falls back to `7444`–`7453`. |
| `--ttl <SECONDS>` | — | `300` | Default auto-expire time in seconds. You can also pick 1 / 5 / 15 / 30 min per item in the UI. |
| `--pin-length <N>` | — | `6` | Length of the generated one-time PIN (`4`–`6`). |
| `--no-open` | — | `false` | Do not automatically open the PC browser on startup. |
| `--help` | `-h` | — | Show help. |

Example (port `9443`, 10-minute default TTL, no auto-open):
```powershell
.\ghostclip.exe --port 9443 --ttl 600 --no-open
```

---

## Notes & Troubleshooting

### 1. Windows SmartScreen Warning ("Windows protected your PC")
Because `ghostclip.exe` is an **unsigned executable**, Windows Defender SmartScreen may block it on first launch.

- To run it, click **"More info"** -> **"Run anyway"**.
- You can verify the binary against the **SHA256 checksum** listed on the release page:
  ```powershell
  Get-FileHash .\ghostclip.exe -Algorithm SHA256
  ```
- If you prefer not to run unsigned binaries, inspect the source code and build locally via [Option 2: Build from Source](#option-2-build-from-source).

### 2. Browser Self-Signed Certificate Warning ("Your connection is not private")
Because GhostClip generates a fresh **in-memory self-signed certificate** on every launch for your local LAN IP, browsers (PC, Quest, and mobile) will show a certificate warning when connecting.

- Click **"Advanced" -> "Proceed to ... (unsafe)"** to continue. This enables encrypted HTTPS over your LAN and allows the Clipboard API to work.

### 3. Quest / Phone Cannot Connect (Timeout)
1. **Windows Firewall**: When prompted on first run, allow access on **Private networks**. You can also manually allow `ghostclip.exe` or inbound **TCP port `7443`** on Private networks in Windows Defender Firewall.
2. **Network Profile**: Make sure your Windows Wi-Fi/Ethernet profile is set to **Private** (not Public).
3. **Same LAN / AP Isolation**: Confirm your PC and Quest are on the same Wi-Fi subnet and that router "AP Isolation / Client Isolation" is disabled.
4. **Port Fallback**: If another app is already using `7443`, GhostClip falls back to `7444`+. Check the actual URL printed in the console.

### 4. Data Retention & Network Security
- **Zero Persistence**: Items live strictly in RAM (limits: up to 64 KB per text item, up to 100 MB per file / 250 MB total in RAM, up to 100 items). Closing GhostClip permanently erases everything.
- **Trusted Networks Only**: Although traffic is encrypted with HTTPS and guarded by a one-time PIN, use GhostClip on trusted private LANs rather than untrusted public Wi-Fi.

---

## License

[MIT License](LICENSE)
