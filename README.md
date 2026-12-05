# VaultDrop

> **Status:** Early Scaffold / Planning

Zero-cloud encrypted local/LAN file sharing. Encrypts files locally and serves a one-time PIN/QR-protected download link over your own Wi-Fi or Tailscale network, then auto-expires.

## Planned Features

- End-to-end local encryption (AES-GCM / `age`-compatible)
- One-time download links with QR code + PIN protection
- Automatic expiry after download or timeout
- Works across Windows, macOS, Linux, and mobile browsers
