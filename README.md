# VaultDrop

> **Guide & Preview:** [amarnl.github.io/guides/vaultdrop.html](https://amarnl.github.io/guides/vaultdrop.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (pure Python 3.12 stdlib, zero external dependencies)

Zero-cloud local/LAN file sharing. Serves a PIN-protected, download-limited, auto-expiring HTTP download link over your local network with SHA-256 integrity verification.

## Features

- One-time or count-limited download links (`--max-downloads`)
- Automatic TTL expiry (`--ttl`)
- Random or custom PIN protection (`--pin`, constant-time verification)
- Automatic SHA-256 digest calculation, response header (`X-VaultDrop-SHA256`), and `verify` command
- JSON `/status` endpoint and browser-friendly HTML download prompt

## Usage

Serve a file on your LAN:

```bash
python -m src.main serve path/to/file.zip
```

Serve with a custom port, PIN, download limit, and TTL:

```bash
python -m src.main serve secret.tar.gz --port 8080 --pin 482910 --max-downloads 2 --ttl 120
```

Verify a downloaded file's SHA-256 checksum:

```bash
python -m src.main verify secret.tar.gz <expected_sha256>
```

## Running Tests

```bash
python -m unittest discover -s tests
```
