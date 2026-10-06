# Password Generator

A password generator and strength tester with a CustomTkinter desktop app and a browser UI for trusted local networks.

## Features

- Generate passwords with adjustable length and selectable character groups.
- Exclude visually ambiguous characters.
- Optionally encode generated passwords with scrypt and a random salt.
- Test a password locally for common words and patterns, with Weak, Medium, or Strong feedback and estimated cracking times under several attack assumptions.
- Copy generated output to the clipboard.
- Open the browser app from other devices on the same trusted network.

## Requirements

- Python 3.10 or newer
- Windows, macOS, or Linux with Tk support

## Install and Run

From PowerShell in the project directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

The desktop application opens as a window. To access the browser version over your private Wi-Fi, start the static server:

```powershell
.\.venv\Scripts\python.exe lan_server.py
```

The server prints a local address and a LAN address. Open the LAN address from another device on the same network. If Windows Firewall prompts, allow access only on private networks. Do not expose or port-forward this server to the public internet.

The Python server serves static files only. Password generation, strength analysis, hashing, and salting happen in each visitor's browser; password inputs are not sent to the server. The browser version loads pinned zxcvbn and hash-wasm scripts from jsDelivr, so clients need internet access for those libraries. The desktop app continues to use the Python implementations.

## Test

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

## Hashing Notes

Hash output is optional and uses Python's built-in scrypt implementation. A random salt is enabled by default when hashing is selected. The encoded output includes the algorithm parameters, salt, and derived key; `password_security.verify_password()` can verify a password against that encoded value.

Hashed output is intended for systems that store and verify credentials using this format. It is generally not a replacement for the original password when signing in to websites, since most services expect the password itself and perform their own hashing. Unsalted mode is available for demonstration but is deterministic and less resistant to precomputed attacks; prefer a random salt.

## Password Testing and Privacy

The Test tab analyzes the entered password on the local machine using zxcvbn. It does not send or save the entered value. Cracking times are estimates based on modeled online and offline attack rates, not guarantees; real outcomes depend on the attacker's hardware, hash algorithm, rate limits, and other factors.

## Project Files

- `app.py` — CustomTkinter desktop interface
- `lan_server.py` — static-file server bound to the local network
- `web/` — browser interface; password operations run client-side
- `password_generator.py` — cryptographically secure password generation
- `password_tester.py` — local password strength assessment
- `password_security.py` — scrypt hashing and verification
- `test_password_generator.py` — unit tests
- `requirements.txt` — third-party dependencies
