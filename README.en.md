# Loopback Guard

[简体中文](README.md) · [Security model](SECURITY.md) · [Tests](docs/testing.md)

A Windows 11 x64 launcher and outbound network policy for supported Claude and ChatGPT desktop packages and selected native CLIs. This is a **0.1.0 technical preview**. Validate the entire lifecycle in an isolated test machine before relying on it. There is no zero-leak guarantee.

Persistent Windows Filtering Platform blocks restrict the selected images and available package identities to TCP on a dedicated loopback port. Additional Defender Firewall rules block non-loopback destinations. A generated Clash Verge Rev extension pins a Mihomo HTTP listener to a single outbound. A missing or unsafe candidate becomes `REJECT`. The launcher compares three HTTPS trace results with an independently known fixed exit before activation.

## Quick start

1. Close all target apps. Back up the active Clash profile, settings and extensions. Use a trusted local source checkout, 64-bit Python 3.11–3.14 and a working Clash Verge Rev installation with TUN. Run in a regular Windows terminal. Only the rules helper needs same-account UAC.
2. Run `py -3 -m pip install -r requirements.txt` and `py -3 guard.py init`. Enter the target names, exact static exit name, optional static `url-test` relay group, unused port, trusted exit IP, generated YAML path and trusted core executable path. Check the SHA-256 before typing `SAVE`. Never enter a password or subscription URL.
3. Apply the content of `%LOCALAPPDATA%\LoopbackGuard\guard.generated.js` exactly once, last in the profile's script chain. Enable rule mode and strict TUN routing. Disable LAN sharing and IPv6. Keep Clash running. Applying the script changes profile-wide DNS, routing and proxy behavior.
4. Run the commands below individually. Confirm `INSTALL` when prompted. Stop if any check fails. The last two commands request HTTPS diagnostics via the dedicated listener.

```powershell
py -3 guard.py doctor claude
py -3 guard.py install claude
py -3 guard.py verify claude
py -3 guard.py probe claude
py -3 guard.py launch claude
```

Search for `Loopback Guard - Claude` in Start for future launches. Desktop launch includes a short passive TCP sample. If sampling fails, close the application yourself. Use `observe` for a later snapshot. Ordinary shortcuts skip the checks.

Select each of `claude`, `chatgpt`, `claude-code` or `codex` during setup and install the rules separately. Native CLI support is limited to real files `%USERPROFILE%\.local\bin\claude.exe` and `%USERPROFILE%\.local\bin\codex.exe`. No shared Node, WSL, browser, arbitrary child process or external login isolation is implied. No proxy credentials are included.

## Updates and removal

Keep the app closed during changes. Repeat `install` after app updates. Check a changed core independently before repeating `init` and confirming `REPLACE`. To edit local settings, run `generate` after editing the JSON, reapply the generated script and recheck. Remove old rules before changing the port in a controlled, offline environment.

For each installed target, close it, run `py -3 guard.py remove claude` with the correct target, and type `REMOVE`. This works without the profile or target installation. Restore your backed-up Clash profile and settings separately. Keep the project until all persistent rules have been removed. See the [setup guide](docs/setup.md) and [MIT license](LICENSE).
