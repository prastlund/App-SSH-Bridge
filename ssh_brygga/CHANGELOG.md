# Changelog

## 0.9.0 (2027-01-02)
- New: optional own SSH key per device. Existing devices keep using the shared key.

## 0.8.0 (2026-12-30)
Security fixes after an independent review.
- Fixed: a command with invalid characters could run without being logged. Such commands are now denied, and every command is logged before it runs.
- Fixed: many denied calls could erase the log. Denials now have their own, rate-limited log, and more command history is kept.
- The approval card reveals non-ASCII characters.
- The web interface rejects forms without a valid CSRF token.
- Limits on simultaneous connections and on idle connections.

## 0.7.0 (2026-12-30)
- New: **Protected** devices. No free commands without approval and no setup mode.
- Fixed: the log stored only the first 500 characters of a command. It now stores all of it.
- Fixed: command output was written to disk without limit. Only the first 20,000 bytes are now kept, in memory.
- The log is rotated at 5 MB; one old file is kept.

## 0.6.0 (2026-12-26)
- Setup mode: temporary full access without approval.
- The page is now a complete HTML document (attempted fix for a black screen in the mobile app).

## 0.5.0 (2026-12-26)
- Tabbed interface. Everything in English.

## 0.4.0 (2026-12-26)
- Approval for free commands, new token button, device editing.

## 0.3.0 (2026-12-26)
- Install the SSH key on a device with a one-time password.

## 0.2.0 (2026-12-26)
- Readable dark mode, clearer layout, device import from app options.

## 0.1.0 (2026-12-26)
- First version.
