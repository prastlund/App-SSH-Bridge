# SSH Bridge 0.9 (prototype)

An MCP server that gives AI clients SSH access to devices, with permissions per client and device.

## Install
1. Settings → Apps → Install app → ⋮ → Repositories. Add the address of this GitHub repository.
2. Install **SSH Bridge**, start it and open the web interface.

To publish a new version, raise `version` in `ssh_brygga/config.yaml`.

## Get started
1. **Devices:** add a device, get and trust its host key, then install the SSH key.
2. **Access:** add a client, save the token (shown once) and pick a level per device.

## Levels
- **none**: the device is hidden from the client.
- **read**: only the commands listed under Read.
- **control**: also the commands under Control.
- **full (ask first)**: any command, after you approve it. An approval works once, for exactly that command, for 10 minutes.
- **full (no asking)**: any command at once.

**Setup mode** (under Access) temporarily gives a client full access without approval, on one or all devices, for 1, 8 or 24 hours or until stopped. Commands may then run for 10 minutes.

Named commands are fixed strings without arguments from the AI. "Read" is only as safe as what you put there.

## Protected devices
Tick **Protected** under *Edit or remove* for sensitive hosts, above all the Home Assistant host. No client can then run free commands without approval, and setup mode does not apply. An approved command and the named commands still run with the full rights of the SSH user.

## Keys
By default all devices accept the same bridge key. Devices only hold the public half, so one device cannot use it to reach another. Tick **Own SSH key** to give a device its own pair, which can be replaced without touching the others. All private keys are stored together in the app, so this does not protect against a compromised bridge.

## Connect
- With a header: `http://<ha-ip>:8722/mcp` and `Authorization: Bearer <token>`
- Without a header: `http://<ha-ip>:8722/c/<token>/mcp`

## Limitations
- No OAuth and no TLS. LAN only. Do not open the port in your router.
- Approval applies to free commands only, not named ones.
- Do not give a client full access to the Home Assistant host or a device that can change the bridge data.

## Tests
`python3 tests/test_app.py`

See [CHANGELOG](ssh_brygga/CHANGELOG.md).
