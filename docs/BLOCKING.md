# Blocking setup — one-time per firewall, done by an administrator in the GUI
OPNsense: sections 0–4 below. pfSense: see "pfSense" at the end. Each firewall has its own alias and API key
(Settings → Firewalls & sites → Connection settings); a block request picks which firewalls it applies to.

Manual blocks: darpan adds/removes addresses in ONE alias (`darpan_block`) after an admin approves a previewed
request in /darpan/blocks. It never edits your own rules.

**Approval is a confirmation step, not two-person control.** An analyst or admin requests, an admin approves by
typing the address. An admin can approve a request they made themselves; nothing requires a second person.

**Auto-response is separate.** With auto-response On (Settings → Auto-response) darpan uses a second alias,
`darpan_auto`. With "Create darpan's own firewall objects when they are missing" (`auto_setup`, on by default)
it also creates the `darpan_block` / `darpan_auto` aliases, a category and its own floating block rules on the
firewall. Turn `auto_setup` off to create those objects by hand as below.

## 0. Backup first
System → Configuration → Backups → Download configuration.

## 1. Alias
Firewall → Aliases → +
- Name: `darpan_block`   Type: **Host(s)**   Content: (empty)
- Description: `Managed by darpan (approval-gated)` → Save → Apply

## 2. Rules (Firewall → Rules → Floating), place both at the TOP
| # | Action | Quick | Interface | Direction | Proto | Source | Destination | Log | Description |
|---|--------|-------|-----------|-----------|-------|--------|-------------|-----|-------------|
| 1 | Block | ✓ | WAN | in | any (IPv4+IPv6) | `darpan_block` | any | ✓ | darpan_block inbound |
| 2 | Block | ✓ | LAN, VPN (internal interfaces) | in | any (IPv4+IPv6) | any | `darpan_block` | ✓ | darpan_block outbound |

Apply. With the alias empty these rules match nothing (no production impact).
Rule 2 stops internal hosts and VPN clients reaching a blocked address; rule 1 stops the
address reaching any port forward. Management access is unaffected: darpan refuses to
add internal ranges, your public ranges, the WAN gateway, or the configured DNS resolvers.

Existing states: pf keeps established connections that match an existing state.
Kill them manually if needed (Firewall → Diagnostics → States, filter by address).

## 3. Enforcement API user (separate from the read-only SSH key)
System → Access → Users → +
- Username `darpan-block`, scrambled random password, no shell, not in admins group
- Effective privileges: `Diagnostics: PF Table IP addresses` is the minimum for blocking
  (grants api/firewall/alias_util/*; verified in Core ACL.xml on 26.7.7).
  This privilege can modify any alias via alias_util; darpan hard-codes `darpan_block`.
  For letting darpan create its aliases, category and rules itself, dropping states, name sync and inventory
  discovery, see the full per-feature list in [opnsense-permissions.md](opnsense-permissions.md).
- API keys → + → downloads `apikey.txt`

On the monitor VM:
    sudo install -o 10001 -g 10001 -m 600 apikey.txt /opt/darpan/secrets/opnsense_block.key
    shred -u apikey.txt
    cd /opt/darpan/app && sudo docker compose restart

## 4. Test (benign, reversible)
In /darpan/blocks request a block of a documentation-safe external address you never use
(e.g. 192.0.2.x is refused as reserved, so use a real but unused IP you choose), approve it,
verify in Firewall → Diagnostics → Aliases → darpan_block, then Remove.

## Rollback
- Remove from /darpan/blocks, or edit the alias content in the GUI.
- Disable/delete the two floating rules to disable all darpan enforcement instantly.
- Delete /opt/darpan/secrets/opnsense_block.key to disable apply in the app.


## pfSense (2.7 / 24.x+) — via the pfSense REST API package
pfSense has no built-in REST API. darpan uses the community package pfSense-pkg-RESTAPI v2 (pfrest.org).
1. Backup: Diagnostics → Backup & Restore → Download configuration.
2. Install the package (pfSense shell, version-matched build from https://github.com/pfrest/pfSense-pkg-RESTAPI/releases):
   `pkg-static add https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-<VERSION>-pkg-RESTAPI.pkg`
3. System → REST API → Settings: Enable ✓, Authentication methods: **API Key** only; restrict allowed interfaces to the
   interface the monitor connects from.
4. System → User Manager: user `darpan-block` (random password), Effective privileges **only**
   `api-v2-firewall-aliases-get` and `api-v2-firewall-alias-patch`. System → REST API → Keys: create a key for that user.
5. Firewall → Aliases → IP: `darpan_block`, type **Host(s)**, empty.
6. Firewall → Rules → Floating, at the top: Block · Quick ✓ · WAN · in · source `darpan_block`; and Block · Quick ✓ ·
   LAN (+VPN) · in · destination `darpan_block`. Apply. With the alias empty they match nothing.
7. In darpan: Settings → Firewalls & sites → the pfSense site → Connection settings → API base URL `https://<fw>`,
   alias, paste the key. The pfSense web certificate must validate (use a real certificate, or set the TLS name to the
   certificate's hostname).
How it works: GET /api/v2/firewall/aliases?name=darpan_block, then PATCH /api/v2/firewall/alias with the full
address list (one address added or removed); the API reloads the filter. Same guardrails and approval flow as OPNsense.
