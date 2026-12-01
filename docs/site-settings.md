# Managing sites

Sites can be edited from the console (**Siteler**) or the
[management API](api/management-api.md#site-settings) while the proxy runs.
This replaces editing `waf.yml` and restarting for the settings below.

## Draft, publish, restore

1. **Draft.** An edit is saved as a draft. Saving checks it with the rules used at
   startup (unique names, valid addresses, no duplicate hosts, and so on), so an
   invalid draft is refused. A draft changes nothing that is running.
2. **Publish.** Publishing makes the draft live without a restart and records it as
   the next numbered revision, with an optional note. If someone published since the
   draft was started, publishing is refused and the draft must be redone.
3. **Restore.** Any earlier revision can be published again. It becomes a new
   revision, so the history only grows. The last 100 are kept.

Connections that are open when you publish finish on the settings they started
with; new requests use the new ones.

## What applies at once

Everything on a site: `hosts`, `upstream`, `mode`, `allowed_methods`,
`allowed_paths`, `ws_upstream`, `ws_routes`, body and concurrency limits,
`identity`, and adding or removing a site that uses an address already served.

The challenge and maintenance switches in the console are separate and also apply
at once; they never needed a draft.

## What needs a restart

- A site on a **new listen address**. The publish succeeds and the revision is
  recorded, but nothing serves that address until the next start. The console and
  `GET /v1/config` show it under `pending_restart`.
- Settings outside `sites`: TLS, `limits`, `rate_limit`, `ip_filter`, the
  management listener and the rest of the file.

## Where it is stored

The published sites, the draft and the history are files in `managed_dir`
(`managed` beside the configuration file by default). The directory must be
writable; in the root Compose setup it is `/var/lib/waf/managed` on a volume.
Back it up with the rest of your configuration.

On start, published sites **replace** the `sites` list in `waf.yml`; the file keeps
supplying everything else. To go back to the file, stop the proxy and remove
`published.json` from the directory.

Per-site pages (`challenge.sites`, `maintenance.sites`) still come from the file.
A site added in the console has no page settings of its own and uses the defaults;
settings for a site that was removed are ignored.

## Keep the console reachable

In the Compose setup the console is itself a site (`console`). Removing it or
changing its host in a draft cuts off the console after you publish. Restore it
with the management API, or stop the proxy and delete `published.json`.

## Limits

- Only the single-process proxy supports this. The
  [modular runtime](modules.md) answers `501`.
- Rules overlay directories (`rules_overlay_dir`) are kept as written but are not
  editable in the console.
