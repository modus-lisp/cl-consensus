# bin/ — node deployment harness

Reusable scripts to run the consolidated node (single-writer validating follower +
serve headers/blocks + tx relay + JSON-RPC) as a long-lived, crash-safe, self-respawning
process. **Harness here is version-controlled; per-node config stays out of the repo.**

| File | Role |
|---|---|
| `serve-node.sh` | Respawn supervisor. Sets up dep discovery, sources config, restarts `$LISP` on exit. |
| `serve-node.lisp` | The launcher `$LISP` loads: loads `cl-consensus` (+ the optional pure-CL Tor provider, cl-tor's in-process SOCKS5 proxy, when `ONION*`/`PEER_TRANSPORT=tor` and no `TOR_PROXY` names a tor daemon), then calls `serve-node` with every parameter taken from the environment. |
| `node.env.example` | Template for the **config** half — copy, edit, and point `NODE_ENV` at it. |

## Run

```sh
cp bin/node.env.example /etc/cl-consensus/node.env    # edit paths, peer, ports, flags
NODE_ENV=/etc/cl-consensus/node.env bin/serve-node.sh
```

Or export the vars yourself and run `bin/serve-node.sh` with no `NODE_ENV`.

## Dependency discovery

The launcher hardcodes no paths — it finds `cl-consensus` and its from-scratch deps
(`cl-tor`, `seal`, `cl-transport`, `pagetree`, `secp256k1-fast`) through the ASDF
source-registry. The supervisor defaults `CL_SOURCE_REGISTRY` to a `:tree` over the repo
and its parent (with `:inherit-configuration`, so any existing ASDF config still applies).
Override it in your config for a non-standard layout.

## FFI-free

With the Tor stack on `seal` (pure-CL TLS) and the RPC on cl-transport/http-server
(plain HTTP, no hunchentoot), a node started this way maps **no** `libssl`/`libcrypto` — the
whole node is Common Lisp, no OpenSSL/C-crypto FFI.
