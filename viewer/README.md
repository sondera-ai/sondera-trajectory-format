# STF viewer

A browser view of STF Preview trajectory stores: their trajectories, lanes,
labels and events. It has two parts. `server/` is `trajectory-viewer`, a
gRPC server over a store on disk. `ui/` is a web app that reads from that
server.

## Prerequisites

- Rust, through rustup. The repository's `rust-toolchain.toml` pins the
  toolchain.
- bun 1.4.4 or later. Older versions cannot read `bun.lock`.
- Node.js, to serve the built UI.

## Build

From this directory:

```sh
bun install --frozen-lockfile && bun run build
cargo build --release -p sondera-trajectory-viewer
```

The UI is built into `ui/build`. The server binary is
`../target/release/trajectory-viewer`.

## Run

Start the server on a store's `.db` file:

```sh
../target/release/trajectory-viewer --store path/to/store/neurips-dev.db
```

`--store` takes the `.db` file itself, not the directory that holds it.
Keep the file's name as the store was published (`neurips-dev.db` for
organization `neurips-dev`): the server refuses a store file that is not
named for the organization its `SEAL.json` records, even when the
`SEAL.json` names the renamed file; it fails with "… is named for
another organization than neurips-dev". (`stf-cli` reads such a store.)
The server listens on `127.0.0.1:50071`; `--listen` sets another address.
While it runs, it locks the store, so run `stf-cli` on another copy or stop
the server first. Opening a store needs write access to the file and its
directory, so copy a read-only store before you serve it, as the `stf-cli`
README describes.

In a second shell, from this directory, serve the UI:

```sh
node ui/serve.js
```

Then open http://127.0.0.1:3000. The UI listens on `127.0.0.1` and answers
only requests addressed to `localhost`, `127.0.0.1` or `[::1]`. The stores
it serves hold attack content and can hold your own sessions, so widen
either only on purpose: `HOST` sets the address it listens on, and
`ALLOWED_HOSTS` adds comma-separated host names it answers to. The UI
reads from the server at `127.0.0.1:50071`; if the server listens elsewhere,
set `TRAJECTORY_VIEWER_GRPC` to its address. `PORT` sets the UI's own port.
