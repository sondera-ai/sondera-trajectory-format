// Generates src/generated/ from contracts/: buf runs ts-proto over the
// trajectory viewer contract (buf.gen.yaml). Nothing generated is committed;
// `check` and `build` run this first. Both buf and ts-proto come from this
// package's own install, so no buf needs to be on PATH.
import { $ } from "bun";
import { join } from "node:path";

const root = join(import.meta.dir, "..", "..");
const buf = join(import.meta.dir, "node_modules", ".bin", "buf");
await $`${buf} generate --template packages/trajectory-proto/buf.gen.yaml --path contracts/sondera/trajectory`.cwd(root);
