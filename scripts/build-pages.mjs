import { cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const output = path.join(root, "dist");

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await cp(path.join(root, "index.html"), path.join(output, "index.html"));
await cp(path.join(root, "assets", "css"), path.join(output, "assets", "css"), { recursive: true });
await cp(path.join(root, "assets", "js"), path.join(output, "assets", "js"), { recursive: true });
await cp(path.join(root, "assets", "images"), path.join(output, "assets", "images"), { recursive: true });
await cp(path.join(root, "_headers"), path.join(output, "_headers"));

console.log("Built Cloudflare Pages assets in dist/ (server-only data excluded).");
