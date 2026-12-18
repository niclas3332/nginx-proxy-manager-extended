import { describe, expect, it } from "vitest";
import { skippedEntry, tarBytes, tarHeader } from "./tar";

const text = (b: Uint8Array, from: number, to: number) => new TextDecoder().decode(b.subarray(from, to));

describe("tarHeader", () => {
  it("writes a POSIX ustar header", () => {
    const h = tarHeader("index.html", 5, 0);
    expect(h.length).toBe(512);
    expect(text(h, 0, 10)).toBe("index.html");
    expect(h[10]).toBe(0);
    expect(text(h, 124, 136)).toBe("00000000005\0");
    expect(text(h, 257, 263)).toBe("ustar\0");
    // The checksum is the byte sum of the header with the checksum field as eight spaces.
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
    expect(parseInt(text(h, 148, 154), 8)).toBe(sum);
  });

  it("splits a long path into prefix and name at a slash", () => {
    const dir = "a".repeat(60) + "/" + "b".repeat(40);
    const path = `${dir}/${"c".repeat(49)}`; // 150 bytes
    const h = tarHeader(path, 0, 0);
    expect(text(h, 345, 345 + dir.length)).toBe(dir);
    expect(text(h, 0, 49)).toBe("c".repeat(49));
  });

  it("splits a UTF-8 path on the bytes at a slash", () => {
    const dir = "ü".repeat(40) + "/" + "a".repeat(20); // 101 bytes
    const h = tarHeader(`${dir}/${"ä".repeat(24)}`, 0, 0); // 150 bytes
    expect(text(h, 345, 345 + 101)).toBe(dir);
    expect(text(h, 0, 48)).toBe("ä".repeat(24));
  });

  it("writes a pax path for a 300-byte name", () => {
    const path = "d/" + "x".repeat(298);
    const enc = new TextEncoder();
    const b = tarBytes([{ path, data: enc.encode("hello") }], 0);
    expect(b[156]).toBe(0x78); // "x"
    const len = parseInt(text(b, 124, 135), 8);
    const record = text(b, 512, 512 + len);
    expect(record).toBe(`${len} path=${path}\n`);
    expect(parseInt(record, 10)).toBe(len);
    // Record block, then the real header (typeflag 0) and its data.
    expect(b[1024 + 156]).toBe(0x30);
    expect(text(b, 1536, 1541)).toBe("hello");
    expect(b.length).toBe(1536 + 512 + 1024);
  });

  it("rejects a path above 4096 bytes", () => {
    const path = "x".repeat(4097);
    expect(() => tarHeader(path, 0, 0)).toThrow(path);
  });
});

describe("tarBytes", () => {
  it("pads every file to 512 bytes and ends with two empty blocks", () => {
    const enc = new TextEncoder();
    const b = tarBytes(
      [
        { path: "index.html", data: enc.encode("<h1>one</h1>") },
        { path: "assets/app.js", data: enc.encode("x") },
      ],
      0,
    );
    expect(b.length).toBe(2 * 512 + 2 * 512 + 1024);
  });
});

describe("skippedEntry", () => {
  it("skips version control and macOS metadata like npme deploy", () => {
    const kept = ["dist/index.html", "dist/assets/app.js", "dist/_redirects", "dist/.well-known/security.txt"];
    const all = [...kept, "dist/__MACOSX/index.html", "dist/._index.html", "dist/assets/._app.js", "dist/.DS_Store", "dist/.git/HEAD"];
    expect(all.filter((p) => !p.split("/").some(skippedEntry))).toEqual(kept);
  });
});
