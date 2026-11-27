import { describe, expect, it } from "vitest";

import { parseLsblk, sharesDisk } from "../../desktop/electron/lib/disks.cjs";

// Pure logic only, no process spawning — same spirit as desktop/tests/test_diag.py.
const row = (over: Record<string, unknown> = {}) => ({
  name: "dev",
  path: "/dev/dev",
  size: 10,
  type: "part",
  ...over,
});

describe("parseLsblk", () => {
  it("builds a tree of disks with their partitions", () => {
    const disks = parseLsblk({
      blockdevices: [
        row({ name: "sda", path: "/dev/sda", type: "disk", size: 100, rota: "1" }),
        row({ name: "sda1", path: "/dev/sda1", type: "part", pkname: "sda", fstype: "ext4" }),
        row({ name: "loop0", type: "loop" }), // filtered out by KEEP_TYPES
      ],
    });

    expect(disks).toHaveLength(1);
    expect(disks[0].children).toHaveLength(1);
    expect(disks[0].rotational).toBe(true);
    expect(disks[0].children[0].fstype).toBe("ext4");
    expect(disks[0].children[0].mountpoint).toBeNull();
  });

  it("keeps unknown fields empty instead of failing", () => {
    const disks = parseLsblk({ blockdevices: [row({ path: undefined, size: "" })] });
    expect(disks[0].path).toBe("/dev/dev"); // falls back to /dev/<name>
    expect(disks[0].size).toBeNull();
    expect(disks[0].serial).toBeNull();
  });
});

describe("sharesDisk", () => {
  it("detects a shared physical disk", () => {
    const a = [
      { path: "/dev/sda", type: "disk" },
      { path: "/dev/sda1", type: "part" },
    ];
    const b = [
      { path: "/dev/sda", type: "disk" },
      { path: "/dev/sda2", type: "part" },
    ];
    expect(sharesDisk(a, b)).toBe(true);
    expect(sharesDisk(a, [{ path: "/dev/sdb", type: "disk" }])).toBe(false);
  });
});
