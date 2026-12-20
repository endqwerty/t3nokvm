import { describe, expect, it } from "vitest";
import { charToKeysym, keyNameToKeysym, parseShortcut } from "../src/rfb/keysyms.js";

describe("RFB X11 Keysym mapping", () => {
  it("maps macOS modifiers and named keys", () => {
    expect(parseShortcut("cmd+space")).toEqual([0xffe7, 0x0020]);
    expect(parseShortcut("ctrl+shift+escape")).toEqual([0xffe3, 0xffe1, 0xff1b]);
    expect(keyNameToKeysym("Return")).toBe(0xff0d);
  });

  it("maps ASCII and newline characters", () => {
    expect(charToKeysym("A")).toBe(0x41);
    expect(charToKeysym("\n")).toBe(0xff0d);
    expect(charToKeysym("\t")).toBe(0xff09);
  });

  it("handles literal plus, cmd++, extended function keys, capslock, and Unicode code points", () => {
    expect(parseShortcut("+")).toEqual([0x002b]);
    expect(parseShortcut("cmd++")).toEqual([0xffe7, 0x002b]);
    expect(parseShortcut(" ")).toEqual([0x0020]);
    expect(keyNameToKeysym("f13")).toBe(0xffca);
    expect(keyNameToKeysym("CapsLock")).toBe(0xffe5);
    expect(keyNameToKeysym("😀")).toBe(0x0101f600);
  });
});
