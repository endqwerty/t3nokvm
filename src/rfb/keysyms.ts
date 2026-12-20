export const NAMED_KEYSYMS: Record<string, number> = {
  backspace: 0xff08,
  tab: 0xff09,
  return: 0xff0d,
  enter: 0xff0d,
  escape: 0xff1b,
  esc: 0xff1b,
  insert: 0xff63,
  delete: 0xffff,
  capslock: 0xffe5,
  home: 0xff50,
  left: 0xff51,
  up: 0xff52,
  right: 0xff53,
  down: 0xff54,
  pageup: 0xff55,
  pagedown: 0xff56,
  end: 0xff57,
  space: 0x0020,
  plus: 0x002b,
  minus: 0x002d,
  equal: 0x003d,
  shift: 0xffe1,
  shift_l: 0xffe1,
  shift_r: 0xffe2,
  control: 0xffe3,
  ctrl: 0xffe3,
  ctrl_l: 0xffe3,
  ctrl_r: 0xffe4,
  alt: 0xffe9,
  option: 0xffe9,
  alt_l: 0xffe9,
  alt_r: 0xffea,
  meta: 0xffe7,
  cmd: 0xffe7,
  command: 0xffe7,
  super: 0xffeb,
  f1: 0xffbe,
  f2: 0xffbf,
  f3: 0xffc0,
  f4: 0xffc1,
  f5: 0xffc2,
  f6: 0xffc3,
  f7: 0xffc4,
  f8: 0xffc5,
  f9: 0xffc6,
  f10: 0xffc7,
  f11: 0xffc8,
  f12: 0xffc9,
  f13: 0xffca,
  f14: 0xffcb,
  f15: 0xffcc,
  f16: 0xffcd,
  f17: 0xffce,
  f18: 0xffcf,
  f19: 0xffd0,
  f20: 0xffd1,
};

export function keyNameToKeysym(name: string): number {
  if (name === " ") return 0x0020;
  const trimmed = name.trim();
  const lower = trimmed.toLowerCase();
  if (lower in NAMED_KEYSYMS) {
    return NAMED_KEYSYMS[lower]!;
  }
  const chars = [...trimmed];
  if (chars.length === 1) {
    return charToKeysym(chars[0]!);
  }
  throw new Error(`Unsupported key name: "${name}"`);
}

export function charToKeysym(ch: string): number {
  if (ch === "\n" || ch === "\r") return 0xff0d;
  if (ch === "\t") return 0xff09;
  if (ch === "\b") return 0xff08;
  if (ch === "\x1b") return 0xff1b;
  const code = ch.codePointAt(0);
  if (code === undefined) {
    throw new Error("Empty character");
  }
  if (code >= 0x20 && code <= 0x7e) {
    return code;
  }
  if (code < 0x20 || code === 0x7f) {
    throw new Error(`Unsupported control character code point: 0x${code.toString(16)}`);
  }
  return 0x01000000 | code;
}

export function parseShortcut(shortcut: string): number[] {
  if (shortcut === " ") return [0x0020];
  if (shortcut.trim() === "+") return [0x002b];
  const raw = shortcut.trim();
  if (!raw) {
    throw new Error(`Invalid shortcut: "${shortcut}"`);
  }

  const parts: string[] = [];
  let token = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "+") {
      if (token.trim().length > 0) {
        parts.push(token.trim());
        token = "";
      } else if (parts.length > 0 && (i === raw.length - 1 || raw[i + 1] === "+")) {
        parts.push("+");
      } else {
        token += ch;
      }
    } else {
      token += ch;
    }
  }
  if (token.trim().length > 0) {
    parts.push(token.trim());
  }
  if (parts.length === 0) {
    throw new Error(`Invalid shortcut: "${shortcut}"`);
  }
  return parts.map(keyNameToKeysym);
}
