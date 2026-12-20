import type { TargetConfig } from "../config/schema.js";
import { RfbClient } from "../rfb/client.js";
import { resolveSecret } from "../security/secrets.js";
import {
  openSshTunnel,
  runCommand,
  runSshCommand,
  type ExecResult,
  type ManagedSshTunnel,
} from "./ssh.js";

export function shellQuote(arg: string): string {
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export class TargetExecutor {
  constructor(public readonly target: TargetConfig) {}

  async execShell(
    script: string,
    options: { stdin?: string; timeoutMs?: number } = {},
  ): Promise<ExecResult> {
    if (this.target.mode === "ssh") {
      return runSshCommand(this.target, `sh -lc ${shellQuote(script)}`, options);
    }
    if (process.platform === "win32") {
      throw new Error(
        `Target "${this.target.id}" is configured as mode="local" on Windows. Set mode="ssh" pointing to a macOS host to run macOS commands remotely.`,
      );
    }
    return runCommand("/bin/sh", ["-lc", script], options);
  }

  async withRfb<T>(fn: (client: RfbClient) => Promise<T>): Promise<T> {
    let tunnel: ManagedSshTunnel | null = null;
    const client = new RfbClient();

    try {
      let host = this.target.rfbHost;
      let port = this.target.rfbPort;

      if (this.target.mode === "ssh" && this.target.rfbTunnelOverSsh) {
        tunnel = await openSshTunnel(this.target, this.target.rfbHost, this.target.rfbPort);
        host = tunnel.localHost;
        port = tunnel.localPort;
      }

      const passwordRef = this.target.rfbPasswordRef ?? this.target.loginPasswordRef;
      const password = passwordRef
        ? resolveSecret(passwordRef, `RFB/Screen Sharing password for ${this.target.id}`)
        : undefined;

      const username =
        this.target.rfbUsername ??
        this.target.sshUser ??
        process.env["USER"];

      await client.connect({
        host,
        port,
        username,
        password,
        ignoreClipboard: true,
        allowInsecureAuth: this.target.rfbAllowInsecureAuth ?? false,
      });

      return await fn(client);
    } finally {
      client.close();
      tunnel?.close();
    }
  }
}
