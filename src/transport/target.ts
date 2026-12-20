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

function isLoopbackRfbHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  if (normalized === "localhost" || normalized === "::1" || normalized === "[::1]") {
    return true;
  }
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(normalized);
  if (!ipv4Match) return false;
  const octets = ipv4Match.slice(1).map((part) => Number(part));
  if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return false;
  }
  return octets[0] === 127;
}

export class TargetExecutor {
  constructor(public readonly target: TargetConfig) {}

  async execShell(
    script: string,
    options: { stdin?: string; timeoutMs?: number; nonLogin?: boolean } = {},
  ): Promise<ExecResult> {
    const shellFlag = options.nonLogin ? "-c" : "-lc";
    const commandOptions = { stdin: options.stdin, timeoutMs: options.timeoutMs };
    if (this.target.mode === "ssh") {
      return runSshCommand(this.target, `sh ${shellFlag} ${shellQuote(script)}`, commandOptions);
    }
    if (process.platform === "win32") {
      throw new Error(
        `Target "${this.target.id}" is configured as mode="local" on Windows. Set mode="ssh" pointing to a macOS host to run macOS commands remotely.`,
      );
    }
    return runCommand("/bin/sh", [shellFlag, script], commandOptions);
  }

  async withRfb<T>(fn: (client: RfbClient) => Promise<T>): Promise<T> {
    let tunnel: ManagedSshTunnel | null = null;
    const client = new RfbClient();

    try {
      const usesTunnel = this.target.mode === "ssh" && Boolean(this.target.rfbTunnelOverSsh);
      if (
        !usesTunnel &&
        this.target.rfbAllowPlaintextLan !== true &&
        !isLoopbackRfbHost(this.target.rfbHost)
      ) {
        throw new Error(
          `Refusing direct non-loopback RFB connection to "${this.target.rfbHost}" for target "${this.target.id}" with rfbTunnelOverSsh disabled. Enable the SSH tunnel or explicitly set rfbAllowPlaintextLan: true.`,
        );
      }
      if (usesTunnel && this.target.sshHostKeyStrict === false) {
        throw new Error(
          `Refusing to send RFB credentials over an SSH tunnel for target "${this.target.id}" with sshHostKeyStrict=false. Set sshHostKeyStrict: true first.`,
        );
      }

      let host = this.target.rfbHost;
      let port = this.target.rfbPort;

      if (usesTunnel) {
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
