export type VerificationStatus = "pass" | "fail" | "blocked" | "skipped";

export interface VerificationScenario {
  id: string;
  title: string;
  category:
    | "baseline"
    | "protected-prompt"
    | "session-lock"
    | "keychain"
    | "filevault"
    | "resilience"
    | "headless-display";
  description: string;
  automated: boolean;
  requiresInteractiveMacSession: boolean;
}

export const VERIFICATION_SCENARIOS: VerificationScenario[] = [
  {
    id: "rfb-capture-and-baseline-ui",
    title: "Baseline RFB capture & standard app click",
    category: "baseline",
    description:
      "Connects over native macOS Screen Sharing (RFB Type 30 DH or VNC Type 2), captures PNG frame, and verifies cursor/key injection in a standard user window.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "pboard-hang-immunity-and-recovery",
    title: "Clipboard (pboard) hang immunity & recovery",
    category: "resilience",
    description:
      "Simulates a hung pasteboard daemon (SIGSTOP on pboard), verifies RFB capture and input continue without stalling, then recovers pboard without rebooting.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "keychain-status-unlock-and-hardening",
    title: "Keychain zero-exposure unlock & auto-lock hardening",
    category: "keychain",
    description:
      "Locks login.keychain-db, unlocks it via zero-exposure secret broker, verifies unlocked state, and checks RestoreMachineState=NO retention across RFB disconnect.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "tcc-automation-prompt",
    title: "TCC Privacy / Automation consent prompt (CoreServicesUIAgent)",
    category: "protected-prompt",
    description:
      "Spawns a real TCC consent dialog and empirically tests click delivery across cgevent, rfb (screensharingd), and driverkit (Karabiner VirtualHIDDevice).",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "keychain-modal-prompt",
    title: "Keychain Access modal prompt (Always Allow / Allow / Deny)",
    category: "protected-prompt",
    description:
      "Triggers a real Keychain access prompt and empirically measures whether cgevent, rfb, and driverkit clicks are accepted or dropped by macOS.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "security-agent-admin-prompt",
    title: "SecurityAgent admin authentication prompt",
    category: "protected-prompt",
    description:
      "Spawns an AuthorizationHost/SecurityAgent password sheet (osascript with administrator privileges), verifies visibility in RFB vs ScreenCaptureKit and input acceptance across backends.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "system-settings-privacy-toggle",
    title: "System Settings -> Privacy & Security toggle",
    category: "protected-prompt",
    description:
      "Opens Privacy & Security pane and tests whether remote input can interact with protected privacy switches + resulting SecurityAgent auth sheet.",
    automated: false,
    requiresInteractiveMacSession: true,
  },
  {
    id: "lock-screen-capture-and-unlock",
    title: "Lock Screen capture & brokered unlock",
    category: "session-lock",
    description:
      "Locks the macOS session, captures the lock screen via RFB, unlocks via zero-exposure brokered password, and verifies active desktop restoration + unlocked Keychain.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "rfb-disconnect-retention",
    title: "Disconnect without signing out or locking Keychain",
    category: "session-lock",
    description:
      "Connects via RFB, disconnects cleanly, waits 5 seconds, and verifies CGSSessionScreenIsLocked remains false and login.keychain-db stays unlocked.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "virtual-display-headless",
    title: "Persistent CGVirtualDisplay headless monitor",
    category: "headless-display",
    description:
      "Starts t3nokvm-macos virtual-display, verifies macOS enumerates it via SPDisplaysDataType, captures via RFB, and verifies it persists across RFB disconnect.",
    automated: true,
    requiresInteractiveMacSession: true,
  },
  {
    id: "filevault-status-and-preboot-readiness",
    title: "FileVault authrestart & macOS 26+ pre-boot SSH readiness",
    category: "filevault",
    description:
      "Checks FileVault state, macOS version, architecture, Remote Login status, and whether native Apple Silicon pre-boot SSH unlock (apple_ssh_and_filevault) is available.",
    automated: true,
    requiresInteractiveMacSession: false,
  },
];
