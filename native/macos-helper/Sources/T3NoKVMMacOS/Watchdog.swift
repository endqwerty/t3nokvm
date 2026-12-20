import CoreGraphics
import Foundation

/// Persistent per-user Aqua LaunchAgent watchdog (`com.t3nokvm.watchdog`).
/// Monitors `pboard` via an isolated subprocess with a strict 500ms deadline so the
/// watchdog itself never hangs; after 2 consecutive failures it restarts `pboard`
/// and verifies recovery within seconds before remote Screen Sharing stalls.
enum AquaWatchdog {
    static func run(
        intervalSeconds: Double,
        enableVirtualDisplay: Bool,
        displayWidth: Int,
        displayHeight: Int,
        hiDpi: Bool
    ) -> Never {
        var virtualDisplayRef: NSObject? = nil
        if enableVirtualDisplay {
            virtualDisplayRef = try? VirtualDisplayHost.createRetainedDisplay(
                width: displayWidth,
                height: displayHeight,
                hiDpi: hiDpi
            )
        }

        var consecutiveFailures = 0
        var lastRecoveryTime = Date.distantPast
        let queue = DispatchQueue(label: "com.t3nokvm.watchdog.timer")
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1.0, repeating: max(1.0, intervalSeconds))

        timer.setEventHandler {
            let healthy = probePasteboard(timeoutSeconds: 0.5)
            if healthy {
                if consecutiveFailures > 0 {
                    logEvent("pboard_healthy", detail: "Recovered after \(consecutiveFailures) failed probe(s)")
                }
                consecutiveFailures = 0
                return
            }

            consecutiveFailures += 1
            logEvent("pboard_probe_failed", detail: "consecutiveFailures=\(consecutiveFailures)")

            let sinceLast = Date().timeIntervalSince(lastRecoveryTime)
            if consecutiveFailures >= 2 && sinceLast >= 5.0 {
                lastRecoveryTime = Date()
                logEvent("pboard_recovering", detail: "Restarting hung pboard daemon")
                _ = runQuickProcess("/usr/bin/killall", ["-9", "pboard"], timeoutSeconds: 1.0)
                Thread.sleep(forTimeInterval: 0.6)
                let postOk = probePasteboard(timeoutSeconds: 1.0)
                logEvent(
                    postOk ? "pboard_recovered" : "pboard_recovery_degraded",
                    detail: "postCheck=\(postOk)"
                )
                if postOk {
                    consecutiveFailures = 0
                }
            }
        }

        logEvent(
            "watchdog_started",
            detail: "interval=\(intervalSeconds)s virtualDisplay=\(virtualDisplayRef != nil)"
        )
        timer.resume()

        withExtendedLifetime((timer, virtualDisplayRef)) {
            RunLoop.main.run()
        }
        exit(0)
    }

    private static func probePasteboard(timeoutSeconds: Double) -> Bool {
        return runQuickProcess("/usr/bin/pbpaste", [], timeoutSeconds: timeoutSeconds) == 0
    }

    private static func runQuickProcess(_ path: String, _ args: [String], timeoutSeconds: Double) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice

        let sema = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in sema.signal() }

        do {
            try proc.run()
        } catch {
            return -1
        }

        let waitResult = sema.wait(timeout: .now() + timeoutSeconds)
        if waitResult == .timedOut {
            proc.terminate()
            usleep(50_000)
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            return 124
        }
        return proc.terminationStatus
    }

    private static func logEvent(_ event: String, detail: String) {
        let ts = ISO8601DateFormatter().string(from: Date())
        print("{\"timestamp\":\"\(ts)\",\"event\":\"\(event)\",\"detail\":\"\(detail)\"}")
        fflush(stdout)
    }
}
