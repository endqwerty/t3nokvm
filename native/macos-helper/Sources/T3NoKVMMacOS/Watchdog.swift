import CoreGraphics
import Foundation

/// Persistent per-user Aqua LaunchAgent watchdog (`com.t3nokvm.watchdog`).
/// 1. Monitors `pboard` via an isolated subprocess with a strict 500ms deadline so the
///    watchdog itself never hangs; after 2 consecutive failures it restarts `pboard`.
/// 2. Optionally retains a LaunchAgent-owned `CGVirtualDisplay`.
/// 3. Optionally monitors network reachability (`--wifi-heal`) against the active default
///    gateway and bounces the Wi-Fi interface after sustained loss (with 120s cooldown)
///    to rescue wedged macOS Wi-Fi stacks without hardware intervention.
private struct WatchdogLogEvent: Codable {
    let timestamp: String
    let event: String
    let detail: String
}

enum AquaWatchdog {
    static func run(
        intervalSeconds: Double,
        enableVirtualDisplay: Bool,
        displayWidth: Int,
        displayHeight: Int,
        hiDpi: Bool,
        enableWifiHeal: Bool,
        wifiDeviceOverride: String?,
        wifiFailThreshold: Int
    ) -> Never {
        var virtualDisplayRef: NSObject? = nil
        if enableVirtualDisplay {
            do {
                virtualDisplayRef = try VirtualDisplayHost.createRetainedDisplay(
                    width: displayWidth,
                    height: displayHeight,
                    hiDpi: hiDpi
                )
            } catch {
                logEvent("virtual_display_error", detail: error.localizedDescription)
            }
        }

        let wifiDevice = wifiDeviceOverride ?? detectWifiDevice() ?? "en0"
        let threshold = max(3, wifiFailThreshold)

        var pboardFailures = 0
        var lastPboardRecovery = Date.distantPast
        var wifiFailures = 0
        var lastWifiHeal = Date.distantPast

        let queue = DispatchQueue(label: "com.t3nokvm.watchdog.timer")
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1.0, repeating: max(1.0, intervalSeconds))

        timer.setEventHandler {
            // --- 1. pboard health probe ---
            let healthy = probePasteboard(timeoutSeconds: 0.5)
            if healthy {
                if pboardFailures > 0 {
                    logEvent("pboard_healthy", detail: "Recovered after \(pboardFailures) failed probe(s)")
                }
                pboardFailures = 0
            } else {
                pboardFailures += 1
                logEvent("pboard_probe_failed", detail: "consecutiveFailures=\(pboardFailures)")
                let sinceLast = Date().timeIntervalSince(lastPboardRecovery)
                if pboardFailures >= 2 && sinceLast >= 5.0 {
                    lastPboardRecovery = Date()
                    logEvent("pboard_recovering", detail: "Restarting hung pboard daemon")
                    _ = runQuickProcess("/usr/bin/killall", ["-9", "pboard"], timeoutSeconds: 1.0)
                    Thread.sleep(forTimeInterval: 0.6)
                    let postOk = probePasteboard(timeoutSeconds: 1.0)
                    logEvent(
                        postOk ? "pboard_recovered" : "pboard_recovery_degraded",
                        detail: "postCheck=\(postOk)"
                    )
                    if postOk { pboardFailures = 0 }
                }
            }

            // --- 2. Optional Wi-Fi self-heal probe ---
            if enableWifiHeal {
                let targetHost = detectDefaultGateway() ?? "1.1.1.1"
                let netOk = probeNetwork(host: targetHost, timeoutSeconds: 0.8)
                if netOk {
                    if wifiFailures > 0 {
                        logEvent("wifi_healthy", detail: "Gateway \(targetHost) reachable after \(wifiFailures) miss(es)")
                    }
                    wifiFailures = 0
                } else {
                    wifiFailures += 1
                    if wifiFailures == 1 || wifiFailures % 5 == 0 {
                        logEvent("wifi_probe_failed", detail: "host=\(targetHost) consecutiveFailures=\(wifiFailures)/\(threshold)")
                    }
                    let sinceHeal = Date().timeIntervalSince(lastWifiHeal)
                    if wifiFailures >= threshold && sinceHeal >= 120.0 {
                        lastWifiHeal = Date()
                        logEvent("wifi_healing", detail: "Bouncing Wi-Fi device \(wifiDevice)")
                        _ = runQuickProcess("/usr/sbin/networksetup", ["-setairportpower", wifiDevice, "off"], timeoutSeconds: 3.0)
                        Thread.sleep(forTimeInterval: 2.0)
                        _ = runQuickProcess("/usr/sbin/networksetup", ["-setairportpower", wifiDevice, "on"], timeoutSeconds: 3.0)
                        Thread.sleep(forTimeInterval: 4.0)
                        let postTarget = detectDefaultGateway() ?? "1.1.1.1"
                        let postNet = probeNetwork(host: postTarget, timeoutSeconds: 1.5)
                        logEvent(
                            postNet ? "wifi_recovered" : "wifi_heal_waiting",
                            detail: "device=\(wifiDevice) host=\(postTarget) reachable=\(postNet)"
                        )
                        if postNet { wifiFailures = 0 }
                    }
                }
            }
        }

        logEvent(
            "watchdog_started",
            detail: "interval=\(intervalSeconds)s virtualDisplay=\(virtualDisplayRef != nil) wifiHeal=\(enableWifiHeal) wifiDevice=\(wifiDevice) wifiThreshold=\(threshold)"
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

    private static func probeNetwork(host: String, timeoutSeconds: Double) -> Bool {
        return runQuickProcess("/sbin/ping", ["-c", "1", "-W", "500", "--", host], timeoutSeconds: timeoutSeconds) == 0
    }

    private static func detectDefaultGateway() -> String? {
        guard let out = runCaptureOutput("/sbin/route", ["-n", "get", "default"], timeoutSeconds: 0.8) else {
            return nil
        }
        for line in out.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                let gw = trimmed.replacingOccurrences(of: "gateway:", with: "").trimmingCharacters(in: .whitespaces)
                if !gw.isEmpty { return gw }
            }
        }
        return nil
    }

    private static func detectWifiDevice() -> String? {
        guard let out = runCaptureOutput("/usr/sbin/networksetup", ["-listallhardwareports"], timeoutSeconds: 1.5) else {
            return nil
        }
        let lines = out.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        for idx in 0..<lines.count {
            if lines[idx] == "Hardware Port: Wi-Fi" || lines[idx] == "Hardware Port: AirPort" {
                if idx + 1 < lines.count && lines[idx + 1].hasPrefix("Device: ") {
                    return lines[idx + 1].replacingOccurrences(of: "Device: ", with: "").trimmingCharacters(in: .whitespaces)
                }
            }
        }
        return nil
    }

    private static func runCaptureOutput(_ path: String, _ args: [String], timeoutSeconds: Double) -> String? {
        let proc = Process()
        let pipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice

        final class DataBox: @unchecked Sendable {
            var data = Data()
        }
        let box = DataBox()
        let readGroup = DispatchGroup()
        let sema = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in sema.signal() }

        do {
            try proc.run()
        } catch {
            return nil
        }

        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            box.data = pipe.fileHandleForReading.readDataToEndOfFile()
            readGroup.leave()
        }

        if sema.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            proc.terminate()
            usleep(50_000)
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            _ = readGroup.wait(timeout: .now() + 0.5)
            return nil
        }
        _ = readGroup.wait(timeout: .now() + 0.5)
        guard proc.terminationStatus == 0 else { return nil }
        return String(data: box.data, encoding: .utf8)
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
        let payload = WatchdogLogEvent(timestamp: ts, event: event, detail: detail)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(payload), let line = String(data: data, encoding: .utf8) {
            print(line)
            fflush(stdout)
        }
    }
}
