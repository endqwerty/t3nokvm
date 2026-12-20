import CoreGraphics
import Foundation

func flagValue(_ args: [String], _ name: String) -> String? {
    guard let idx = args.firstIndex(of: name), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

func emitJSON<T: Encodable>(_ value: T) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    if let data = try? encoder.encode(value), let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

@main
struct T3NoKVMMacOSMain {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let cmd = args.first else {
            fputs("Usage: t3nokvm-macos <screenshot|display-size|inspect-prompts|inspect-focus|authorize-owner|click|move|scroll|type|key|virtual-display|watchdog|keychain-status|keychain-unlock|corehid-check>\n", stderr)
            exit(1)
        }

        do {
            switch cmd {
            case "screenshot":
                let maxWidth: Int?
                if let raw = flagValue(args, "--max-width"), let parsed = Int(raw), parsed > 0 {
                    maxWidth = parsed
                } else {
                    maxWidth = nil
                }
                let payload = try await ScreenCaptureHelper.captureMainDisplayBase64(maxWidth: maxWidth)
                emitJSON(payload)

            case "display-size":
                let size = CGDisplayBounds(CGMainDisplayID()).size
                emitJSON(["width": Int(size.width.rounded()), "height": Int(size.height.rounded())])

            case "inspect-prompts":
                let includeButtons = !args.contains("--no-buttons")
                let payload = AccessibilityInspector.inspect(includeButtons: includeButtons)
                emitJSON(payload)

            case "inspect-focus":
                let payload = AccessibilityInspector.inspectFocus()
                emitJSON(payload)

            case "authorize-owner":
                let reason = flagValue(args, "--reason") ?? "Authorize t3nokvm owner action"
                let res = await OwnerAuthenticator.authorize(reason: reason)
                emitJSON(res)
                if !res.authorized { exit(1) }

            case "move":
                let x = Double(flagValue(args, "--x") ?? "0") ?? 0
                let y = Double(flagValue(args, "--y") ?? "0") ?? 0
                CGEventDriver.move(x: x, y: y)
                print("{\"ok\":true}")

            case "click":
                let x = Double(flagValue(args, "--x") ?? "0") ?? 0
                let y = Double(flagValue(args, "--y") ?? "0") ?? 0
                let button = flagValue(args, "--button") ?? "left"
                let count = Int(flagValue(args, "--count") ?? "1") ?? 1
                CGEventDriver.click(x: x, y: y, button: button, count: count)
                print("{\"ok\":true}")

            case "scroll":
                let x = Double(flagValue(args, "--x") ?? "0") ?? 0
                let y = Double(flagValue(args, "--y") ?? "0") ?? 0
                let dy = Int32(flagValue(args, "--dy") ?? "0") ?? 0
                CGEventDriver.scroll(x: x, y: y, deltaY: dy)
                print("{\"ok\":true}")

            case "type":
                let inputData = FileHandle.standardInput.readDataToEndOfFile()
                let text = String(data: inputData, encoding: .utf8) ?? ""
                let pressEnter = args.contains("--enter")
                CGEventDriver.typeText(text, pressEnter: pressEnter)
                print("{\"ok\":true}")

            case "key":
                guard args.count >= 2 else {
                    fputs("Missing shortcut argument\n", stderr)
                    exit(1)
                }
                CGEventDriver.pressShortcut(args[1])
                print("{\"ok\":true}")

            case "virtual-display":
                let width = Int(flagValue(args, "--width") ?? "1920") ?? 1920
                let height = Int(flagValue(args, "--height") ?? "1080") ?? 1080
                let hiDpi = args.contains("--hidpi")
                try VirtualDisplayHost.run(width: width, height: height, hiDpi: hiDpi)

            case "watchdog":
                let interval = Double(flagValue(args, "--interval") ?? "2") ?? 2.0
                let enableVd = args.contains("--virtual-display")
                let width = Int(flagValue(args, "--width") ?? "1920") ?? 1920
                let height = Int(flagValue(args, "--height") ?? "1080") ?? 1080
                let hiDpi = args.contains("--hidpi")
                let enableWifiHeal = args.contains("--wifi-heal")
                let wifiDevice = flagValue(args, "--wifi-device")
                let wifiThreshold = Int(flagValue(args, "--wifi-fail-threshold") ?? "15") ?? 15
                AquaWatchdog.run(
                    intervalSeconds: interval,
                    enableVirtualDisplay: enableVd,
                    displayWidth: width,
                    displayHeight: height,
                    hiDpi: hiDpi,
                    enableWifiHeal: enableWifiHeal,
                    wifiDeviceOverride: wifiDevice,
                    wifiFailThreshold: wifiThreshold
                )

            case "keychain-status":
                let path = flagValue(args, "--path") ?? "~/Library/Keychains/login.keychain-db"
                emitJSON(KeychainService.status(path: path))

            case "keychain-unlock", "unlock-keychain":
                let path = flagValue(args, "--path") ?? "~/Library/Keychains/login.keychain-db"
                let res = KeychainService.unlockFromStdin(path: path)
                emitJSON(res)
                if !res.unlocked { exit(1) }

            case "corehid-check":
                emitJSON(CoreHIDProbe.check())

            default:
                fputs("Unknown subcommand: \(cmd)\n", stderr)
                exit(1)
            }
        } catch {
            fputs("Error: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }
}
