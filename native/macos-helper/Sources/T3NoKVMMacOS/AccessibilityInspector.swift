import ApplicationServices
import CoreGraphics
import Foundation

struct PromptButtonInfo: Codable {
    let title: String
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct RectInfo: Codable {
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct DetectedPromptInfo: Codable {
    let kind: String
    let ownerName: String
    let windowTitle: String
    let pid: Int32
    let bounds: RectInfo
    let buttons: [PromptButtonInfo]
    let requiresElevatedBackend: Bool
}

struct PromptInspectionPayload: Codable {
    let source: String
    let axTrusted: Bool
    let hasProtectedPrompt: Bool
    let prompts: [DetectedPromptInfo]
}

enum AccessibilityInspector {
    private static let protectedOwners: [String: String] = [
        "SecurityAgent": "security-agent",
        "CoreServicesUIAgent": "tcc-consent",
        "UserNotificationCenter": "tcc-consent",
        "universalAccessAuthWarn": "tcc-consent",
        "CoreAuthUI": "security-agent",
        "LocalAuthenticationUIAgent": "security-agent",
        "AuthenticationServicesAgent": "security-agent",
        "loginwindow": "loginwindow",
        "Keychain Circle Notification": "keychain",
    ]

    static func inspect() -> PromptInspectionPayload {
        let trusted = AXIsProcessTrusted()
        let options: CGWindowListOption = [.optionOnScreenOnly]
        guard let windowList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
            return PromptInspectionPayload(source: "t3nokvm-macos-helper", axTrusted: trusted, hasProtectedPrompt: false, prompts: [])
        }

        var prompts: [DetectedPromptInfo] = []
        var buttonCache: [pid_t: [PromptButtonInfo]] = [:]

        for win in windowList {
            let owner = win[kCGWindowOwnerName as String] as? String ?? ""
            let title = win[kCGWindowName as String] as? String ?? ""
            let layer = win[kCGWindowLayer as String] as? Int ?? 0
            let pid = pid_t(win[kCGWindowOwnerPID as String] as? Int32 ?? 0)

            guard let boundsDict = win[kCGWindowBounds as String] as? [String: Any],
                  let x = (boundsDict["X"] as? NSNumber)?.doubleValue,
                  let y = (boundsDict["Y"] as? NSNumber)?.doubleValue,
                  let width = (boundsDict["Width"] as? NSNumber)?.doubleValue,
                  let height = (boundsDict["Height"] as? NSNumber)?.doubleValue,
                  width > 80, height > 40
            else {
                continue
            }

            var kind = protectedOwners[owner]
            if kind == nil && (owner == "System Settings" || owner == "System Preferences") {
                let lower = title.lowercased()
                if lower.contains("privacy") || lower.contains("security") || lower.contains("accessibility")
                    || lower.contains("screen") || lower.contains("disk") || lower.contains("extensions")
                {
                    kind = "system-settings-privacy"
                }
            }

            if kind == "security-agent" && title.lowercased().contains("keychain") {
                kind = "keychain"
            }

            if kind == "loginwindow" && layer < 0 {
                continue
            }

            guard let resolvedKind = kind else { continue }

            let buttons: [PromptButtonInfo]
            if let cached = buttonCache[pid] {
                buttons = cached
            } else {
                let found = collectButtons(for: pid)
                buttonCache[pid] = found
                buttons = found
            }

            let windowButtons = buttons.filter { btn in
                btn.x >= x - 4 && btn.x <= x + width + 4 && btn.y >= y - 4 && btn.y <= y + height + 4
            }

            prompts.append(
                DetectedPromptInfo(
                    kind: resolvedKind,
                    ownerName: owner,
                    windowTitle: title,
                    pid: pid,
                    bounds: RectInfo(x: x, y: y, width: width, height: height),
                    buttons: windowButtons,
                    requiresElevatedBackend: true
                )
            )
        }

        return PromptInspectionPayload(
            source: "t3nokvm-macos-helper",
            axTrusted: trusted,
            hasProtectedPrompt: !prompts.isEmpty,
            prompts: prompts
        )
    }

    private static let maxVisitedNodes = 500

    private static func collectButtons(for pid: pid_t) -> [PromptButtonInfo] {
        guard AXIsProcessTrusted() else { return [] }
        let app = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(app, 1.5)
        var result: [PromptButtonInfo] = []
        var visited = 0
        walkAX(element: app, depth: 0, maxDepth: 8, visited: &visited, out: &result)
        return result
    }

    private static func walkAX(
        element: AXUIElement,
        depth: Int,
        maxDepth: Int,
        visited: inout Int,
        out: inout [PromptButtonInfo]
    ) {
        if depth > maxDepth || visited >= maxVisitedNodes { return }
        visited += 1

        var roleRef: CFTypeRef?
        let role = (AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &roleRef) == .success)
            ? (roleRef as? String ?? "")
            : ""

        if role == kAXButtonRole as String || role == kAXCheckBoxRole as String {
            var titleRef: CFTypeRef?
            var descRef: CFTypeRef?
            let title = (AXUIElementCopyAttributeValue(element, kAXTitleAttribute as CFString, &titleRef) == .success)
                ? (titleRef as? String ?? "")
                : ""
            let desc = (AXUIElementCopyAttributeValue(element, kAXDescriptionAttribute as CFString, &descRef) == .success)
                ? (descRef as? String ?? "")
                : ""
            let label = !title.isEmpty ? title : desc

            var posRef: CFTypeRef?
            var sizeRef: CFTypeRef?
            if !label.isEmpty,
               AXUIElementCopyAttributeValue(element, kAXPositionAttribute as CFString, &posRef) == .success,
               AXUIElementCopyAttributeValue(element, kAXSizeAttribute as CFString, &sizeRef) == .success,
               let posVal = posRef,
               let sizeVal = sizeRef,
               CFGetTypeID(posVal) == AXValueGetTypeID(),
               CFGetTypeID(sizeVal) == AXValueGetTypeID()
            {
                let posAX = posVal as! AXValue
                let sizeAX = sizeVal as! AXValue
                var pt = CGPoint.zero
                var sz = CGSize.zero
                if AXValueGetValue(posAX, .cgPoint, &pt), AXValueGetValue(sizeAX, .cgSize, &sz) {
                    out.append(
                        PromptButtonInfo(
                            title: label,
                            x: pt.x + sz.width / 2.0,
                            y: pt.y + sz.height / 2.0,
                            width: sz.width,
                            height: sz.height
                        )
                    )
                }
            }
        }

        var childrenRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
           let children = childrenRef as? [AXUIElement]
        {
            for child in children {
                if visited >= maxVisitedNodes { break }
                walkAX(element: child, depth: depth + 1, maxDepth: maxDepth, visited: &visited, out: &out)
            }
        }
    }
}
