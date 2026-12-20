import AppKit
import ApplicationServices
import CoreGraphics
import Darwin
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
    let available: Bool
    let hasProtectedPrompt: Bool
    let prompts: [DetectedPromptInfo]
    let error: String?
}

struct FocusInspectionPayload: Codable {
    let available: Bool
    let frontmostApp: String
    let frontmostPid: Int32
    let focusedRole: String
    let isSecureTextField: Bool
    let ownedByProtectedAuth: Bool
    let error: String?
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

    private static let protectedAuthOwners: Set<String> = [
        "SecurityAgent",
        "loginwindow",
        "CoreServicesUIAgent",
        "UserNotificationCenter",
        "LocalAuthenticationUIAgent",
        "CoreAuthUI",
        "AuthenticationServicesAgent",
    ]

    private static func processNames(for pid: pid_t) -> [String] {
        var names: [String] = []
        if let running = NSRunningApplication(processIdentifier: pid) {
            if let localized = running.localizedName, !localized.isEmpty {
                names.append(localized)
            }
            if let execName = running.executableURL?.lastPathComponent, !execName.isEmpty {
                names.append(execName)
            }
        }
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let len = proc_name(pid, &buf, UInt32(buf.count))
        if len > 0 {
            let procName = String(cString: buf)
            if !procName.isEmpty {
                names.append(procName)
            }
        }
        return names
    }

    static func inspect() -> PromptInspectionPayload {
        let options: CGWindowListOption = [.optionOnScreenOnly]
        guard let windowList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
            return PromptInspectionPayload(
                source: "t3nokvm-macos-helper",
                available: false,
                hasProtectedPrompt: false,
                prompts: [],
                error: "CGWindowListCopyWindowInfo returned nil"
            )
        }

        var prompts: [DetectedPromptInfo] = []
        var buttonCache: [pid_t: [PromptButtonInfo]] = [:]

        for win in windowList {
            let owner = win[kCGWindowOwnerName as String] as? String ?? ""
            let title = win[kCGWindowName as String] as? String ?? ""
            let layer = win[kCGWindowLayer as String] as? Int ?? 0
            let pid = pid_t(win[kCGWindowOwnerPID as String] as? Int32 ?? 0)

            guard let boundsDict = win[kCGWindowBounds as String] as? [String: Any],
                  let x = boundsDict["X"] as? Double,
                  let y = boundsDict["Y"] as? Double,
                  let width = boundsDict["Width"] as? Double,
                  let height = boundsDict["Height"] as? Double,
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
            available: true,
            hasProtectedPrompt: !prompts.isEmpty,
            prompts: prompts,
            error: nil
        )
    }

    static func inspectFocus() -> FocusInspectionPayload {
        let frontmost = NSWorkspace.shared.frontmostApplication
        var appName = frontmost?.localizedName ?? frontmost?.executableURL?.lastPathComponent ?? ""
        var appPid: Int32 = frontmost?.processIdentifier ?? 0
        var candidateNames: Set<String> = []
        if let localized = frontmost?.localizedName, !localized.isEmpty {
            candidateNames.insert(localized)
        }
        if let execName = frontmost?.executableURL?.lastPathComponent, !execName.isEmpty {
            candidateNames.insert(execName)
        }

        guard AXIsProcessTrusted() else {
            return FocusInspectionPayload(
                available: false,
                frontmostApp: appName,
                frontmostPid: appPid,
                focusedRole: "",
                isSecureTextField: false,
                ownedByProtectedAuth: false,
                error: "Accessibility permission (AXIsProcessTrusted) is not granted"
            )
        }

        let systemWide = AXUIElementCreateSystemWide()
        var focusedAppElement: AXUIElement?
        var focusedAppRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(systemWide, kAXFocusedApplicationAttribute as CFString, &focusedAppRef) == .success,
           let ref = focusedAppRef,
           CFGetTypeID(ref) == AXUIElementGetTypeID()
        {
            let axApp = unsafeBitCast(ref, to: AXUIElement.self)
            focusedAppElement = axApp
            var axPid: pid_t = 0
            if AXUIElementGetPid(axApp, &axPid) == .success, axPid > 0 {
                appPid = axPid
                candidateNames.removeAll()
                let resolved = processNames(for: axPid)
                for n in resolved {
                    candidateNames.insert(n)
                }
                if let first = resolved.first {
                    appName = first
                }
                var titleRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(axApp, kAXTitleAttribute as CFString, &titleRef) == .success,
                   let axTitle = titleRef as? String, !axTitle.isEmpty
                {
                    candidateNames.insert(axTitle)
                    if appName.isEmpty { appName = axTitle }
                }
            }
        }

        var focusedElRef: CFTypeRef?
        var elErr = AXUIElementCopyAttributeValue(systemWide, kAXFocusedUIElementAttribute as CFString, &focusedElRef)
        if elErr != .success, let axApp = focusedAppElement {
            elErr = AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedElRef)
        }

        guard elErr == .success,
              let elRef = focusedElRef,
              CFGetTypeID(elRef) == AXUIElementGetTypeID()
        else {
            return FocusInspectionPayload(
                available: false,
                frontmostApp: appName,
                frontmostPid: appPid,
                focusedRole: "",
                isSecureTextField: false,
                ownedByProtectedAuth: false,
                error: "Unable to query kAXFocusedUIElementAttribute (AXError \(elErr.rawValue))"
            )
        }

        let focusedElement = unsafeBitCast(elRef, to: AXUIElement.self)
        var elPid: pid_t = 0
        if AXUIElementGetPid(focusedElement, &elPid) == .success, elPid > 0 {
            appPid = elPid
            candidateNames.removeAll()
            let resolved = processNames(for: elPid)
            for n in resolved {
                candidateNames.insert(n)
            }
            if let first = resolved.first {
                appName = first
            }
        }

        var roleRef: CFTypeRef?
        let role = (AXUIElementCopyAttributeValue(focusedElement, kAXRoleAttribute as CFString, &roleRef) == .success)
            ? (roleRef as? String ?? "")
            : ""

        var subroleRef: CFTypeRef?
        let subrole = (AXUIElementCopyAttributeValue(focusedElement, kAXSubroleAttribute as CFString, &subroleRef) == .success)
            ? (subroleRef as? String ?? "")
            : ""

        let isSecureTextField =
            (role == "AXSecureTextField") ||
            (subrole == (kAXSecureTextFieldSubrole as String))

        let ownedByProtectedAuth = !candidateNames.isDisjoint(with: protectedAuthOwners)

        return FocusInspectionPayload(
            available: true,
            frontmostApp: appName,
            frontmostPid: appPid,
            focusedRole: subrole.isEmpty ? role : "\(role):\(subrole)",
            isSecureTextField: isSecureTextField,
            ownedByProtectedAuth: ownedByProtectedAuth,
            error: nil
        )
    }

    private static func collectButtons(for pid: pid_t) -> [PromptButtonInfo] {
        guard AXIsProcessTrusted() else { return [] }
        let app = AXUIElementCreateApplication(pid)
        var result: [PromptButtonInfo] = []
        walkAX(element: app, depth: 0, maxDepth: 8, out: &result)
        return result
    }

    private static func walkAX(element: AXUIElement, depth: Int, maxDepth: Int, out: inout [PromptButtonInfo]) {
        if depth > maxDepth { return }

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
               let posVal = posRef, let sizeVal = sizeRef
            {
                var pt = CGPoint.zero
                var sz = CGSize.zero
                AXValueGetValue(posVal as! AXValue, .cgPoint, &pt)
                AXValueGetValue(sizeVal as! AXValue, .cgSize, &sz)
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

        var childrenRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
           let children = childrenRef as? [AXUIElement]
        {
            for child in children {
                walkAX(element: child, depth: depth + 1, maxDepth: maxDepth, out: &out)
            }
        }
    }
}
