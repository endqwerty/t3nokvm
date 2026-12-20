import Foundation
import LocalAuthentication

struct OwnerAuthPayload: Codable {
    let authorized: Bool
    let mechanism: String
    let reason: String
    let error: String?
}

enum OwnerAuthenticator {
    private static let promptPrefix = "t3nokvm owner approval: "
    private static let maxReasonLength = 160

    static func sanitizeReason(_ raw: String) -> String {
        let strippedScalars = raw.unicodeScalars.filter { scalar in
            !CharacterSet.controlCharacters.contains(scalar)
        }
        var cleaned = ""
        cleaned.unicodeScalars.append(contentsOf: strippedScalars)
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.count > maxReasonLength {
            cleaned = String(cleaned.prefix(maxReasonLength))
        }
        return promptPrefix + cleaned
    }

    static func authorize(reason: String) async -> OwnerAuthPayload {
        let safeReason = sanitizeReason(reason)
        let context = LAContext()
        var canEvalError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &canEvalError) else {
            return OwnerAuthPayload(
                authorized: false,
                mechanism: "deviceOwnerAuthentication",
                reason: safeReason,
                error: canEvalError?.localizedDescription ?? "Device owner authentication unavailable"
            )
        }

        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: safeReason) { success, evalError in
                if success {
                    continuation.resume(
                        returning: OwnerAuthPayload(
                            authorized: true,
                            mechanism: "deviceOwnerAuthentication",
                            reason: safeReason,
                            error: nil
                        )
                    )
                } else {
                    continuation.resume(
                        returning: OwnerAuthPayload(
                            authorized: false,
                            mechanism: "deviceOwnerAuthentication",
                            reason: safeReason,
                            error: evalError?.localizedDescription ?? "Owner authentication failed"
                        )
                    )
                }
            }
        }
    }
}
