import Foundation
import LocalAuthentication

struct OwnerAuthPayload: Codable {
    let authorized: Bool
    let mechanism: String
    let reason: String
    let error: String?
}

enum OwnerAuthenticator {
    static func authorize(reason: String) async -> OwnerAuthPayload {
        let context = LAContext()
        var canEvalError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &canEvalError) else {
            return OwnerAuthPayload(
                authorized: false,
                mechanism: "deviceOwnerAuthentication",
                reason: reason,
                error: canEvalError?.localizedDescription ?? "Device owner authentication unavailable"
            )
        }

        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, evalError in
                if success {
                    continuation.resume(
                        returning: OwnerAuthPayload(
                            authorized: true,
                            mechanism: "deviceOwnerAuthentication",
                            reason: reason,
                            error: nil
                        )
                    )
                } else {
                    continuation.resume(
                        returning: OwnerAuthPayload(
                            authorized: false,
                            mechanism: "deviceOwnerAuthentication",
                            reason: reason,
                            error: evalError?.localizedDescription ?? "Owner authentication failed"
                        )
                    )
                }
            }
        }
    }
}
