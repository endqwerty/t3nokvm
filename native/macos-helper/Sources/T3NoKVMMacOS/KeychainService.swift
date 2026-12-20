import Foundation
import Security

struct KeychainStatusPayload: Codable {
    let path: String
    let unlocked: Bool
    let readable: Bool
    let writable: Bool
    let statusCode: Int32
    let statusFlags: UInt32
}

struct KeychainUnlockPayload: Codable {
    let path: String
    let unlocked: Bool
    let statusCode: Int32
    let message: String
}

enum KeychainService {
    private static func expandPath(_ raw: String) -> String {
        return (raw as NSString).expandingTildeInPath
    }

    static func status(path rawPath: String) -> KeychainStatusPayload {
        let path = expandPath(rawPath)
        var kc: SecKeychain?
        let openStatus = SecKeychainOpen(path, &kc)
        guard openStatus == errSecSuccess, let keychain = kc else {
            return KeychainStatusPayload(
                path: path,
                unlocked: false,
                readable: false,
                writable: false,
                statusCode: openStatus,
                statusFlags: 0
            )
        }

        var flags: SecKeychainStatus = 0
        let getStatus = SecKeychainGetStatus(keychain, &flags)
        let unlocked = (flags & kSecUnlockStateStatus) != 0
        let readable = (flags & kSecReadPermStatus) != 0
        let writable = (flags & kSecWritePermStatus) != 0

        return KeychainStatusPayload(
            path: path,
            unlocked: getStatus == errSecSuccess && unlocked,
            readable: readable,
            writable: writable,
            statusCode: getStatus,
            statusFlags: flags
        )
    }

    /// Unlocks a file-based macOS Keychain reading the password strictly from stdin in memory
    /// so the secret never appears in `ps` / process argv.
    static func unlockFromStdin(path rawPath: String) -> KeychainUnlockPayload {
        let path = expandPath(rawPath)
        let rawData = FileHandle.standardInput.readDataToEndOfFile()
        var password = String(data: rawData, encoding: .utf8) ?? ""
        while password.hasSuffix("\n") || password.hasSuffix("\r") {
            password.removeLast()
        }

        var kc: SecKeychain?
        let openStatus = SecKeychainOpen(path, &kc)
        guard openStatus == errSecSuccess, let keychain = kc else {
            return KeychainUnlockPayload(
                path: path,
                unlocked: false,
                statusCode: openStatus,
                message: "SecKeychainOpen failed with OSStatus \(openStatus)"
            )
        }

        let unlockStatus: OSStatus = password.withCString { cstr in
            let len = UInt32(strlen(cstr))
            return SecKeychainUnlock(keychain, len, cstr, true)
        }

        if unlockStatus == errSecSuccess {
            return KeychainUnlockPayload(
                path: path,
                unlocked: true,
                statusCode: 0,
                message: "Keychain unlocked cleanly via SecKeychainUnlock (stdin, zero argv exposure)."
            )
        }

        return KeychainUnlockPayload(
            path: path,
            unlocked: false,
            statusCode: unlockStatus,
            message: "SecKeychainUnlock failed with OSStatus \(unlockStatus)"
        )
    }
}
