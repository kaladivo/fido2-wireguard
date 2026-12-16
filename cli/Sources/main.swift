import Foundation
import CryptoKit

func enrollmentToken(for kind: SecurityKey) throws -> String {
    let ssh = Process(), output = Pipe()
    ssh.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
    ssh.arguments = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "fidovpn-admin", "/usr/local/sbin/fidovpn-enroll"]
    if kind == .trezor { ssh.arguments?.append("trezor") }
    ssh.standardOutput = output
    try ssh.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    ssh.waitUntilExit()
    let token = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard ssh.terminationStatus == 0, token.hasPrefix(kind.tokenPrefix),
          token.count == 64 + kind.tokenPrefix.count, token.suffix(64).allSatisfy(\.isHexDigit) else {
        throw Failure("Could not request a one-time enrollment code from the gateway.")
    }
    return token
}

func authorize(enroll: Bool, keyNumber: Int? = nil) throws {
    if !enroll { try API.checkPin() }
    let enrolled = try gatewayStatus().enrolled
    if enroll && enrolled { throw Failure("This gateway already has a key. Use generate and add-key for another.") }
    if !enroll && !enrolled { throw Failure("Run ./fidovpn enroll first.") }
    let key = Curve25519.KeyAgreement.PrivateKey()
    let path = enroll ? "enroll" : "connect"
    let credentialRequest = try SecurityKey.authenticate(enroll: enroll) { kind in
        let input = enroll ? ["token": try enrollmentToken(for: kind)] :
            ["publicKey": key.publicKey.rawRepresentation.base64EncodedString()]
        var challenge: Challenge = try API.post(path + "/start", input)
        if let keyNumber { try challenge.selectKey(keyNumber) }
        return challenge
    }
    if enroll {
        let reply: Success = try API.post("enroll/finish", credentialRequest)
        guard reply.ok else { throw Failure("Enrollment failed.") }
        print("Security key enrolled. Run ./fidovpn connect to open the tunnel.")
        return
    }

    let grant: Grant = try API.post("connect/finish", credentialRequest)
    defer {
        do {
            try API.revoke(grant)
            print("Access revoked.")
        } catch {
            if Int(Date().timeIntervalSince1970) >= grant.expiresAt {
                print("The five-minute grant has ended.")
            } else {
                print("Revocation unconfirmed. The server independently expires access after five minutes.")
            }
        }
    }
    try Tunnel.run(keys: key.rawRepresentation + grant.validate(), expiresAt: grant.expiresAt)
}

let usage = """
Usage: ./fidovpn <command>
  status                    Check gateway, enrollment and USB security key detection
  generate FILE             Create a public FIDO2 registration offline
  add-key FILE FINGERPRINT  Import it using administrator SSH access
  enroll                    Register the first key directly using SSH
  connect [KEY_NUMBER]      Connect for up to five minutes (Ctrl-C to disconnect)
                            Key numbers start at 1 in registration order. Default: try all.
"""
do {
    let args = Array(CommandLine.arguments.dropFirst())
    switch (args.first, args.count) {
    case ("generate", 2): try Registration.generate(path: args[1])
    case ("add-key", 3): try Registration.add(path: args[1], expected: args[2])
    case ("status", 1):
        let state = try gatewayStatus()
        let count = state.keyCount ?? (state.enrolled ? 1 : 0)
        print("\(API.domain) reachable · \(count) security key\(count == 1 ? "" : "s") enrolled")
        do {
            try SecurityKey.withDetectedKey { kind, _ in
                print("USB · \(kind == .trezor ? "Trezor" : "YubiKey") FIDO2 interface detected")
            }
        } catch { print("USB · \(error.localizedDescription)") }
    case ("enroll", 1): try authorize(enroll: true)
    case ("connect", 1): try authorize(enroll: false)
    case ("connect", 2):
        guard let number = Int(args[1]), number > 0 else { throw Failure("Key numbers start at 1.") }
        try authorize(enroll: false, keyNumber: number)
    case (nil, 0), ("help", 1), ("--help", 1), ("-h", 1): print(usage)
    default: throw Failure(usage)
    }
} catch {
    FileHandle.standardError.write(Data("fidovpn: \(error.localizedDescription)\n".utf8))
    exit(1)
}
