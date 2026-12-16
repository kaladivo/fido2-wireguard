import Foundation
import CryptoKit

struct Registration: Encodable {
    let device: String
    let nonce: String
    let credential: Credential

    static func challenge(device: String, nonce: String) -> Challenge {
        let message = Data("fidovpn/add-key/v1:\(device):\(nonce)".utf8)
        return Challenge(id: device, challenge: Data(SHA256.hash(data: message)).base64URL,
                         userId: nonce, credentialId: nil)
    }

    static func fingerprint(device: String, data: Data) -> String {
        device + ":" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func generate(path: String) throws {
        try API.checkDomain()
        let file = URL(fileURLWithPath: path)
        guard !FileManager.default.fileExists(atPath: file.path) else {
            throw Failure("File already exists. Choose a new filename.")
        }
        let nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).base64URL }
        let result = try SecurityKey.authenticate(enroll: true) { kind in
            challenge(device: kind.rawValue, nonce: nonce)
        }
        let registration = Registration(device: result.id, nonce: nonce, credential: result.credential)
        let data = try JSONEncoder().encode(registration)
        try data.write(to: file, options: .withoutOverwriting)
        print("Saved public registration to \(file.path)")
        print("Send this fingerprint separately to the administrator:")
        print(fingerprint(device: result.id, data: data))
    }

    static func add(path: String, expected: String) throws {
        let file = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? file.close() }
        guard let data = try file.read(upToCount: 32769), data.count <= 32768,
              SecurityKey.allCases.contains(where: { fingerprint(device: $0.rawValue, data: data) == expected })
        else { throw Failure("Invalid file or fingerprint mismatch. No data sent.") }
        let ssh = Process(), input = Pipe()
        ssh.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        ssh.arguments = ["-T", "-o", "ConnectTimeout=10", "fidovpn-admin", "/usr/local/sbin/fidovpn-add-key", expected]
        ssh.standardInput = input
        try ssh.run()
        try input.fileHandleForWriting.write(contentsOf: data)
        try input.fileHandleForWriting.close()
        ssh.waitUntilExit()
        guard ssh.terminationStatus == 0 else { throw Failure("Key import failed.") }
    }
}
