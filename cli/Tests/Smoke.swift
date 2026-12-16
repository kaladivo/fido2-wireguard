import Foundation
import CryptoKit

@main
struct Smoke {
    @MainActor static func main() throws {
        precondition(SecurityKey(vendor: 0x1209, product: 0x53c1) == .trezor)
        precondition(SecurityKey(vendor: 0x1209, product: 0x53c0) == nil)
        precondition(SecurityKey(vendor: 0x1050, product: 0x0407) == .yubikey)
        precondition(SecurityKey.detectionError(count: 0, wallet: true, hid: false).contains("Universal firmware"))
        precondition(SecurityKey.detectionError(count: 0, wallet: true, hid: true).contains("HID"))
        precondition(SecurityKey.detectionError(count: 0, wallet: false, hid: false).contains("No supported"))
        precondition(SecurityKey.detectionError(count: 2, wallet: true, hid: true).contains("Multiple"))
        precondition(SecurityKey.trezor.tokenPrefix == "trezor:")
        precondition(SecurityKey.trezor.acceptsCertificateLength(0))
        precondition(!SecurityKey.trezor.acceptsCertificateLength(512))
        precondition(!SecurityKey.yubikey.acceptsCertificateLength(0))
        precondition(SecurityKey.yubikey.acceptsCertificateLength(512))
        print("PASS  USB device selection and separate attestation requirements")
        let bytes = Data([0, 255, 254, 1])
        let decoded = try Data(base64URL: bytes.base64URL)
        precondition(bytes.base64URL == "AP_-AQ" && bytes == decoded)
        let challenge = Challenge(id: "test", challenge: "test", userId: nil, credentialId: nil)
        let wire = try JSONEncoder().encode(Finish(id: challenge.id, credential: Credential(id: "AQ", response: [:])))
        let reply = try JSONSerialization.jsonObject(with: wire) as? [String: Any]
        let payload = reply?["credential"] as? [String: Any]
        precondition(payload?["id"] as? String == "AQ" && payload?["rawId"] as? String == "AQ")
        precondition(payload?["type"] as? String == "public-key")

        let nonce = Data(repeating: 0, count: 32).base64URL
        let offline = Registration.challenge(device: "trezor", nonce: nonce)
        precondition(offline.challenge == "qZd0tDhYpBGthDb8dQuofceQ68dS5QzhHjHxelfmPy0")
        precondition(Registration.fingerprint(device: "trezor", data: Data("{}".utf8)) ==
                     "trezor:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
        let old = Challenge(id: "test", challenge: "test", userId: nil, credentialId: "AQ")
        precondition(old.allowedIDs == ["AQ"])
        let multiple = #"{"id":"test","challenge":"test","credentialId":"AQ","credentialIds":["AQ","Ag"]}"#
        var decodedChallenge = try JSONDecoder().decode(Challenge.self, from: Data(multiple.utf8))
        precondition(decodedChallenge.allowedIDs == ["AQ", "Ag"])
        precondition((try? decodedChallenge.selectKey(3)) == nil)
        try decodedChallenge.selectKey(2)
        precondition(decodedChallenge.allowedIDs == ["Ag"])
        print("PASS  offline registration challenge, fingerprint and multiple allowed credentials")

        let helper = FileManager.default.currentDirectoryPath + "/build/tunnel"
        let command = Tunnel.command(helper: helper, expiresAt: Int(Date().timeIntervalSince1970) + 60)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        let errors = Pipe()
        process.standardError = errors
        process.arguments = ["-c", command]
        precondition(geteuid() != 0, "Smoke tests must run as an unprivileged user.")
        try process.run()
        process.waitUntilExit()
        let detail = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        precondition(process.terminationStatus != 0 && detail.contains("start from ./fidovpn connect"), detail)
        print("PASS  credential encoding, helper integrity check, refusal without privileges")

        if CommandLine.arguments.contains("--live") {
            let status = try gatewayStatus()
            if let count = status.keyCount { precondition(status.enrolled == (count > 0)) }
            do {
                let _: Success = try API.post("disconnect", ["disconnectToken": ""])
                fatalError("Gateway unexpectedly accepted empty token")
            } catch let error as Failure {
                precondition(error.message == "Invalid disconnect token.", error.message)
            }
            print("PASS  HTTPS status and denial of unauthenticated disconnect")
        }
    }
}
