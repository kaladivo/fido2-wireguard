import Foundation
import Network

struct Failure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct Challenge: Decodable, Sendable {
    let id: String
    let challenge: String
    let userId: String?
    let credentialId: String?
    var credentialIds: [String]? = nil
    var allowedIDs: [String] { credentialIds ?? [credentialId].compactMap { $0 } }

    mutating func selectKey(_ number: Int) throws {
        guard number > 0, number <= allowedIDs.count else {
            throw Failure("Choose a registered key number between 1 and \(allowedIDs.count).")
        }
        credentialIds = [allowedIDs[number - 1]]
    }
}

struct Credential: Encodable, Sendable {
    let id: String
    let rawId: String
    let type = "public-key"
    let response: [String: String]

    init(id: String, response: [String: String]) {
        self.id = id
        self.rawId = id
        self.response = response
    }
}

struct Finish: Encodable {
    let id: String
    let credential: Credential
}

struct Grant: Decodable, Sendable {
    let address, allowedIPs, serverPublicKey, disconnectToken: String
    let expiresAt: Int
    let ttl: Int

    func validate() throws -> Data {
        guard address == "10.203.0.2/32", allowedIPs == "10.203.0.1/32",
              serverPublicKey == API.pinnedKey,
              let key = Data(base64Encoded: serverPublicKey), key.count == 32,
              !disconnectToken.isEmpty, (1...300).contains(ttl)
        else { throw Failure("Unexpected VPN configuration. Refusing to start a tunnel.") }
        return key
    }
}

struct Success: Decodable { let ok: Bool }

struct GatewayStatus: Decodable {
    let enrolled: Bool
    let keyCount: Int?
}

func gatewayStatus() throws -> GatewayStatus {
    try JSONDecoder().decode(GatewayStatus.self, from: API.request("status"))
}

enum API {
    static let domain = ProcessInfo.processInfo.environment["FIDOVPN_DOMAIN"] ?? ""
    static let gatewayIP = ProcessInfo.processInfo.environment["FIDOVPN_GATEWAY_IP"] ?? ""
    static let pinnedKey = ProcessInfo.processInfo.environment["FIDOVPN_PUBLIC_KEY"] ?? ""
    static let origin = "https://" + domain

    static func checkDomain() throws {
        guard domain.contains("."), domain.utf8.count <= 253,
              domain.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({
                  (1...63).contains($0.utf8.count) && $0.first != "-" && $0.last != "-" &&
                  $0.allSatisfy { $0.isASCII && ($0.isLowercase || $0.isNumber || $0 == "-") }
              }) else { throw Failure("Set FIDOVPN_DOMAIN to the gateway DNS name in lowercase.") }
    }

    static func checkPin() throws {
        guard let key = Data(base64Encoded: pinnedKey), key.count == 32, key.contains(where: { $0 != 0 })
        else { throw Failure("Set FIDOVPN_PUBLIC_KEY to the trusted WireGuard server public key.") }
    }

    static func post<Body: Encodable, Result: Decodable>(_ path: String, _ body: Body) throws -> Result {
        let data = try request(path, body: JSONEncoder().encode(body))
        return try JSONDecoder().decode(Result.self, from: data)
    }

    // Pin the destination IP while keeping hostname and certificate validation.
    static func request(_ path: String, body: Data? = nil) throws -> Data {
        try checkDomain()
        guard IPv4Address(gatewayIP) != nil else { throw Failure("Set FIDOVPN_GATEWAY_IP to the gateway IPv4 address.") }
        let curl = Process()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.environment = [:]
        var args = ["--disable", "--noproxy", "*", "--resolve", domain + ":443:" + gatewayIP,
                    "--silent", "--max-time", "12", "--max-filesize", "32768", "--write-out", "%{http_code}"]
        let input = Pipe(), output = Pipe()
        if body != nil {
            args += ["--header", "Content-Type: application/json", "--data-binary", "@-"]
            curl.standardInput = input
        }
        curl.arguments = args + [origin + "/v1/" + path]
        curl.standardOutput = output
        try curl.run()
        if let body {
            try input.fileHandleForWriting.write(contentsOf: body)
            try input.fileHandleForWriting.close()
        }
        let reply = output.fileHandleForReading.readDataToEndOfFile()
        curl.waitUntilExit()
        guard curl.terminationStatus == 0, reply.count >= 3 else {
            throw Failure("Could not reach the VPN gateway over HTTPS (curl \(curl.terminationStatus)).")
        }
        let data = reply.dropLast(3)
        guard reply.suffix(3) == Data("200".utf8) else {
            let error = try? JSONDecoder().decode([String: String].self, from: data)
            throw Failure(error?["error"] ?? "Unexpected response from the VPN gateway.")
        }
        return data
    }

    static func revoke(_ grant: Grant) throws {
        let reply: Success = try post("disconnect", ["disconnectToken": grant.disconnectToken])
        guard reply.ok else { throw Failure("Could not revoke access.") }
    }
}
