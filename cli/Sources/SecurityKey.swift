import Foundation
import IOKit

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    init(base64URL: String?) throws {
        guard let value = base64URL, !value.isEmpty,
              let data = Data(base64Encoded: value.replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - value.count % 4) % 4))
        else { throw Failure("Invalid challenge from the VPN gateway.") }
        self = data
    }
}

enum SecurityKey: String, CaseIterable {
    case trezor, yubikey

    private static let trezorVendor: Int16 = 0x1209
    private static let trezorProduct: Int16 = 0x53c1

    init?(vendor: Int16, product: Int16) {
        switch (vendor, product) {
        case (Self.trezorVendor, Self.trezorProduct): self = .trezor
        case (0x1050, _): self = .yubikey
        default: return nil
        }
    }

    var tokenPrefix: String { self == .trezor ? "trezor:" : "" }

    func acceptsCertificateLength(_ length: Int) -> Bool {
        switch self {
        case .trezor: return length == 0
        case .yubikey: return length > 0
        }
    }

    private static func check(_ code: Int32) throws {
        if code == FIDO_ERR_PIN_INVALID { throw Failure("Incorrect security key PIN. Repeated attempts can lock your key.") }
        guard code == FIDO_OK else { throw Failure("FIDO2 error · " + String(cString: fido_strerr(code))) }
    }

    private static func bytes(_ ptr: UnsafePointer<UInt8>?, _ count: Int) throws -> Data {
        guard let ptr, count > 0 else { throw Failure("Incomplete response from the security key.") }
        return Data(bytes: ptr, count: count)
    }

    private static func trezorInterface(_ usbClass: Int) -> Bool {
        let properties = ["idVendor": Int(trezorVendor), "idProduct": Int(trezorProduct),
                          "bInterfaceClass": usbClass]
        let match = ["IOProviderClass": "IOUSBHostInterface", "IOPropertyMatch": properties] as CFDictionary
        let service = IOServiceGetMatchingService(kIOMainPortDefault, match)
        guard service != 0 else { return false }
        IOObjectRelease(service)
        return true
    }

    static func detectionError(count: Int, wallet: Bool, hid: Bool) -> String {
        if count > 1 { return "Multiple security keys detected. Leave only the one you want to use connected." }
        if hid {
            return "Trezor USB HID detected, but FIDO2 is unavailable. Unlock the Trezor, reconnect it and retry."
        }
        if wallet {
            return "Trezor detected over USB, but only its wallet interface is available. Check Trezor Suite → Settings → Device → Firmware. FIDO2 requires Universal firmware."
        }
        return "No supported FIDO2 device detected. Connect a Trezor or YubiKey over USB."
    }

    static func withDetectedKey<T>(_ use: (SecurityKey, OpaquePointer) throws -> T) throws -> T {
        fido_init(FIDO_DISABLE_U2F_FALLBACK)
        var list = fido_dev_info_new(8)
        defer { fido_dev_info_free(&list, 8) }
        var count = 0
        try check(fido_dev_info_manifest(list, 8, &count))
        let keys = (0..<count).compactMap { fido_dev_info_ptr(list, $0) }.compactMap { info in
            SecurityKey(vendor: fido_dev_info_vendor(info), product: fido_dev_info_product(info)).map { ($0, info) }
        }
        guard keys.count == 1, let (kind, info) = keys.first else {
            throw Failure(detectionError(count: keys.count, wallet: trezorInterface(255), hid: trezorInterface(3)))
        }
        return try use(kind, info)
    }

    static func authenticate(enroll: Bool, start: (SecurityKey) throws -> Challenge) throws -> Finish {
        try withDetectedKey { kind, info in
            try kind.authenticate(info: info, enroll: enroll, start: start)
        }
    }

    private func authenticate(info: OpaquePointer, enroll: Bool, start: (SecurityKey) throws -> Challenge) throws -> Finish {
        var device = fido_dev_new_with_info(info)
        guard device != nil else { throw Failure("Could not initialize the security key.") }
        defer { fido_dev_free(&device) }
        try Self.check(fido_dev_open_with_info(device))
        defer { fido_dev_close(device) }
        try Self.check(fido_dev_set_timeout(device, 75_000))
        guard fido_dev_is_fido2(device) else { throw Failure("This device needs FIDO2 support.") }

        let challenge: Challenge
        let credential: Credential
        switch self {
        case .trezor:
            guard fido_dev_has_uv(device) else { throw Failure("Enable PIN protection on the Trezor first.") }
            challenge = try start(self)
            print("Confirm \(API.domain) on your Trezor. Enter your Trezor PIN only on the device.")
            credential = try sign(device: device, pin: nil, challenge: challenge, enroll: enroll)
        case .yubikey:
            guard fido_dev_has_pin(device) else { throw Failure("Set up a FIDO2 PIN in Yubico Authenticator first.") }
            var pin = [CChar](repeating: 0, count: 128)
            defer { pin.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
            guard readpassphrase("YubiKey FIDO2 PIN: ", &pin, pin.count, RPP_REQUIRE_TTY) != nil, pin[0] != 0
            else { throw Failure("A YubiKey PIN is required in an interactive terminal.") }
            challenge = try start(self)
            print("Touch your YubiKey when it flashes.")
            credential = try sign(device: device, pin: pin, challenge: challenge, enroll: enroll)
        }
        return Finish(id: challenge.id, credential: credential)
    }

    private func sign(device: OpaquePointer?, pin: UnsafePointer<CChar>?, challenge: Challenge, enroll: Bool) throws -> Credential {
        let client = try JSONEncoder().encode([
            "type": enroll ? "webauthn.create" : "webauthn.get",
            "challenge": challenge.challenge, "origin": API.origin
        ])
        if enroll {
            let user = try Data(base64URL: challenge.userId)
            var key = fido_cred_new()
            defer { fido_cred_free(&key) }
            try Self.check(fido_cred_set_type(key, COSE_ES256))
            try Self.check(fido_cred_set_rp(key, API.domain, "FIDO VPN"))
            try Self.check(fido_cred_set_user(key, Array(user), user.count, "operator", "VPN operator", nil))
            try Self.check(fido_cred_set_clientdata(key, Array(client), client.count))
            if self == .trezor { try Self.check(fido_cred_set_uv(key, FIDO_OPT_TRUE)) }
            try Self.check(fido_dev_make_cred(device, key, pin))
            guard let format = fido_cred_fmt(key), String(cString: format) == "packed",
                  acceptsCertificateLength(fido_cred_x5c_len(key)) else {
                throw Failure("Unexpected attestation for this security key.")
            }
            let id = try Self.bytes(fido_cred_id_ptr(key), fido_cred_id_len(key))
            let auth = try Self.bytes(fido_cred_authdata_ptr(key), fido_cred_authdata_len(key))
            let attestation = try Self.bytes(fido_cred_attstmt_ptr(key), fido_cred_attstmt_len(key))
            // Both libfido2 fields are already CBOR encoded. Wrap them in a WebAuthn map.
            var object = Data([0xa3, 0x63]) + Data("fmt".utf8) + Data([0x66]) + Data("packed".utf8)
            object += Data([0x67]) + Data("attStmt".utf8) + attestation
            object += Data([0x68]) + Data("authData".utf8) + auth
            return Credential(id: id.base64URL, response: [
                "clientDataJSON": client.base64URL, "attestationObject": object.base64URL
            ])
        }

        let ids = try challenge.allowedIDs.map { try Data(base64URL: $0) }
        guard !ids.isEmpty else { throw Failure("The gateway returned no allowed credentials.") }
        var assertion = fido_assert_new()
        defer { fido_assert_free(&assertion) }
        try Self.check(fido_assert_set_rp(assertion, API.domain))
        for id in ids {
            try Self.check(fido_assert_allow_cred(assertion, Array(id), id.count))
        }
        try Self.check(fido_assert_set_clientdata(assertion, Array(client), client.count))
        try Self.check(fido_assert_set_up(assertion, FIDO_OPT_TRUE))
        if self == .trezor { try Self.check(fido_assert_set_uv(assertion, FIDO_OPT_TRUE)) }
        try Self.check(fido_dev_get_assert(device, assertion, pin))
        let id = ids.count == 1 ? ids[0] :
            try Self.bytes(fido_assert_id_ptr(assertion, 0), fido_assert_id_len(assertion, 0))
        guard ids.contains(id) else { throw Failure("Unexpected credential returned by the security key.") }
        let auth = try Self.bytes(fido_assert_authdata_raw_ptr(assertion, 0), fido_assert_authdata_raw_len(assertion, 0))
        let signature = try Self.bytes(fido_assert_sig_ptr(assertion, 0), fido_assert_sig_len(assertion, 0))
        return Credential(id: id.base64URL, response: [
            "clientDataJSON": client.base64URL, "authenticatorData": auth.base64URL, "signature": signature.base64URL
        ])
    }
}
