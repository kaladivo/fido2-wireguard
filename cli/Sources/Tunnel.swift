import Foundation

enum Tunnel {
    private static func quote(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func command(helper: String, expiresAt: Int) -> String {
        let script = """
        set -eu
        umask 077
        dir=$(/usr/bin/mktemp -d /private/tmp/fidovpn.XXXXXXXX)
        trap '/bin/rm -rf "$dir"' EXIT
        /bin/cp \(quote(helper)) "$dir/tunnel"
        hash=$(/usr/bin/shasum -a 256 "$dir/tunnel")
        [ "${hash%% *}" = '\(helperDigest)' ] || exit 1
        /bin/chmod 500 "$dir/tunnel"
        /usr/bin/env -i "$dir/tunnel" \(expiresAt) \(getpid()) \(quote(API.gatewayIP))
        """
        return script
    }

    static func run(keys: Data, expiresAt: Int) throws {
        guard let helper = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("tunnel")
        else { throw Failure("Cannot locate the WireGuard helper.") }
        let cmd = command(helper: helper.path, expiresAt: expiresAt)
        print("macOS administrator approval required to create the temporary WireGuard interface.")
        // sudo reads its password from the terminal. Only the ephemeral keys go into the pipe.
        // Keep the parent alive to revoke access when the foreground helper receives Ctrl-C.
        signal(SIGINT, { _ in })
        guard keys.count == 64, keys.withUnsafeBytes({ runTunnel(cmd, $0.baseAddress) }) == 0 else {
            throw Failure("Tunnel stopped or administrator approval cancelled.")
        }
    }
}
