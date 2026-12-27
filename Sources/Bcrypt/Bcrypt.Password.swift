internal import Blowfish

extension Bcrypt {
    public struct Password: Sendable {
        let key: Blowfish.Key

        public init(_ bytes: some Swift.Collection<UInt8>) throws(Bcrypt.Error) {
            guard !bytes.contains(0) else { throw .nullInPassword }
            let terminated = Array(bytes.prefix(72)) + [0]
            do throws(Blowfish.Error) {
                key = try Blowfish.Key(terminated.prefix(72))
            } catch {
                preconditionFailure("a terminated password has 1 to 72 bytes")
            }
        }
    }
}

extension Bcrypt.Password {
    public init(_ text: some StringProtocol) throws(Bcrypt.Error) {
        try self.init(text.utf8)
    }
}
