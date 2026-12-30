internal import Blowfish
public import Byte

extension Bcrypt {
    public struct Password: Sendable {
        let key: Blowfish.Key

        public init(_ bytes: some Swift.Collection<Byte>) throws(Bcrypt.Error) {
            let null = Byte(bitPattern: 0)
            guard !bytes.contains(null) else { throw .nullInPassword }
            let terminated = Array(bytes.prefix(72)) + [null]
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
        try self.init([Byte](bitPatterns: text.utf8))
    }
}
