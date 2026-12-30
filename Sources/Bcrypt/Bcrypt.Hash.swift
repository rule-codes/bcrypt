internal import ASCII
internal import Binary

extension Bcrypt {
    public struct Hash: Hashable, Sendable {
        public let setting: Setting

        public let digest: Digest

        public init(_ password: Password, setting: Setting) {
            self.setting = setting
            digest = Digest(password, cost: setting.cost, salt: setting.salt)
        }
    }
}

extension Bcrypt.Hash {
    public init(_ text: some StringProtocol) throws(Bcrypt.Error) {
        let codes = try [ASCII.Code](bcrypt: text)
        guard codes.count == 60 else { throw .text }
        setting = try Bcrypt.Setting(codes: codes[..<29])
        digest = try Bcrypt.Digest(try Bcrypt.decode(codes[29...], trailing: .zero))
        guard self.codes == codes else { throw .text }
    }

    public func verify(_ password: Bcrypt.Password) -> Bool {
        Bcrypt.Digest(password, cost: setting.cost, salt: setting.salt) == digest
    }
}

extension Bcrypt.Hash {
    var codes: [ASCII.Code] { setting.codes + Bcrypt.encode(digest.bytes) }
}

extension Bcrypt.Hash: CustomStringConvertible {
    public var description: String { String(ascii: codes) }
}
