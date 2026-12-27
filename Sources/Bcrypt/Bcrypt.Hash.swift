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
        let units = Array(text.utf8)
        guard units.count == 60 else { throw .text }
        setting = try Bcrypt.Setting(units: Array(units[..<29]))
        digest = try Bcrypt.Digest(try Bcrypt.decode(units[29...], trailing: .zero))
        guard description.utf8.elementsEqual(units) else { throw .text }
    }

    public func verify(_ password: Bcrypt.Password) -> Bool {
        Bcrypt.Digest(password, cost: setting.cost, salt: setting.salt) == digest
    }
}

extension Bcrypt.Hash: CustomStringConvertible {
    public var description: String { "\(setting)\(Bcrypt.encode(digest.bytes))" }
}
