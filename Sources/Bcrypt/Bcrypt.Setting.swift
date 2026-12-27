internal import Binary
internal import Byte

extension Bcrypt {
    public struct Setting: Hashable, Sendable {
        public let version: Version

        public let cost: Cost

        public let salt: Salt

        public init(version: Version = .b, cost: Cost, salt: Salt) {
            self.version = version
            self.cost = cost
            self.salt = salt
        }
    }
}

extension Bcrypt.Setting {
    public init(_ text: some StringProtocol) throws(Bcrypt.Error) {
        try self.init(units: Array(text.utf8))
    }

    init(units: [UInt8]) throws(Bcrypt.Error) {
        guard units.count == 29, units.starts(with: "$2".utf8), units[3] == 0x24, units[6] == 0x24,
            let version = Bcrypt.Version(rawValue: units[2]),
            (0x30...0x39).contains(units[4]), (0x30...0x39).contains(units[5])
        else { throw .text }
        let cost = try Bcrypt.Cost(Int(units[4] - 0x30) * 10 + Int(units[5] - 0x30))
        self.init(version: version, cost: cost, salt: try Bcrypt.Salt(try Bcrypt.decode(units[7...], trailing: .any)))
    }
}

extension Bcrypt.Setting: CustomStringConvertible {
    public var description: String {
        "$2\(version)$\(cost)$\(Bcrypt.encode(salt.bytes))"
    }
}
