internal import ASCII
internal import Binary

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
        try self.init(codes: try [ASCII.Code](bcrypt: text)[...])
    }

    init(codes: ArraySlice<ASCII.Code>) throws(Bcrypt.Error) {
        guard codes.count == 29, codes.starts(with: [.dollarSign, .`2`]), codes[3] == .dollarSign, codes[6] == .dollarSign,
            let version = Bcrypt.Version(rawValue: codes[2])
        else { throw .text }
        let cost = try Bcrypt.Cost(tens: codes[4], units: codes[5])
        self.init(version: version, cost: cost, salt: try Bcrypt.Salt(try Bcrypt.decode(codes[7...], trailing: .any)))
    }

    var codes: [ASCII.Code] {
        [.dollarSign, .`2`, version.code, .dollarSign] + cost.codes + [.dollarSign] + Bcrypt.encode(salt.bytes)
    }
}

extension Bcrypt.Setting: CustomStringConvertible {
    public var description: String { String(ascii: codes) }
}
