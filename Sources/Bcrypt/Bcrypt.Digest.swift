internal import Blowfish

extension Bcrypt {
    public struct Digest: Hashable, Sendable {
        let first: UInt64
        let second: UInt64
        let third: UInt64

        init(_ first: UInt64, _ second: UInt64, _ third: UInt64) {
            self.first = first
            self.second = second
            self.third = third & ~0xff
        }
    }
}

extension Bcrypt.Digest {
    public static func == (lhs: Self, rhs: Self) -> Bool {
        (lhs.first ^ rhs.first) | (lhs.second ^ rhs.second) | (lhs.third ^ rhs.third) == 0
    }
}

extension Bcrypt.Digest {
    init(_ password: Bcrypt.Password, cost: Bcrypt.Cost, salt: Bcrypt.Salt) {
        let salt = salt.salt
        let again = Blowfish.Key(salt)
        var cipher = Blowfish.initial
        cipher.expand(password.key, salt: salt)
        for _ in 0..<cost.rounds {
            cipher.expand(password.key)
            cipher.expand(again)
        }
        self.init(
            Self.encrypt(0x4F72_7068_6561_6E42, with: cipher),
            Self.encrypt(0x6568_6F6C_6465_7253, with: cipher),
            Self.encrypt(0x6372_7944_6F75_6274, with: cipher)
        )
    }

    private static func encrypt(_ text: UInt64, with cipher: Blowfish) -> UInt64 {
        var block = Blowfish.Block(text)
        for _ in 0..<64 { cipher.encrypt(&block) }
        return UInt64(block)
    }
}

extension Bcrypt.Digest {
    init(_ bytes: [UInt8]) throws(Bcrypt.Error) {
        guard bytes.count == 23 else { throw .text }
        let words = [0, 8, 16].map { start in
            bytes[start..<min(start + 8, 23)].reduce(0 as UInt64) { $0 << 8 | UInt64($1) }
        }
        self.init(words[0], words[1], words[2] << 8)
    }

    public var bytes: [UInt8] {
        [first, second, third].flatMap { word in
            stride(from: 56, through: 0, by: -8).map { UInt8(truncatingIfNeeded: word >> UInt64($0)) }
        }
        .dropLast()
    }
}
