internal import Binary
internal import Blowfish
public import Byte
internal import Cardinal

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
        lhs.bytes.matches(secret: rhs.bytes)
    }
}

extension Bcrypt.Digest {
    init(_ password: Bcrypt.Password, cost: Bcrypt.Cost, salt: Bcrypt.Salt) {
        let salt = salt.salt
        let again = Blowfish.Key(salt)
        var cipher = Blowfish.initial
        cipher.expand(password.key, salt: salt)
        for _ in 0..<UInt(cost.rounds) {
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
    init(_ bytes: [Byte]) throws(Bcrypt.Error) {
        guard bytes.count == 23,
            let first = UInt64(bytes: bytes[..<8], endianness: .big),
            let second = UInt64(bytes: bytes[8..<16], endianness: .big),
            let third = UInt64(bytes: bytes[16...] + [Byte(bitPattern: 0)], endianness: .big)
        else { throw .text }
        self.init(first, second, third)
    }

    public var bytes: [Byte] {
        var bytes: [Byte] = []
        bytes.reserveCapacity(24)
        first.bytes(into: &bytes, endianness: .big)
        second.bytes(into: &bytes, endianness: .big)
        third.bytes(into: &bytes, endianness: .big)
        bytes.removeLast()
        return bytes
    }
}
