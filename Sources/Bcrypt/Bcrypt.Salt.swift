internal import Blowfish

extension Bcrypt {
    public struct Salt: Hashable, Sendable {
        let bits: UInt128

        public init(_ bytes: some Swift.Collection<UInt8>) throws(Bcrypt.Error) {
            let count = bytes.count
            guard count == 16 else { throw .saltLength(count) }
            bits = bytes.reduce(0) { $0 << 8 | UInt128($1) }
        }
    }
}

extension Bcrypt.Salt {
    public var bytes: [UInt8] {
        stride(from: 120, through: 0, by: -8).map { UInt8(truncatingIfNeeded: bits >> UInt128($0)) }
    }

    var salt: Blowfish.Salt {
        Blowfish.Salt(
            Blowfish.Block(UInt64(truncatingIfNeeded: bits >> 64)),
            Blowfish.Block(UInt64(truncatingIfNeeded: bits))
        )
    }
}
