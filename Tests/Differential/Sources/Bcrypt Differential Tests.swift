import Bcrypt
import Byte
import Cardinal
import Foundation
import Test_Differential
import Testing

@Suite(.timeLimit(.minutes(120)))
struct `Bcrypt Differential Tests` {
    static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

    static let seed =
        ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
        ?? .random(in: .min ... .max)

    static let shards: UInt = 8

    static func property(_ name: String, shard: UInt) -> Test::Test.Property {
        let count = (Self.count + Self.shards - 1) / Self.shards
        let seed = Self.seed &+ UInt64(shard)
        print("\(name): \(count) inputs, shard \(shard) of \(Self.shards), seed \(Self.seed)")
        return Test::Test.Property(count: Cardinal(count), seed: seed)
    }

    @Test(arguments: 0..<shards)
    func `bcrypt hashes at the lowest cost are libxcrypt's`(shard: UInt) throws {
        let reference = try Test::Test.Differential.Libxcrypt()
        try Test::Test.Differential.check(
            Self.property("bcrypt", shard: shard),
            on: Test::Test.Differential.inputs(length: 118)
        ) { input in
            let (password, setting) = Self.parts(input)
            guard let setting, let secret = try? Bcrypt.Password(password.map(\.bitPattern)) else { return [] }
            let hash = Bcrypt.Hash(secret, setting: setting)
            return hash.description.utf8.map { Byte(bitPattern: $0) }
        } against: { (input: [Byte]) throws(Test::Test.Differential.Libcrypto.Error) in
            let (password, setting) = Self.parts(input)
            guard let setting else { return [] }
            guard setting.version == .a, Self.isAltered(password) else {
                return try reference(password, setting: setting.description).utf8.map { Byte(bitPattern: $0) }
            }
            let plain = Bcrypt.Setting(version: .b, cost: setting.cost, salt: setting.salt)
            var text = try reference(password, setting: plain.description).utf8.map { Byte(bitPattern: $0) }
            text[2] = Byte(bitPattern: setting.version.rawValue)
            return text
        }
    }

    // Where crypt_blowfish's sign-extension bug would change nothing of a key although it took place, libxcrypt
    // flips one bit of the state under $2a$ (BF_set_key, "safety"); OpenBSD's $2a$ does not, and neither do we.
    static func isAltered(_ password: [Byte]) -> Bool {
        let key = password.prefix(72).map(\.bitPattern) + [0]
        var extended = false
        var differs = false
        for word in 0..<18 {
            var plain: UInt32 = 0
            var signed: UInt32 = 0
            for place in 0..<4 {
                let byte = key[(4 * word + place) % key.count]
                plain = plain << 8 | UInt32(byte)
                signed = signed << 8 | UInt32(bitPattern: Int32(Int8(bitPattern: byte)))
                if place > 0, byte >= 0x80 { extended = true }
            }
            if plain != signed { differs = true }
        }
        return extended && !differs
    }

    static func parts(_ input: [Byte]) -> (password: [Byte], setting: Bcrypt.Setting?) {
        let length = Int(input[0].bitPattern) % 101
        let versions: [Bcrypt.Version] = [.a, .b, .y]
        let salt = try? Bcrypt.Salt(input[2..<18].map(\.bitPattern))
        let cost = try? Bcrypt.Cost(4)
        let password = input[18..<(18 + length)].map { $0.bitPattern == 0 ? Byte(bitPattern: 0x80) : $0 }
        guard let salt, let cost else { return (password, nil) }
        let version = versions[Int(input[1].bitPattern) % versions.count]
        return (password, Bcrypt.Setting(version: version, cost: cost, salt: salt))
    }
}
