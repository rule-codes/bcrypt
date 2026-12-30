internal import ASCII
internal import Byte

extension Swift.Array where Element == ASCII.Code {
    init(bcrypt text: some StringProtocol) throws(Bcrypt.Error) {
        do throws(ASCII.Code.Error) {
            self = try text.utf8.map { unit throws(ASCII.Code.Error) in try ASCII.Code(Byte(bitPattern: unit)) }
        } catch {
            throw .text
        }
    }
}
