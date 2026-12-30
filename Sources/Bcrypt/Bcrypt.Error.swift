public import Cardinal

extension Bcrypt {
    public enum Error: Swift.Error, Hashable {
        case cost(Int)
        case saltLength(Cardinal)
        case nullInPassword
        case text
    }
}
