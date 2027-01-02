import Bcrypt
import Binary
import Byte
import Cardinal
import Testing

struct `Bcrypt Tests` {
    static func bytes(_ hex: String) throws -> [Byte] {
        try #require(Binary.Base.`16`.Alphabet("0123456789abcdef")).decode(hex)
    }

    static func check(_ password: [Byte], _ text: String) throws {
        let password = try Bcrypt.Password(password)
        let hash = try Bcrypt.Hash(text)
        #expect(hash.description == text)
        #expect(Bcrypt.Hash(password, setting: hash.setting) == hash)
        #expect(hash.verify(password))
        #expect(try Bcrypt.Setting(text.prefix(29)) == hash.setting)
    }

    @Test(
        arguments: [
            ("552a55", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"),
            ("552a552a", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"),
            ("552a552a55", "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a"),
            ("", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy"),
            (
                "303132333435363738396162636465666768696a6b6c6d6e6f707172737475767778797a4142434445464748494a4b4c4d4e4f505152535455565758595a303132333435363738396368617273206166746572203732206172652069676e6f726564",
                "$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui"
            ),
            ("a3", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq"),
            ("a3", "$2y$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq"),
            ("ffffa3", "$2y$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e"),
            ("ffa3333435", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.nRht2l/HRhr6zmCp9vYUvvsqynflf9e"),
            ("a36162", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS"),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa6368617273206166746572203732206172652069676e6f72656420617320757375616c",
                "$2a$05$/OK.fbVrR/bpIqNJ5ianF.swQOIzjOiJ9GHEPuhEkvqrUyvWhEMx6"
            ),
            (
                "aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55",
                "$2a$05$/OK.fbVrR/bpIqNJ5ianF.R9xrDjiycxMbQE2bp.vgqlYpW5wx2yy"
            ),
            (
                "55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff55aaff",
                "$2a$05$/OK.fbVrR/bpIqNJ5ianF.9tQZzcJfm3uj2NvJ/n5xkhpqLrMpWCe"
            ),
        ] as [(String, String)]
    )
    func `the vectors of Openwall's crypt_blowfish 1 point 2 hold`(password: String, text: String) throws {
        try Self.check(Self.bytes(password), text)
    }

    @Test
    func `the version a of three high bytes is OpenBSD's, as the version y`() throws {
        try Self.check(Self.bytes("ffffa3"), "$2a$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e")
    }

    @Test(
        arguments: [
            ("", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."),
            ("61", "$2a$10$k87L/MF28Q673VKh8/cPi.SUl7MU/rWuSiIDDFayrKk/1tBsSQu4u"),
            ("616263", "$2a$10$WvvTPHKwdBJ3uk0Z37EMR.hLA2W6N9AEBhEgrAOljy2Ae5MtaSIUi"),
            (
                "6162636465666768696a6b6c6d6e6f707172737475767778797a",
                "$2a$10$fVH8e28OQRj9tqiDXs1e1uxpsjN0c7II7YPKXua2NAKYvM6iQk7dq"
            ),
            (
                "7e21402324255e262a28292020202020207e21402324255e262a2829504e42465244", "$2a$10$LgfYWkbzEvQ4JakH7rOvHe0y8pHKF9OaFgwUZ2q7W2FFZmZzJYlfS"
            ),
        ] as [(String, String)]
    )
    func `the vectors of py-bcrypt hold`(password: String, text: String) throws {
        try Self.check(Self.bytes(password), text)
    }

    @Test(
        arguments: [
            ("4b6b344451754d4d665a4c396f", "$2b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm"),
            ("39496552586d6e47784d596273", "$2b$04$pQ7gRO7e6wx/936oXhNjrOUNOHL1D0h1N2IDbJZYs.1ppzSof6SPy"),
            ("785651566277613153304d3872", "$2b$04$SQe9knOzepOVKoYXo9xTteNYr6MBwVz4tpriJVe3PNgYufGIsgKcW"),
            ("5a66677232364c576432325a61", "$2b$04$eH8zX.q5Q.j2hO1NkVYJQOM6KxntS/ow3.YzVmFrE4t//CoF4fvne"),
            ("54673464614332376570464245", "$2b$04$ahiTdwRXpUG2JLRcIznxc.s1.ydaPGD372bsGs8NqyYjLY1inG5n2"),
            ("786851504d6d776835414c7a57", "$2b$04$nQn78dV0hGHf5wUBe0zOFu8n07ZbWWOKoGasZKRspZxtt.vBRNMIy"),
            ("35396a65386835476a37317467", "$2b$04$cvXudZ5ugTg95W.rOjMITuM1jC0piCl3zF5cmGhzCibHZrNHkmckG"),
            ("77543466484a61324e39575357", "$2b$04$YYjtiq4Uh88yUsExO0RNTuEJ.tZlsONac16A8OcLHleWFjVawfGvO"),
            ("75536746526e51644f676d3453", "$2b$04$WLTjgY/pZSyqX/fbMbJzf.qxCeTMQOzgL.CimRjMHtMxd/VGKojMu"),
            ("744550744a5a58757231365667", "$2b$04$2moPs/x/wnCfeQ5pCheMcuSJQ/KYjOZG780UjA/SiR.KsYWNrC7SG"),
            ("7676686f3843366e6c5666394b", "$2b$04$HrEYC/AQ2HS77G78cQDZQ.r44WGcruKw03KHlnp71yVQEwpsi3xl2"),
            ("35617543435939627930527566", "$2b$04$vVYgSTfB8KVbmhbZE/k3R.ux9A0lJUM4CZwCkHI9fifke2.rTF7MG"),
            ("4774546b5236716e32514f5a57", "$2b$04$JfoNrR8.doieoI8..F.C1OQgwE3uTeuardy6lw0AjALUzOARoyf2m"),
            ("7a4b6f38766446536e6a583066", "$2b$04$HP3I0PUs7KBEzMBNFw7o3O7f/uxaZU7aaDot1quHMgB2yrwBXsgyy"),
            ("49395666596c61634a6977694b", "$2b$04$xnFVhJsTzsFBTeP3PpgbMeMREb6rdKV9faW54Sx.yg9plf4jY8qT6"),
            ("5646504f3759586e485162514f", "$2b$04$WQp9.igoLqVr6Qk70mz6xuRxE0RttVXXdukpR9N54x17ecad34ZF6"),
            ("5644783542647866787374596b", "$2b$04$xgZtlonpAHSU/njOCdKztOPuPFzCNVpB4LGicO4/OGgHv.uKHkwsS"),
            ("64456536586656477272665348", "$2b$04$2Siw3Nv3Q/gTOIPetAyPr.GNj3aO0lb1E5E9UumYGKjP9BYqlNWJe"),
            ("6354543045414664774a694c6e", "$2b$04$7/Qj7Kd8BcSahPO4khB8me4ssDJCW3r4OGYqPF87jxtrSyPj5cS5m"),
            ("4a386548554475784242353230", "$2b$04$VvlCUKbTMjaxaYJ.k5juoecpG/7IzcH1AkmqKi.lIZMVIOLClWAk."),
        ] as [(String, String)]
    )
    func `the vectors of pyca bcrypt without a null byte hold`(password: String, text: String) throws {
        try Self.check(Self.bytes(password), text)
    }

    @Test(
        arguments: [
            ("", "$2b$04$a29bqba4jAzKVjNo0Wki9uysk0En1lWppoAnB1LQLEjxDOnRr3LDG"),
            (
                "8b6757c9bcaf937f1da6eb6162358f01ff48a39ab9e2bed5bb8333fded779ad68569f0bfb7fdfd4fb42c749fac88335d8701ae64956ef96857dda096fabcb4e6f8c0127ffdbf40a4f8",
                "$2b$04$jAyRwgUH/qfykR5f8T5Dg.beaZRo9UOa1QI.1eGBGfC2sMBW2C5.2"
            ),
            (
                "125b12a972062b82b6f32ab11867a3b1479b4e3688363de356451214b3d5ea86a95f78838fbd0d2c4da8bdb7d18f465c9dbe3c6590672d7ccb43de9d55b83943f79db53fd9aa08dbe7dfa06852ee6fefc340ca453113a1bc2bdffa957295eaefbb269cf34476872a24c824e5b8715d50c1673e1eb835b8af4f121c3b66537fee1af5300c0fd09906e4c138af097fb588d1baf7e49d7258aad7471f9db22d1939673c7f7461c12cfa3c3dd249778d95643774b8435580981de937ff150c04cd02dc7b52e463da954aec336729e2d4c3a627ccea08046426e1ab8b0f916242221577a7d84ee8040a8a1087d8220bef47c81f6f18310880a422bf48b0d2d932aa",
                "$2b$04$3vogfddFUq0FryX0GgHeU.ODN7.Y0.le61pzY/DNBgTUioVgB3pti"
            ),
            (
                "51bd2243cc62cf1edcae4e196dd83f818f3555ed5783c965f5e6967c1b22a8d17387fd90b9d9d695b4868a08e6fbd5fe4bbf29345f6486541969592194110c4dd1cda789516b4d52",
                "$2b$04$rgn/NRmnnG3h74suIFPE8eWeDluWmre2KEW5m0BniLgF/UHjeqtD2"
            ),
            (
                "b493c0575dfef2cda55f684f779afb5889822b082641b0399123e91d30c56af1bb9f0dd01afb8caf45b71c354312a29387a515db13ccda38a5d72d83dd6f06985fe7d97db6cf49",
                "$2b$04$aX9c03sW7HeyX/u8Hx0DrubNbbxwfRooudWBDn.Hdg3PpSUdzJQkK"
            ),
            (
                "49f0a9e6c1ac05e718ed18d90263457746ccc960a3c0db7cc5576475ce1e7c5b266b2605ff2dd1435fdc2197ca4af46a43f1844abe6cb1476f56c7ea7d38b8d57ef4f967b86d18112235f8273bbb071b41287bc7f41a67a7ba30d601176e9df5ff0e8d38896d590df3a7f9ee1bbd8eae6cd6acbe1fff44b0482e7bcfccb5dc0dca37aea517de6420ac734caf8380e8651e9cdb7b1c27639ee8b4342b86426bbfe4f0fe8a4adf7fa3e6d08cea37cac3a057dd7d1b03c2febba959eee3f8b6450f8ba1714dc3e8d81a3b834746b5406a262242326990a29ae8f60f89d69c8327f36a46487bb34f457e37805f9a793e572e9cc32fbee295b27489270f825488",
                "$2b$04$PZm97oNOPeaJEUMaXl0n..uEEV7pU37K3gr4Nycz9aRWAgwHlccgq"
            ),
            (
                "ee45d7212704616b1ccd07a814f12f76c561ab81cdd14aeb2828f987d41cf342057766d0a3b5bdcbea3b8ab365fe028cce40fc6de929aa2e58aa3e14c78af08ff62a2d61960684386e3dcc0bf085ba31b482b19da88a144066c8781f92a50d64179019a5d17b0cfb853ec80406f5dc507848ba6b2b9923fd90b6d452c689a373fe81ce6b8e2bb366b364cf347fd2485dee27439248d92dc8b9a016bc5d57ee254342415a634891780427f522f6413a3313ce958a9f338c6eb8e03e94248e7665b73316a1f01428caab0f08c068626baf24989922ad8a8c13ee3eda62244a34aab9fd665cc0d72e3a4db6255a7e8a4b1784d44d36b577064bcdd0a0981b9e60c272",
                "$2b$04$eFEmSOLM1dYwNZvPe.NXuu/0rbckOzGCSYw2578uW.FD0S8QriaPu"
            ),
            (
                "802cad2608fe5f708e58e0ce847e52f19b1d96a64bd08daa476e03d850c117a47e1e8139df9cc0a5c0fafeee447060c93c0e1b998484832a224bed0dfbe3123801ad106dbcb8db06110f03098a5756c9059d0390377934454c958d8641e43c2f3665e4103ef98fb4740a5554691f05913082a418c330383a2e4ee8cf1a10cc51e1ba2611d672273c0cc04af7590f97177234cc3bab301f0f340ec0bb1e17f4cad0bf39f14ab741876de040b909ba41c432545a5c75c4e0eda9df9e62deae63176eef3fd5d57ee158ea2e9ba71e3e13c6cd70e347894eecf9ef56c2d55f69755e5b5166f67983055f214e2c4e9221e08db7bb272b76a6a127232a15d19d413d5c",
                "$2b$04$mTh6lH0Rr3LRmGV7CDWrseehNmFSy0nA.jKLmsyayWsLdjOxw2p2W"
            ),
        ] as [(String, String)]
    )
    func `values computed with OpenBSD's own bcrypt_hashpass hold, also past 72 and 255 bytes`(password: String, text: String) throws {
        try Self.check(Self.bytes(password), text)
    }

    @Test(arguments: 254...257, ["a", "b"])
    func `the wraparound that the 2b form corrected is absent, as in passlib's vectors`(count: Int, version: String) throws {
        let password = (0..<count).map { Byte(bitPattern: UInt8(0x30 + $0 % 10)) }
        try Self.check(password, "$2\(version)$04$R1lJ2gkNaoPGdafE.H.16.1MKHPvmKwryeulRe225LKProWYwt9Oi")
    }

    @Test
    func `another password does not verify`() throws {
        let hash = try Bcrypt.Hash("$2b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm")
        #expect(!hash.verify(try Bcrypt.Password("Kk4DQuMMfZL9p")))
        #expect(!hash.verify(try Bcrypt.Password("")))
    }

    @Test
    func `a hash is made from a cost and sixteen bytes of salt`() throws {
        let salt = try Bcrypt.Salt([Byte](repeating: Byte(bitPattern: 0), count: 16))
        #expect(salt.bytes == [Byte](repeating: Byte(bitPattern: 0), count: 16))
        let setting = Bcrypt.Setting(cost: try Bcrypt.Cost(4), salt: salt)
        #expect(setting.description == "$2b$04$......................")
        let hash = Bcrypt.Hash(try Bcrypt.Password("U*U"), setting: setting)
        #expect(hash.digest.bytes.count == 23)
        #expect(try Bcrypt.Hash(hash.description) == hash)
    }

    @Test(arguments: [-1, 0, 3, 32, 99])
    func `a cost outside 4 to 31 is refused`(cost: Int) {
        #expect(throws: Bcrypt.Error.cost(cost)) { try Bcrypt.Cost(cost) }
    }

    @Test
    func `the costs 4 and 31 are the bounds`() throws {
        #expect(try Bcrypt.Cost(4).rounds == 16)
        #expect(try Bcrypt.Cost(31).rounds == 2_147_483_648)
        #expect(try Bcrypt.Cost(4) < Bcrypt.Cost(31))
    }

    @Test(arguments: [0, 15, 17] as [Cardinal])
    func `a salt of another length is refused`(count: Cardinal) {
        #expect(throws: Bcrypt.Error.saltLength(count)) { try Bcrypt.Salt([Byte](repeating: Byte(bitPattern: 1), count: count)) }
    }

    @Test(
        arguments: [
            "7d3eb3fef18ba0e628a24c7a71c3507fccc8627bf914f6f660814735ec1d8710bfa7e17d49372096df63f2bfb35668df4d8871f7ff1b827e7a13dde98400dd34",
            "67370d01f3d4d0a94a425e18003750b24ec71cee872683438be818c53e86142fd6cc1c4aded76978ebde4fefe169accb039676312720d6402e6da521a0efc028",
        ] as [String]
    )
    func `the two passwords of pyca bcrypt with a null byte are refused, as no text of C holds them`(password: String) {
        #expect(throws: Bcrypt.Error.nullInPassword) { try Bcrypt.Password(Self.bytes(password)) }
    }

    @Test
    func `a password with a null byte is refused`() {
        #expect(throws: Bcrypt.Error.nullInPassword) { try Bcrypt.Password("abc\0def") }
    }

    @Test(
        arguments: [
            "",
            "$2b$04$cVWp4XaNU8a4v1uMRum2SO",
            "$2b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YE",
            "$2b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm.",
            "$2x$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm",
            "$1b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm",
            "$2b$4$$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm",
            "$2b$04.cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm",
            "$2b$04$?VWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm",
            "$2b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YE=",
            "$2b$04$cVWp4XaNU8a4v1uMRum2SP026BWLIoQMD/TXg5uZV.0P.uO8m3YEm",
            "$2b$04$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEn",
        ]
    )
    func `a text that no hash writes is refused`(text: String) {
        #expect(throws: Bcrypt.Error.text) { try Bcrypt.Hash(text) }
    }

    @Test
    func `a text with a cost out of range names the cost`() {
        #expect(throws: Bcrypt.Error.cost(3)) {
            try Bcrypt.Hash("$2b$03$cVWp4XaNU8a4v1uMRum2SO026BWLIoQMD/TXg5uZV.0P.uO8m3YEm")
        }
        #expect(throws: Bcrypt.Error.cost(32)) { try Bcrypt.Setting("$2b$32$cVWp4XaNU8a4v1uMRum2SO") }
    }

    @Test
    func `a setting drops the unused bits of its salt, as OpenBSD does`() throws {
        #expect(try Bcrypt.Setting("$2b$05$CCCCCCCCCCCCCCCCCCCCCC").description == "$2b$05$CCCCCCCCCCCCCCCCCCCCC.")
    }

    @Test
    func `a cost and a version describe themselves as a hash writes them`() throws {
        #expect(try Bcrypt.Cost(4).description == "04")
        #expect(try Bcrypt.Cost(31).description == "31")
        #expect([Bcrypt.Version.a, .b, .y].map(\.description) == ["a", "b", "y"])
    }
}
