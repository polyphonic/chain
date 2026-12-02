import XCTest
import Foundation
@testable import ChainCore

final class DisclosurePolicyTests: XCTestCase {
    func testCategoryAndFieldDisclosureMatrix() {
        let readable: Set<ChainCore.Category> = [.password, .apiKey, .secureNote, .wifi]
        for category in Category.allCases {
            XCTAssertEqual(category.agentReadable, readable.contains(category))
        }
        for type in CredentialFieldType.allCases {
            XCTAssertEqual(type.concealed, [.password, .mfa].contains(type))
            XCTAssertEqual(type.agentReadable, ![.mfa, .attachment].contains(type))
        }
    }

    func testEveryReservedFieldAcrossEveryCategory() {
        let keys = ["password", "securityCode", "privateKey", "recoveryPhrase", "mnemonicPassphrase",
                    "value", "number", "expiryMonth", "expiryYear", "digits", "period", "username",
                    "notes", "custom", "", String(repeating: "x", count: 65), "🔑", "Password"]
        let secretValue: Set<ChainCore.Category> = [.password, .apiKey, .walletRecovery, .environmentKey, .vaultPassword, .recoveryCode]
        for category in Category.allCases {
            var expected = Dictionary(uniqueKeysWithValues: keys.map { ($0, CredentialFieldType.plaintext) })
            expected["password"] = .password; expected["securityCode"] = .password
            for name in ["expiryMonth", "expiryYear", "digits", "period"] { expected[name] = .number }
            if secretValue.contains(category) { expected["value"] = .password }
            if category == .totp { expected["value"] = .mfa }
            if category == .creditCard || category == .debitCard { expected["number"] = .password }
            if category == .passkey { expected["privateKey"] = .password }
            if category == .walletRecovery {
                for name in ["privateKey", "recoveryPhrase", "mnemonicPassphrase"] { expected[name] = .password }
            }
            for key in keys {
                XCTAssertEqual(SecretItem.defaultFieldType(key, category: category), expected[key], "\(category):\(key)")
                for type in CredentialFieldType.allCases {
                    let legacy = category == .password && key == "value" && [.plaintext, .number].contains(type)
                    XCTAssertEqual(RustPolicy.fieldType(key, category: category, explicit: type), legacy ? .password : type)
                }
            }
        }
    }

    func testCanonicalUnicodeFieldNamesRetainSwiftMasking() {
        // Kelvin sign is canonically equivalent to ASCII K. This is equality,
        // not a request to fold all Unicode lookalikes or normalize stored data.
        XCTAssertEqual("privateKey", "privateKey")
        for category in [ChainCore.Category.walletRecovery, .passkey] {
            XCTAssertEqual(SecretItem.defaultFieldType("privateKey", category: category), .password)
        }
        XCTAssertEqual(SecretItem.defaultFieldType("ｐｒｉｖａｔｅＫｅｙ", category: .walletRecovery), .plaintext)
    }

    func testAgentIdentityMatchesExistingASCIIContract() {
        let candidates = ["", "*", "agent", "a.b_C-9", "-a", " a", "a\n", "a\0", "a\u{200b}", "é", "Ａ", "a😀",
                          String(repeating: "a", count: 64), String(repeating: "a", count: 65)]
            + (0...1024).compactMap(UnicodeScalar.init).flatMap { [String($0), "a" + String($0)] }
        for value in candidates {
            let expected = value.range(of: "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\\z", options: .regularExpression) != nil
            XCTAssertEqual(Grant.validAgent(value), expected, "Identity bytes: \(Array(value.utf8))")
        }
    }

    func testLegacyPasswordCannotBecomeVisibleThroughTypeOverride() throws {
        for type in [CredentialFieldType.plaintext, .number] {
            let item = try SecretItem(label: "Synthetic", category: .password, fields: ["value": "synthetic-only"], fieldTypes: ["value": type])
            XCTAssertEqual(item.fieldType("value"), .password)
            XCTAssertTrue(item.fieldType("value").concealed)
        }
    }
}
