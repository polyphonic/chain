import XCTest
@testable import ChainCore
@testable import ChainApple
@testable import ChainCLI

final class LoginTests: XCTestCase {
    func testJSONInputIsBoundedAndRejectsUnknownFields() throws {
        let login = try LoginInput.decode(Data("{\"username\":\"synthetic\",\"password\":\" keep spaces \"}".utf8), website: nil)
        XCTAssertEqual(login.password, " keep spaces ")
        XCTAssertEqual(try LoginInput.decode(Data(#"{"password":"123456"}"#.utf8), website: nil).username, "")
        for source in ["{}", "[]", "{\"username\":\"synthetic\",\"password\":3}", "{\"username\":\"synthetic\",\"password\":\"synthetic\",\"grant\":\"all\"}", String(repeating: "x", count: 32_769)] {
            XCTAssertThrowsError(try LoginInput.decode(Data(source.utf8), website: nil))
        }
    }


}
