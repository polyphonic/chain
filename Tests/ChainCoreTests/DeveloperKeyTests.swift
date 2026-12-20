import XCTest
import ChainCore

final class DeveloperKeyTests: XCTestCase {
    func testAWSSelectsOneProfileAndRejectsConflicts() throws {
        let source = """
        [default]
        aws_access_key_id = synthetic
        aws_secret_access_key = fixture
        [work]
        aws_access_key_id = synthetic-work
        aws_secret_access_key = other==
        aws_session_token = temporary
        """
        let data = Data(source.utf8)
        XCTAssertEqual(try DeveloperKey.awsProfiles(data), ["default", "work"])
        let json = try DeveloperKey.awsResponse(data, profile: "work")
        let row = try XCTUnwrap(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        XCTAssertEqual(row["Version"] as? Int, 1)
        XCTAssertEqual(row["AccessKeyId"] as? String, "synthetic-work")
        XCTAssertEqual(row["SecretAccessKey"] as? String, "other==")
        XCTAssertEqual(row["SessionToken"] as? String, "temporary")
        XCTAssertThrowsError(try DeveloperKey.awsResponse(data, profile: "absent"))
        for tail in ["[default]", "AWS_ACCESS_KEY_ID=duplicate", "credential_process=unsupported",
                     "role_arn=unsupported", "[incomplete]", "[bad name]"] {
            XCTAssertThrowsError(try DeveloperKey.awsProfiles(Data("\(source)\n\(tail)".utf8)))
        }
    }

    func testSSHEnvelopeNeverAcceptsPublicKeysOrMultipleFiles() {
        let text = "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n"
        XCTAssertTrue(DeveloperKey.isSSH(Data(text.utf8)))
        XCTAssertFalse(DeveloperKey.isSSH(Data((text + text).utf8)))
        XCTAssertFalse(DeveloperKey.isSSH(Data("ssh-ed25519 synthetic".utf8)))
    }
}
