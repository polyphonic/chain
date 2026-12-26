import XCTest
import ChainCore

final class DeveloperKeyTests: XCTestCase {
    func testBackupPreservesProvenanceButOnlyAReviewedOwnerGetsBytes() throws {
        let source = URL(fileURLWithPath: "/synthetic/owner/fixture.data")
        let packet = Data([0xc5, 6, 4, 0, 0, 0, 0, 1]).base64EncodedString()
        let bytes = Data("-----BEGIN PGP PRIVATE KEY BLOCK-----\r\n\r\n\(packet)\r\n-----END PGP PRIVATE KEY BLOCK-----\r\n".utf8)
        let record = try DeveloperKey.backup(label: "Backup", source: source, data: bytes)
        let app = try XCTUnwrap(record.metadata["chain"]?.object)
        XCTAssertEqual(app["keySourceV1"], .object(["kind": .string("openPGP"), "provider": .string("OpenPGP"),
                                                     "path": .string(source.path)]))
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let id = try access.createRecord(record, caller: .human).item.id
        XCTAssertThrowsError(try access.createRecord(record, caller: .human))
        let rows = try access.keyFiles(caller: .human)
        let row = try XCTUnwrap(rows.first)
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(row.id, id)
        let result = String(decoding: try Codec.encode(rows), as: UTF8.self)
        for value in ["fixture.data", "keySourceV1", source.path, packet, bytes.base64EncodedString()] {
            XCTAssertFalse(result.contains(value))
        }
        XCTAssertEqual(try access.keyBackup(id, expectedRevision: row.revision, caller: .human).data, bytes)
        XCTAssertThrowsError(try access.keyBackup(id, expectedRevision: row.revision, caller: .agent("fixture")))
        _ = try access.setFavorite(true, for: id, expectedRevision: row.revision, caller: .human)
        XCTAssertThrowsError(try access.keyBackup(id, expectedRevision: row.revision, caller: .human))
        XCTAssertThrowsError(try DeveloperKey.backup(label: "Invalid", source: source, data: Data("synthetic".utf8)))
    }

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
