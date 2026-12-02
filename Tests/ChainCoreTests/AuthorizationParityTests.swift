import XCTest
import Foundation
@testable import ChainCore

/// Golden parity for grants, authorization decisions, sessions and audit links.
/// Recorded from the retired Swift engine and now frozen; the Rust engine must
/// reproduce every outcome. Synthetic only.
final class AuthorizationParityTests: XCTestCase {
    static let fixtures = RecordParityTests.fixtures
    static let now = Date(timeIntervalSince1970: 1_767_323_045)

    func testSwiftAndRustAuthorizationMatchGoldenOutcomes() throws {
        let input = try JSONSerialization.jsonObject(with: Data(contentsOf: Self.fixtures.appendingPathComponent("authz.input.json"))) as! [String: Any]
        let cases = input["cases"] as! [[String: Any]]
        XCTAssertGreaterThan(cases.count, 500)
        var outcomes: [String: Any] = [:]
        for row in cases { outcomes[row["id"] as! String] = Self.outcome(row) }
        let url = Self.fixtures.appendingPathComponent("authz.expected.json")
        if ProcessInfo.processInfo.environment["CHAIN_REGENERATE_PARITY"] == "1" {
            XCTFail("The golden was recorded from the retired Swift engine and is frozen; edit it deliberately, with review.")
            return
        }
        let golden = (try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any])["outcomes"] as! [String: Any]
        XCTAssertEqual(Set(golden.keys), Set(outcomes.keys))
        var mismatches = 0
        for (id, value) in outcomes.sorted(by: { $0.key < $1.key }) {
            guard let reference = golden[id], try !RecordParityTests.equalJSON(value, reference) else { continue }
            mismatches += 1
            if mismatches <= 20 { XCTFail("\(id): \(value) != \(String(describing: golden[id]))") }
        }
        XCTAssertEqual(mismatches, 0)
    }

    static func attempt(_ body: () throws -> Any) -> Any { RecordParityTests.attempt(body) }
    static func grant(_ text: String) throws -> Grant { try Codec.decode(Grant.self, Data(text.utf8)) }
    static func ids(_ grants: [Grant]) -> [String] { grants.map(\.id.uuidString) }
    static func date(_ value: Any) -> Date { Date(timeIntervalSince1970: (value as! NSNumber).doubleValue) }

    static func outcome(_ row: [String: Any]) -> Any {
        switch row["op"] as! String {
        case "grant":
            return attempt {
                let value = try grant(row["input"] as! String)
                return ["encoded": String(decoding: try Codec.encode(value), as: UTF8.self),
                        "valid": (row["times"] as! [NSNumber]).map { value.valid(at: Date(timeIntervalSince1970: $0.doubleValue)) },
                        "includes": (row["agents"] as! [String]).map { value.includes(agent: $0) }]
            }
        case "grantNew":
            return attempt {
                let ttl = (row["ttl"] as? NSNumber)?.doubleValue
                let value = try Grant(agent: row["agent"] as? String, audience: GrantAudience(rawValue: row["audience"] as! String)!,
                    lifetime: GrantLifetime(rawValue: row["lifetime"] as! String)!, approval: GrantApproval(rawValue: row["approval"] as! String)!,
                    itemIDs: Set((row["itemIDs"] as! [String]).map { UUID(uuidString: $0)! }), fields: Set(row["fields"] as! [String]),
                    expiresAt: ttl.map { now.addingTimeInterval($0) }, now: now)
                return value.version
            }
        case "policy":
            let grants = (row["grants"] as! [String]).compactMap { try? grant($0) }
            let agent = row["agent"] as! String, time = date(row["time"]!)
            let item = UUID(uuidString: row["item"] as! String)!, field = row["field"] as! String
            let summaries = (row["summaries"] as! [[String: String]]).map {
                ItemSummary(id: UUID(uuidString: $0["id"]!)!, label: "Synthetic", category: Category(rawValue: $0["category"]!)!, createdAt: now, updatedAt: now)
            }
            let category = Category(rawValue: row["category"] as! String)!, type = CredentialFieldType(rawValue: row["fieldType"] as! String)!
            let system = row["system"] as! Bool
            return ["count": grants.count,
                    "permitted": attempt { ids(try AuthorizationPolicy.permitted(grants, agent: agent, at: time)) },
                    "visible": attempt { try AuthorizationPolicy.visible(grants, agent: agent, at: time, summaries: summaries).map(\.id.uuidString) },
                    "read": attempt { try AuthorizationPolicy.readGrant(grants, agent: agent, at: time, item: item, field: field)?.id.uuidString ?? NSNull() },
                    "disclosure": attempt {
                        guard let first = grants.first else { return NSNull() }
                        return try AuthorizationPolicy.disclosureAllowed(first, current: grants, agent: agent, at: time, category: category, fieldType: type, system: system)
                    },
                    "preview": attempt {
                        guard let first = grants.first else { return NSNull() }
                        return try AuthorizationPolicy.previewAllows(fields: first.fields, category: category, system: system,
                                                                     itemFields: [("username", .plaintext), ("password", type), ("url", .plaintext)])
                    },
                    "plan": attempt {
                        let plan = try AuthorizationPolicy.revocationPlan(agent: agent, grants: grants)
                        return ["grantIDs": plan.grantIDs.map(\.uuidString), "sharedGrantIDs": plan.sharedGrantIDs.map(\.uuidString), "revision": plan.revision]
                    }]
        case "limiter":
            var limiter = ApprovalLimiter()
            return (row["uptimes"] as! [NSNumber]).map { uptime in
                attempt { try limiter.reserve(uptime: uptime.doubleValue); return "ok" }
            }
        case "clock":
            return attempt {
                try AuthorizationPolicy.authorizationTime(latest: date(row["latest"]!), now: date(row["now"]!), startedAt: date(row["startedAt"]!),
                    startedUptime: (row["startedUptime"] as! NSNumber).doubleValue, uptime: (row["uptime"] as! NSNumber).doubleValue).timeIntervalSince1970
            }
        case "session":
            func n(_ key: String) -> Double { (row[key] as! NSNumber).doubleValue }
            return attempt { try SessionPolicy.expiry(unlockedAt: n("unlockedAt"), lastActivity: n("lastActivity"), now: n("now"), idle: n("idle"), lifetime: n("lifetime")) ?? "" }
        case "sessionLimits":
            return attempt { try SessionPolicy.validLimits(idle: (row["idle"] as! NSNumber).doubleValue, lifetime: (row["lifetime"] as! NSNumber).doubleValue) }
        case "lockReason":
            return SessionPolicy.lockReason(row["reason"] as! String)
        case "auditDigest":
            return attempt { try AuditChain.digest(Codec.decode(AuditEvent.self, Data((row["event"] as! String).utf8)), previous: row["previous"] as! String) }
        case "auditQuery":
            let q = row["query"] as! [String: Any]
            return attempt {
                let query = try AuditQuery(actor: q["actor"] as? String, itemID: (q["itemID"] as? String).flatMap(UUID.init(uuidString:)),
                    outcome: (q["outcome"] as? String).flatMap(AuditOutcome.init(rawValue:)),
                    since: q["since"].map(date), until: q["until"].map(date), limit: (q["limit"] as! NSNumber).intValue)
                return try (row["events"] as! [String]).map { query.matches(try Codec.decode(AuditEvent.self, Data($0.utf8))) }
            }
        default: preconditionFailure("unknown authorization parity op")
        }
    }
}
