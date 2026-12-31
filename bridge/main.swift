// TapprovalBridge — mirrors the local relay's pending cards into the
// user's private CloudKit database and carries decisions back, so the watch
// works anywhere, not just on the home Wi-Fi.
//
// Runs as a faceless agent on the Mac next to watch_relay.py. The relay
// stays the single integration point for the Claude Code hook; this bridge
// is a thin adapter on top of its HTTP API.
import CloudKit
import Foundation
import Security
import ServiceManagement

// The login item (1.1.0). The bridge registers its own, from the job file
// sealed inside this signed app (Contents/Library/LaunchAgents), so System
// Settings → Login Items lists it as "Tapproval" with the App Store logo.
// A job file the helper wrote into ~/Library/LaunchAgents was listed under
// the name on the signing certificate — the developer's legal name —
// whatever it said (tested 2026-10-24). Only an app can register itself, so
// the helper's installer asks through these switches, and reads the one
// word printed first: enabled, requires-approval (the user switched it off
// in Login Items), not-registered or not-found.
let loginItem = SMAppService.agent(plistName: "com.tapproval.bridge.plist")

func loginWord(_ status: SMAppService.Status) -> String {
    switch status {
    case .enabled: return "enabled"
    case .requiresApproval: return "requires-approval"
    case .notRegistered: return "not-registered"
    case .notFound: return "not-found"
    @unknown default: return "unknown"
    }
}

if let flag = CommandLine.arguments.dropFirst().first,
   ["--register", "--unregister", "--login-status"].contains(flag) {
    var failure: Error?
    do {
        if flag == "--register" { try loginItem.register() }
        if flag == "--unregister" { try loginItem.unregister() }
    } catch {
        failure = error
    }
    print(loginWord(loginItem.status))
    if let failure {
        FileHandle.standardError.write(Data("\(flag): \(failure.localizedDescription)\n".utf8))
    }
    // A register refused because the user switched Tapproval off is their
    // choice kept, not a failure.
    exit(failure == nil || loginItem.status == .requiresApproval ? 0 : 1)
}

let relayBase = URL(string: "http://127.0.0.1:8977")!
let database = CKContainer(identifier: "iCloud.app.tapproval")
    .privateCloudDatabase

/// Every CloudKit call goes through here, bounded. CloudKit's own default
/// waits a minute on a quiet connection, and one hung save used to hold the
/// whole tick, cards and answers alike (2026-10-16 review, L3).
func cloud<R>(_ body: (CKDatabase) async throws -> R) async throws -> R {
    let configuration = CKOperation.Configuration()
    configuration.timeoutIntervalForRequest = 10
    configuration.timeoutIntervalForResource = 20
    configuration.qualityOfService = .userInitiated
    return try await database.configuredWith(configuration: configuration, body: body)
}

struct Card: Codable { let id: String; let tier: String
    let headline: String; let detail: String; let project: String?
    // Question cards: "question" plus the phone app's exact option
    // labels. Stripping these would demote a question to a bare
    // permission card on the watch.
    let kind: String?; let options: [String]?
    // What a notification on a closed watch may offer ("go", "careful",
    // "stop", "ask"), decided by the relay's alert_bucket(). Absent from a
    // relay older than it, and then the strictest reading stands.
    let alert: String?
    // The rest of what the watch shows: a plan card's plan, the facts
    // chosen for an unknown tool, which session asked, and whether the
    // phone offers "don't ask again". Carried since 2026-09-30; a card
    // that came through iCloud used to arrive without them.
    let plan: String?; let facts: [[String]]?
    let sessionID: String?; let canAlways: Bool?
    // The session's title beside the repository on the wrist's place line,
    // added by the relay (helper 1.1.35). Install a bridge carrying it only
    // after `sessionTitle` is in the Production schema (RELEASING.md).
    let sessionTitle: String?
    // A plan card's plan with its bold and headings kept (helper 1.1.44).
    // Install a bridge carrying it only after `planMarked` is in the
    // Production schema (RELEASING.md).
    let planMarked: String?
    // Another agent's own words for allow and deny (helper 1.1.51). Install
    // a bridge carrying them only after `allowLabel` and `denyLabel` are in
    // the Production schema (RELEASING.md).
    let allowLabel: String?; let denyLabel: String?
    // Which agent asked: "codex", or absent for Claude Code (M2 of #390).
    // Install a bridge carrying it only after `agent` is in the Production
    // schema (RELEASING.md).
    let agent: String?
    // A question that takes several answers (helper 1.1.56). Install a
    // bridge carrying it only after `multiSelect` is in the Production
    // schema (RELEASING.md).
    let multiSelect: Bool?
    // A question's heading chip and each option's explanation (#610).
    // Install a bridge carrying them only after `questionHeader` and
    // `optionDetails` are in the Production schema (RELEASING.md).
    let questionHeader: String?; let optionDetails: [String]?
    // Install only after encInteraction exists in Production. The schema
    // carries question text and choices, so no plain copy is ever written.
    let interaction: InteractionPayload?
    var alertBucket: String { alert ?? (kind == "question" ? "ask" : "stop") }
    enum CodingKeys: String, CodingKey {
        case id, tier, headline, detail, project, kind, options, alert, plan, facts, interaction
        case sessionID = "session_id"
        case sessionTitle = "session_title"
        case canAlways = "can_always"
        case planMarked = "plan_marked"
        case allowLabel = "allow_label"
        case denyLabel = "deny_label"
        case agent
        case multiSelect = "multi_select"
        case questionHeader = "question_header"
        case optionDetails = "option_details"
    } }
/// A turn the wearer started from the watch has ended (#1009): the relay
/// says so in /pending, and the closed watch hears it as one "Claude
/// finished" notification. Absent from a relay older than it.
struct Finished: Codable { let id: String; let sessionID: String
    let agent: String?; let heading: String; let title: String?
    enum CodingKeys: String, CodingKey {
        case id, agent, heading, title
        case sessionID = "session_id"
    } }
struct Pending: Codable { let cards: [Card]; let finished: [Finished]? }

var mirrored: Set<String> = []
/// CloudKit save refusals in a row, and what the last one said. Three in a
/// row are a condition on the wrist, through /bridge-status; until then a
/// refusal is a blip. While refused, new saves wait for the server's
/// retry-after (or 30 s) instead of every card every 2 s, which told nobody
/// and grew the log (2026-10-25 review).
var saveFailures = 0
var lastSaveError = ""
var savesHeldUntil = Date.distantPast
/// A refusal that is about one record — a field the Production schema does
/// not know, say — waits for that card alone. Holding every save for it
/// kept each card behind it off iCloud for as long as it stayed pending
/// (2026-10-26 review).
var cardHeldUntil: [String: Date] = [:]

/// Is this refusal iCloud's as a whole (busy, throttled, offline, signed
/// out, full), or one record's? Only the first holds every save.
func holdsEverySave(_ error: Error) -> Bool {
    guard let error = error as? CKError else { return true }
    if error.retryAfterSeconds != nil { return true }
    switch error.code {
    case .requestRateLimited, .zoneBusy, .serviceUnavailable, .quotaExceeded,
         .notAuthenticated, .networkUnavailable, .networkFailure,
         .accountTemporarilyUnavailable:
        return true
    default:
        return false
    }
}
/// What the relay last took about the saves, so the post is made once per
/// change: nil until it has taken anything.
var relayTookSavesFailing: Bool?
let saveFailuresSaid = 3
/// Cards whose answer the relay has taken, until the relay stops listing
/// them: the tick may still hold a list fetched before the answer, and
/// mirroring one of those again would buzz the wrist a second time.
var answered: Set<String> = []

/// For every relay call: the shared session waits 60 s by default, on a
/// loop that ticks every 2.
let relaySession: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 5
    config.timeoutIntervalForResource = 10
    return URLSession(configuration: config)
}()

/// Local time with its offset, so a line in bridge.log can be set beside
/// the relay's log and a crash report without guessing when it was written.
let logClock: ISO8601DateFormatter = {
    let clock = ISO8601DateFormatter()
    clock.timeZone = .current
    return clock
}()

func log(_ message: String) {
    let line = "\(logClock.string(from: Date())) bridge: \(message)\n"
    FileHandle.standardError.write(Data(line.utf8))
}

/// The relay's pending cards, or nil when the relay could not say.
///
/// Nil, not []: an empty list means "retract every mirrored card", and a
/// relay that is merely restarting must not wipe the cards off every away
/// watch for the two seconds it takes to come back.
@MainActor func fetchPending() async -> Pending? {
    // source=bridge keeps these polls out of the relay's "watch seen"
    // diagnostics — only a real watch should count as a watch.
    guard let url = URL(string: relayBase.absoluteString + "/pending?source=bridge")
    else { return nil }
    guard let (data, response) = try? await relayData(for: URLRequest(url: url)),
        (response as? HTTPURLResponse)?.statusCode == 200,
        let pending = try? JSONDecoder().decode(Pending.self, from: data)
    else { return nil }
    return pending
}

// The tick and the answers' loop share `mirrored` and `answered`; each
// function that touches them runs on the main actor, so the two loops take
// turns at every await instead of racing.
@MainActor func mirror(_ card: Card) async {
    let record = CKRecord(recordType: "Card",
                          recordID: CKRecord.ID(recordName: card.id))
    record["tier"] = card.tier
    record["headline"] = card.headline
    record["detail"] = encryptedOnly ? nil : card.detail
    record["project"] = card.project
    record["kind"] = card.interaction == nil ? card.kind : "handoff"
    record["options"] = card.options
    record["alert"] = card.alertBucket
    // New fields need to be in the CloudKit Production schema before this
    // bridge is installed: Production refuses a record with a field it does
    // not know (RELEASING.md, "The Mac bridge"). CloudKit has no list of
    // lists, so the facts travel as JSON text.
    let facts = card.facts.flatMap {
        (try? JSONEncoder().encode($0)).flatMap { String(data: $0, encoding: .utf8) } }
    record["plan"] = encryptedOnly ? nil : card.plan
    record["facts"] = encryptedOnly ? nil : facts
    // What is being done also travels encrypted (#645 S12): CloudKit seals
    // `encryptedValues`, which with Advanced Data Protection on only the
    // user's own devices can open. A field is plain or encrypted for life,
    // hence the new names. The plain copies go once this computer's watch
    // reads these (`encryptedOnly`, #820); headline and tier stay plain for
    // good: the alert is built from them. Every watch that reads `encPlan`
    // draws marks, so the plan goes sealed with its bold kept.
    record.encryptedValues["encDetail"] = card.detail
    record.encryptedValues["encPlan"] = card.planMarked ?? card.plan
    record.encryptedValues["encFacts"] = facts
    if let payload = card.interaction, payload.isSupported,
       let data = try? JSONEncoder().encode(payload), let text = String(data: data, encoding: .utf8) {
        record.encryptedValues["encInteraction"] = text
    }
    record["sessionId"] = card.sessionID
    record["canAlways"] = card.canAlways.map { ($0 ? 1 : 0) as Int64 }
    record["sessionTitle"] = card.sessionTitle
    record["planMarked"] = encryptedOnly ? nil : card.planMarked
    record["allowLabel"] = card.allowLabel
    record["denyLabel"] = card.denyLabel
    record["agent"] = card.agent
    record["multiSelect"] = card.multiSelect.map { ($0 ? 1 : 0) as Int64 }
    record["questionHeader"] = card.questionHeader
    record["optionDetails"] = card.optionDetails
    record["marker"] = 1 as Int64
    do {
        _ = try await cloud { try await $0.save(record) }
        mirrored.insert(card.id)
        savesWorked()
        // T1 of the buzz-when-closed latency measurement, next to the
        // relay's "queued <id> ... at <ms>" (T0).
        log("mirrored \(card.id) \(card.alertBucket) at "
            + "\(Int(Date().timeIntervalSince1970 * 1000)) \(card.tier) \(card.headline)")
    } catch let error as CKError where error.code == .serverRecordChanged {
        mirrored.insert(card.id)
        savesWorked()
    } catch {
        saveFailures += 1
        lastSaveError = error.localizedDescription
        let wait = (error as? CKError)?.retryAfterSeconds ?? 30
        if holdsEverySave(error) {
            savesHeldUntil = Date().addingTimeInterval(wait)
            log("mirror failed (\(saveFailures) in a row, next try in \(Int(wait)) s): \(lastSaveError)")
        } else {
            cardHeldUntil[card.id] = Date().addingTimeInterval(wait)
            log("mirror of \(card.id) refused (\(saveFailures) in a row, that card again in "
                + "\(Int(wait)) s, the others now): \(lastSaveError)")
        }
    }
}

/// A save went through: the run of refusals is over.
@MainActor func savesWorked() {
    saveFailures = 0
    lastSaveError = ""
    savesHeldUntil = .distantPast
}

/// Tell the relay when the saves have been refused `saveFailuresSaid` times
/// in a row, and again when they work, once per change. No answer is a
/// relay restarting; the next tick asks again.
@MainActor func reportSaves() async {
    let failing = saveFailures >= saveFailuresSaid
    if relayTookSavesFailing == failing { return }
    var saves: [String: Any] = ["failing": failing]
    if failing { saves["error"] = lastSaveError }
    guard let status = await postJSON("bridge-status", ["saves": saves]) else { return }
    if (200..<300).contains(status) { relayTookSavesFailing = failing }
}

/// Which mirrored cards to take out of iCloud, look by look.
///
/// A relay that has just restarted answers with an empty list until each
/// hook has posted its card again, under the same id and within a second or
/// so. One such look used to take a waiting card out of iCloud, and the
/// next put it back: a second buzz for the same question (#1930). So a card
/// goes only after `most` looks in a row without it, four seconds or more.
/// A card answered on the wrist does not wait for this (`drainDecisions`).
struct AbsentCards {
    static let most = 3
    private var looks: [String: Int] = [:]

    /// One answer from the relay: the cards now gone for good.
    mutating func look(mirrored: Set<String>, pending: Set<String>) -> Set<String> {
        var next: [String: Int] = [:]
        for id in mirrored.subtracting(pending) { next[id] = (looks[id] ?? 0) + 1 }
        looks = next.filter { $0.value < Self.most }
        return Set(next.filter { $0.value >= Self.most }.keys)
    }

    /// The relay did not answer: the looks before a restart do not count
    /// towards the ones after it.
    mutating func relaySilent() { looks = [:] }
}

var absentCards = AbsentCards()

@MainActor func unmirror(_ id: String) async {
    _ = try? await cloud { try await $0.deleteRecord(withID: CKRecord.ID(recordName: id)) }
    mirrored.remove(id)
}

func relayRequest(_ path: String) -> URLRequest {
    URLRequest(url: relayBase.appendingPathComponent(path))
}

// MARK: - Proven relay answers
//
// Kept to Foundation and RelaySigning: the suite compiles this region alone
// and runs it against a relay that proves itself and several that do not.

enum RelayRefusal: Error {
    case noKey
    case unproven(path: String, status: Int)
}

/// `request`, signed v2 with `key` and sent; its answer only if it carries
/// the relay's proof2 over this nonce, its status and its body.
///
/// Signing alone proved the bridge to the relay and nothing the other way:
/// whatever held port 8977 could hand the bridge cards to mirror and a
/// /tunnel address to put in iCloud for every away watch to adopt
/// (2026-10-16 review, S10). Only the relay holding the key can make this
/// proof, and an answer without it is no answer.
func provenData(for request: URLRequest, key: String?,
                session: URLSession) async throws -> (Data, HTTPURLResponse) {
    guard let key, !key.isEmpty else { throw RelayRefusal.noKey }
    var signed = request
    let nonce = RelaySigning.nonce()
    signed.setValue(RelaySigning.header(key: key, request: request, nonce: nonce,
                                        stamp: Int(Date().timeIntervalSince1970), v2: true),
                    forHTTPHeaderField: "X-Tapproval-Signature")
    let (data, response) = try await session.data(for: signed)
    let http = response as? HTTPURLResponse
    let status = http?.statusCode ?? 0
    guard let http, let proof = http.value(forHTTPHeaderField: "X-Tapproval-Proof2"),
          proof == RelaySigning.proof2(key: key, nonce: nonce, status: status, body: data)
    else { throw RelayRefusal.unproven(path: request.url?.path ?? "?", status: status) }
    return (data, http)
}

// MARK: - End of proven relay answers

var refusalsSaid: Set<String> = []

/// Each kind of refusal once in bridge.log: a relay too old for a route
/// answers it unproven on every look, and a squatter on every tick.
@MainActor func sayOnce(_ refusal: RelayRefusal) {
    let line: String
    switch refusal {
    case .noKey:
        line = "no key in ~/.tapproval/data/auth.json or ~/.tapproval-auth.json; the relay cannot be asked"
    case let .unproven(path, status):
        line = "an answer from \(path) (HTTP \(status)) without the relay's proof; ignored"
    }
    if refusalsSaid.insert(line).inserted { log(line) }
}

/// Every relay call goes through here, signed with the bootstrap key at the
/// last moment — after the body is set, because the signature covers it —
/// and believed only when the answer proves the same key.
///
/// Loopback reads need no key, but /decision does: a command Claude runs
/// is a local process too, and must not answer its own card. This used to
/// send the key itself in X-Tapproval-Token, which kept the relay
/// accepting a key sent in the clear from every caller.
@MainActor func relayData(for request: URLRequest) async throws -> (Data, URLResponse) {
    do {
        return try await provenData(for: request, key: bootstrapToken(), session: relaySession)
    } catch let refusal as RelayRefusal {
        sayOnce(refusal)
        throw refusal
    }
}

/// The HTTP status the relay answered with, or nil when it did not answer.
@discardableResult
func postJSON(_ path: String, _ body: [String: Any]) async -> Int? {
    var request = relayRequest(path)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try? JSONSerialization.data(withJSONObject: body)
    guard let (_, response) = try? await relayData(for: request)
    else { return nil }
    return (response as? HTTPURLResponse)?.statusCode
}

/// Did the relay take the answer — or refuse it for good? Either way the
/// Decision record has done its job. False only when trying again later
/// could change the outcome: no reply at all, a relay still starting, a
/// key it does not know yet, a rate limit.
///
/// The watch has already said "Sent via iCloud". Deleting the record on a
/// failed post lost that answer with nothing anywhere saying so, and the
/// prompt fell back to the terminal — CloudRelay.swift calls exactly that
/// the worst failure this app has.
func postDecision(cardID: String, verdict: String, answer: String?) async -> Bool {
    var body: [String: Any] = ["id": cardID, "decision": verdict]
    if let answer { body["answer"] = answer }
    guard let status = await postJSON("decision", body) else { return false }
    if status == 403 || status == 429 || status >= 500 { return false }
    return true
}

/// Forms need the response body as well as a status. Authentication and
/// response verification remain in relayData, shared with every bridge call.
func postInteractionDecision(cardID: String, verdict: String, answer: String?) async -> InteractionRelayOutcome {
    var body: [String: Any] = ["id": cardID, "decision": verdict]
    if let answer { body["answer"] = answer }
    var request = relayRequest("decision")
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try? JSONSerialization.data(withJSONObject: body)
    guard let (data, response) = try? await relayData(for: request),
          let status = (response as? HTTPURLResponse)?.statusCode else { return .retry }
    return InteractionRelayOutcome.read(status: status, data: data)
}

var interactionReceiptCache = InteractionReceiptCache()
var interactionReceiptKey: String?
let interactionReceiptStorage = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
    .appendingPathComponent(".tapproval/data/interaction-receipts.sealed")

@MainActor func recordInteractionReceipt(_ record: CKRecord, cardID: String, verdict: String) async {
    guard record["receiptV1"] as? String == "pending", record["marker"] as? Int64 == 1,
          record.recordID.recordName == "decision-\(cardID)",
          ["answer", "deny", "dismiss"].contains(verdict) else { return }
    // Never use a plaintext value for this protocol, even if an old field
    // is present beside the encrypted form answer.
    let answer = record.encryptedValues["encAnswer"] as? String
    let now = Date().timeIntervalSince1970
    let key = bootstrapToken()
    if key != interactionReceiptKey {
        // A key rotation also retires the previous computer identity's
        // memory cache. Missing/old-key disk evidence never confirms a tap.
        interactionReceiptKey = key
        interactionReceiptCache = InteractionReceiptCache(storage: interactionReceiptStorage, key: key, now: now)
    }
    let remembered = interactionReceiptCache.outcome(id: record.recordID.recordName,
        changeTag: record.recordChangeTag, verdict: verdict, answer: answer, now: now)
    let outcome: InteractionRelayOutcome
    if (verdict == "answer" && answer == nil) || (verdict == "dismiss" && answer != nil) { outcome = .refused(nil) }
    else if let remembered { outcome = remembered }
    else {
        outcome = await postInteractionDecision(cardID: cardID, verdict: verdict, answer: answer)
        if !interactionReceiptCache.remember(id: record.recordID.recordName,
                changeTag: record.recordChangeTag, verdict: verdict, answer: answer, outcome: outcome, now: now) {
            log("could not preserve the form receipt across a bridge restart; keeping its result in memory")
        }
    }
    switch outcome {
    case .retry: return
    case .accepted:
        record["receiptV1"] = "accepted"
        record["receiptReason"] = nil
    case .refused(let reason):
        record["receiptV1"] = "refused"
        record["receiptReason"] = reason
    }
    record["marker"] = 2 as Int64
    do { _ = try await cloud { try await $0.save(record) } }
    catch {
        log("could not save the form receipt for \(cardID); keeping its relay result")
        return
    }
    if outcome == .accepted {
        answered.insert(cardID)
        await unmirror(cardID)
    }
    // A refused form can still be waiting with the relay. Keep its card
    // mirrored so the wearer can correct an answer without starting over.
}

/// Receipts survive reconnects for a day; old readers never query marker 2.
@MainActor func sweepInteractionReceipts() async {
    let query = CKQuery(recordType: "Decision", predicate: NSPredicate(format: "marker == 2"))
    var page = try? await cloud { try await $0.records(matching: query, resultsLimit: 100) }
    while let (results, cursor) = page {
        for (id, result) in results {
            guard let record = try? result.get(), let at = record.modificationDate,
                  Date().timeIntervalSince(at) > 86400,
                  ["accepted", "refused"].contains(record["receiptV1"] as? String ?? "") else { continue }
            _ = try? await cloud { try await $0.deleteRecord(withID: id) }
        }
        guard let cursor else { break }
        page = try? await cloud { try await $0.records(continuingMatchFrom: cursor, resultsLimit: 100) }
    }
}

@MainActor func drainDecisions() async {
    let query = CKQuery(recordType: "Decision",
                        predicate: NSPredicate(format: "marker == 1"))
    guard let (results, _) = try? await cloud({
        try await $0.records(matching: query, resultsLimit: 20) }) else { return }
    for (recordID, result) in results {
        guard let record = try? result.get(),
              let cardID = record["cardId"] as? String,
              let verdict = record["verdict"] as? String else { continue }
        log("decision from watch: \(verdict) for \(cardID)")
        if record["receiptV1"] != nil {
            await recordInteractionReceipt(record, cardID: cardID, verdict: verdict)
            continue
        }
        guard await postDecision(cardID: cardID, verdict: verdict,
                                 answer: record.encryptedValues["encAnswer"] as? String ?? record["answer"] as? String) else {
            log("relay did not take the decision for \(cardID); keeping it for the next look")
            continue
        }
        answered.insert(cardID)
        _ = try? await cloud { try await $0.deleteRecord(withID: recordID) }
        await unmirror(cardID)
    }
}

// MARK: - Address book: the watch finds its way home through iCloud
//
// The tunnel URL changes when the computer restarts (and, with a helper
// older than 1.1.27, on every relay restart); a watch that left the house
// with the old one is stranded. Mirroring the current addresses
// (and the pairing token) into a well-known record lets an away watch
// re-learn them without ever being on the home Wi-Fi.

/// The certificate the relay's encrypted listener answers with, from
/// /tunnel's "tls" (helper with #645 S4): an away watch learns it here for
/// the tailnet address, which it may never have asked at home.
struct TLSPin: Codable, Equatable { let port: Int; let sha256: String }

struct Tunnel: Codable {
    let url: String?; let tailscale: String?; let tls: TLSPin?
    /// 1 once this computer's watch has shown it runs 2.1 or newer (#820).
    let updatedWatch: Int?
    enum CodingKeys: String, CodingKey {
        case url, tailscale, tls
        case updatedWatch = "updated_watch"
    }
}

/// Whether to stop writing the readable iCloud copies of a card's details
/// and the pairing key (#820): only once the relay has seen this computer's
/// watch run 2.1 or newer, which reads the encrypted ones. Until then, and
/// with a helper that does not say, a watch on 2.0 keeps its details.
var encryptedOnly = false

var lastMirroredInfo: [String?] = []

/// The bootstrap key, read straight from the relay's own 0600 auth file.
///
/// This used to be fetched from `GET /pair`, which meant that endpoint had
/// to answer local callers — and on the tunnel listener a local caller is
/// cloudflared, so the whole internet could ask for the key. Reading the
/// file removes /pair's last legitimate caller, and it keeps working while
/// the relay is restarting, where the old fetch would mirror a nil token
/// and strand an away watch.
///
/// The key lives in ~/.tapproval/data/ since 1.0.1. The helper moves it
/// there from ~/.tapproval-auth.json only once a bridge that reads the new
/// place is installed, so the old place is still read for a helper that
/// has not moved it yet.
let authFiles = ["~/.tapproval/data/auth.json", "~/.tapproval-auth.json"]

func bootstrapToken() -> String? {
    for name in authFiles {
        let path = (name as NSString).expandingTildeInPath
        guard let data = FileManager.default.contents(atPath: path) else {
            continue
        }
        guard let root = try? JSONSerialization.jsonObject(with: data)
                  as? [String: Any],
              root["version"] as? Int == 1
        else { return nil }
        return root["bootstrap"] as? String
    }
    return nil
}

/// When to put the relay's address and key into iCloud: at start, then
/// every 5th tick (~10 s) until one save has worked, then every ~30 s.
/// The start's try comes before the relay the bridge has just woken is
/// listening, and waiting 5 min for the next left a new watch pairing over
/// Wi-Fi, with an "Allow" box on the Mac (onboarding ADR, 2026-11-30). The
/// same 5 min stood between a new away address and a watch away from home,
/// which has no other way to learn it (2026-12-31 review). A
/// Mac with no iCloud account has nowhere to put it, so it is not pressed.
/// A try that finds nothing changed costs one local request, no iCloud.
func relayInfoDue(ticks: Int, mirroredOnce: Bool, iCloud: String?) -> Bool {
    if ticks % 15 == 0 { return true }
    return !mirroredOnce && iCloud != "noAccount" && iCloud != "restricted"
        && ticks % 5 == 0
}

/// The certificate as text, its fields in a fixed order: left to itself the
/// encoder writes the same two now one way round, now the other, and each
/// turn read as a change and was saved (2026-12-31 review).
func pinNote(_ pin: TLSPin) -> String? {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    return (try? encoder.encode(pin)).flatMap { String(data: $0, encoding: .utf8) }
}

@MainActor func mirrorRelayInfo() async {
    guard let (tunnelData, _) = try? await relayData(
        for: relayRequest("tunnel")),
        let tunnel = try? JSONDecoder().decode(Tunnel.self, from: tunnelData)
    else { return }
    let token = bootstrapToken()
    // Save only on actual change — the addresses rotate once per relay
    // restart, not per poll, and 288 identical writes a day are pure
    // quota and log noise.
    let pin = tunnel.tls.flatMap(pinNote)
    encryptedOnly = tunnel.updatedWatch == 1
    let triple = [tunnel.url, tunnel.tailscale, token, pin, encryptedOnly ? "sealed" : "both"]
    if triple == lastMirroredInfo { return }
    let id = CKRecord.ID(recordName: "relay-info")
    let record = (try? await cloud { try await $0.record(for: id) })
        ?? CKRecord(recordType: "RelayInfo", recordID: id)
    record["url"] = tunnel.url
    record["tailscale"] = tunnel.tailscale
    // Sealed as the card's detail is (#645 S12). The plain copy goes with
    // the card's (#820); nil also clears the one an earlier save left.
    record["token"] = encryptedOnly ? nil : token
    record.encryptedValues["encToken"] = token
    // Encrypted only: no watch before this one reads a pin from iCloud.
    record.encryptedValues["encTls"] = pin
    do {
        _ = try await cloud { try await $0.save(record) }
        lastMirroredInfo = triple
        // The host only: the path after it is the tunnel's secret, and this
        // log is a plain file (2026-09-30 review).
        let host = tunnel.url.flatMap { URL(string: $0)?.host } ?? "none"
        log("relay-info mirrored (tunnel: \(host))")
    } catch {
        log("relay-info mirror failed: \(error.localizedDescription)")
    }
}

// MARK: - Presence: the watch's cloud heartbeat, reported to the relay
//
// The relay queues cards whether or not a watch is around, but /health
// tells the wrist when one was last seen. An away watch can't poll the
// relay's socket, but it re-saves a heartbeat record while it checks
// iCloud — reading that record's server-side modification date and
// reporting the age keeps that answer honest in both directions.

@MainActor func relayHeartbeat() async {
    guard let record = try? await cloud({
        try await $0.record(for: CKRecord.ID(recordName: "watch-presence")) }),
        let seen = record.modificationDate else { return }
    let age = Int(Date().timeIntervalSince(seen))
    // Report the raw age (clock skew aside) and let the relay — the one
    // owner of the presence rule — judge freshness; a copied threshold
    // here would silently drift the day the relay's changes.
    guard age >= 0 else { return }
    await postJSON("heartbeat", ["watch_seen_seconds_ago": age])
    watchAsked = seen
}

// MARK: - The computer's own sign of life
//
// Everything else in iCloud stays when this Mac sleeps or is switched off:
// the address note, and with it "All clear" on a wrist that nobody watches
// over (2026-12-31 review). So the Mac says that it is there, in a record of
// the type the watch's own heartbeat has, and the watch compares the two by
// iCloud's clock.

/// When iCloud last heard the watch ask, and the ask last answered.
var watchAsked: Date?
var askAnswered: Date?
var signedAt = Date.distantPast

/// Whether to say it now: at once when the watch has asked since, which it
/// does every 30 s while it looks through iCloud, and otherwise every four
/// minutes, so a watch that has just opened knows without asking.
func signOfLifeDue(asked: Date?, answered: Date?, signedAgo: TimeInterval) -> Bool {
    signedAgo > 240 || (asked != nil && asked != answered)
}

/// Said only on a tick the relay answered: a bridge on its own carries no
/// cards. One look at the relay is enough, and the save is one small record.
@MainActor func signOfLife() async {
    let asked = watchAsked
    guard Date() >= savesHeldUntil,           // iCloud refused just now: wait it out
          signOfLifeDue(asked: asked, answered: askAnswered,
                        signedAgo: Date().timeIntervalSince(signedAt)) else { return }
    let id = CKRecord.ID(recordName: "computer-presence")
    let record = CKRecord(recordType: "Presence", recordID: id)
    record["at"] = Date()
    // Over whatever is there: only the time matters, so nothing is read first.
    guard (try? await cloud({
        try await $0.modifyRecords(saving: [record], deleting: [], savePolicy: .allKeys)
            .saveResults[id]?.get() })) != nil else { return }
    signedAt = Date()
    askAnswered = asked
}

// MARK: - iCloud status, told to the relay
//
// A Mac signed out of iCloud mirrors nothing, and until now only the first
// line of bridge.log said so. The relay turns this into a condition on the
// wrist's Connection screen (route B, #378); a relay older than that route
// answers 404, which changes nothing here.

/// CKAccountStatus as the relay's /bridge-status reads it.
func iCloudName(_ status: CKAccountStatus?) -> String {
    switch status {
    case .available: return "available"
    case .noAccount: return "noAccount"
    case .restricted: return "restricted"
    case .temporarilyUnavailable: return "temporarilyUnavailable"
    case .couldNotDetermine, .none: return "couldNotDetermine"
    @unknown default: return "couldNotDetermine"
    }
}

/// What bridge.log says, for a person reading it.
func iCloudWords(_ name: String) -> String {
    switch name {
    case "noAccount": return "NO ACCOUNT — sign this Mac into iCloud"
    case "temporarilyUnavailable": return "temporarily unavailable"
    case "couldNotDetermine": return "could not determine"
    default: return name
    }
}

var lastSeenICloud: String?
var relayTookICloud: String?
var saidStatusRouteMissing = false

/// Look at the account; tell the relay when what it holds is out of date.
///
/// Sent again until the relay takes it, so a relay that was restarting, or
/// is newer than the bridge's last post, still learns it. A refusal is said
/// once: until the helper carries the route, every post is a 404.
@MainActor func reportICloud() async {
    let name = iCloudName(try? await CKContainer(
        identifier: "iCloud.app.tapproval").accountStatus())
    if let last = lastSeenICloud, last != name {
        log("iCloud account now: \(iCloudWords(name))")
    }
    lastSeenICloud = name
    if relayTookICloud == name { return }
    // No answer at all is a relay restarting: the next look sends it again.
    guard let status = await postJSON("bridge-status", ["icloud": name]) else { return }
    if (200..<300).contains(status) {
        relayTookICloud = name
    } else if !saidStatusRouteMissing {
        saidStatusRouteMissing = true
        log("the relay did not take the iCloud status (HTTP \(status)); "
            + "a helper with /bridge-status will")
    }
}

/// Remember every card iCloud holds, so the tick retracts the ones the
/// relay is not waiting on.
///
/// `mirrored` lives in memory, so a bridge that restarted — a crash, a
/// reboot, a login — forgot every Card record it had written, and none was
/// ever removed: an away watch showed cards that no longer existed, took
/// them as proof a computer was there, and past twenty of them the
/// unsorted query could leave out the live one (2026-09-25 review). It
/// deletes nothing itself: one look at a relay that has just restarted is
/// no proof a card is gone (`AbsentCards`).
@MainActor func reconcileCards() async {
    let query = CKQuery(recordType: "Card", predicate: NSPredicate(format: "marker == 1"))
    var page = try? await cloud { try await $0.records(matching: query, resultsLimit: 100) }
    while let (results, cursor) = page {
        for (recordID, _) in results { mirrored.insert(recordID.recordName) }
        guard let cursor else { break }
        page = try? await cloud {
            try await $0.records(continuingMatchFrom: cursor, resultsLimit: 100) }
    }
}

/// The CloudKit environment this copy's signature points at, or nil.
func signedEnvironment() -> String? {
    guard let task = SecTaskCreateFromSelf(nil) else { return nil }
    return SecTaskCopyValueForEntitlement(
        task, "com.apple.developer.icloud-container-environment" as CFString, nil)
        as? String
}

/// Save the specimen card to Production and delete it; true only when
/// Production took every field on it.
///
/// Nobody sees it: marker 0 is outside the watch's query and the bridge's
/// own sweep, and its alert matches none of the watch's subscriptions, so
/// no wrist buzzes while it exists.
func probeProduction(_ card: CKRecord) async -> Bool {
    let environment = signedEnvironment()
    guard environment == "Production" else {
        print("probe: this copy is signed for \(environment ?? "no iCloud environment"), "
            + "not Production; run it on the exported Developer ID app")
        return false
    }
    // A Card's alert matches no bucket, and marker 0 is outside every
    // query and subscription, a Finished one's included: nothing buzzes.
    if card.recordType == "Card" { card["alert"] = "probe-never-matches" }
    card["marker"] = 0 as Int64
    let fields = card.allKeys().sorted().joined(separator: ", ")
    do {
        _ = try await cloud { try await $0.save(card) }
        print("probe save: OK — Production takes every field the bridge writes: \(fields)")
    } catch {
        let code = (error as? CKError).map { " [CKError \($0.code.rawValue)]" } ?? ""
        print("probe save: REFUSED\(code): \(error.localizedDescription)")
        print("  fields on the card: \(fields)")
        print("  Deploy Schema Changes to Production before releasing this bridge "
            + "(RELEASING.md, \"The Mac bridge\").")
        return false
    }
    do {
        _ = try await cloud { try await $0.deleteRecord(withID: card.recordID) }
        print("probe delete: OK")
    } catch let error as CKError where error.code == .unknownItem {
        print("probe delete: nothing to delete")
    } catch {
        print("probe delete FAILED, remove Card \(card.recordID.recordName) by hand: "
            + error.localizedDescription)
        return false
    }
    return true
}

// MARK: - "Claude finished" (#1009)
//
// A Finished record per wrist-started turn that ended; the watch's
// subscription to the type turns each into one notification while the app
// is closed, and the switch in its Settings removes that subscription.
// The heading, the session's name and the answer's first line are plain
// fields, as a card's headline is: an iCloud alert can only be built from
// plain ones. Install a bridge carrying this only after `Finished` and its
// fields (marker queryable) are in the Production schema (RELEASING.md).

/// Finished records this bridge saved, and when: deleted an hour on, by the
/// sweep, so iCloud holds no answers for longer than the news lasts.
var finishedSaved: [String: Date] = [:]
let finishedKept: TimeInterval = 3600

/// "Finished" saves iCloud refused: each is tried once more, a minute on,
/// then left for as long as the relay lists it. The refusal used to be kept
/// as a save made long ago, which the sweep then deleted from iCloud, where
/// it never was, and forgot, so it was tried again (#1930).
struct FinishedRefusals {
    static let again: TimeInterval = 60
    private var tries: [String: (count: Int, last: Date)] = [:]

    func due(_ id: String, now: Date) -> Bool {
        guard let past = tries[id] else { return true }
        return past.count < 2 && now.timeIntervalSince(past.last) >= Self.again
    }

    mutating func refused(_ id: String, now: Date) {
        tries[id] = ((tries[id]?.count ?? 0) + 1, now)
    }

    /// Forget what the relay no longer lists: it will not be asked again.
    mutating func keep(only listed: Set<String>) {
        tries = tries.filter { listed.contains($0.key) }
    }
}

var finishedRefusals = FinishedRefusals()

@MainActor func mirrorFinished(_ events: [Finished]) async {
    finishedRefusals.keep(only: Set(events.map(\.id)))
    for event in events where finishedSaved[event.id] == nil
        && finishedRefusals.due(event.id, now: Date()) {
        if Date() < savesHeldUntil { return }
        let record = CKRecord(recordType: "Finished",
                              recordID: CKRecord.ID(recordName: event.id))
        record["heading"] = event.heading
        record["title"] = event.title ?? ""
        record["sessionId"] = event.sessionID
        record["agent"] = event.agent
        record["marker"] = 1 as Int64
        do {
            _ = try await cloud { try await $0.save(record) }
            finishedSaved[event.id] = Date()
            log("finished \(event.id) mirrored")
        } catch let error as CKError where error.code == .serverRecordChanged {
            finishedSaved[event.id] = Date()
        } catch {
            // Never held like a card: a refusal here (a schema without the
            // type, most likely) must not keep cards off iCloud.
            finishedRefusals.refused(event.id, now: Date())
            log("finished \(event.id) refused: \(error.localizedDescription)")
        }
    }
}

/// Delete Finished records past their hour, this run's and an earlier one's.
@MainActor func sweepFinished() async {
    let now = Date()
    for (id, saved) in finishedSaved where now.timeIntervalSince(saved) > finishedKept {
        _ = try? await cloud { try await $0.deleteRecord(withID: CKRecord.ID(recordName: id)) }
        finishedSaved[id] = nil
    }
    let query = CKQuery(recordType: "Finished", predicate: NSPredicate(format: "marker == 1"))
    guard let (results, _) = try? await cloud({
        try await $0.records(matching: query, resultsLimit: 100) }) else { return }
    for (recordID, result) in results where finishedSaved[recordID.recordName] == nil {
        guard let record = try? result.get(),
              now.timeIntervalSince(record.creationDate ?? now) > finishedKept else { continue }
        _ = try? await cloud { try await $0.deleteRecord(withID: recordID) }
    }
}

var ticks = 0
/// Whether the relay answered this tick.
var relayAnswered = false

@MainActor func tick() async {
    if let answer = await fetchPending() {
        let pending = answer.cards
        await mirrorFinished(answer.finished ?? [])
        let pendingIDs = Set(pending.map(\.id))
        answered.formIntersection(pendingIDs)
        // At start, then once a minute: what an earlier bridge left behind.
        if ticks % 30 == 0 { await reconcileCards() }
        // Read afresh for each card: an answer can land at any await here.
        cardHeldUntil = cardHeldUntil.filter { pendingIDs.contains($0.key) }
        for card in pending where !mirrored.contains(card.id) && !answered.contains(card.id) {
            if Date() < savesHeldUntil { break }   // iCloud refused just now: wait it out
            if let until = cardHeldUntil[card.id], Date() < until { continue }   // this one alone
            await mirror(card)
        }
        for stale in absentCards.look(mirrored: mirrored, pending: pendingIDs) {
            await unmirror(stale)   // hook gave up; retract the card
            log("removed a card the relay no longer holds: \(stale)")
        }
        await reportSaves()
        relayAnswered = true
    } else {
        absentCards.relaySilent()
        relayAnswered = false
    }
    // The watch rewrites its presence record at most every 30s; fetching
    // it every 2s tick would be ~43k CloudKit reads a day for nothing.
    if ticks % 15 == 0 {
        await relayHeartbeat()
        if relayAnswered { await signOfLife() }
    }
    if ticks % 300 == 0 { await sweepFinished() }   // at start, then every ~10 min
    ticks += 1
}

// --seed: run once against the DEVELOPMENT environment to JIT-create
// every record type with every field; Bridge/seed-development.sh builds,
// signs and runs it. Production forbids new types; the schema is born here and
// promoted with CloudKit Console's "Deploy Schema Changes" button.
//
// --probe-production: the same specimen Card, saved to the Production
// database and deleted again. release-bridge.sh runs it on the exported app
// before anything is published: Production refuses a whole record with one
// field it does not know, so a bridge released ahead of its schema stops
// every mirrored card without a word (#616 added two). One specimen serves
// both, so the probe can never ask less than the seed registers.
let seeding = CommandLine.arguments.contains("--seed")
let probing = CommandLine.arguments.contains("--probe-production")
if seeding && probing {
    print("--seed writes to Development and --probe-production to Production; pick one")
    exit(2)
}
if seeding || probing {
    var specimens: [CKRecord] = []
    let card = CKRecord(recordType: "Card", recordID: CKRecord.ID(recordName: seeding
        ? "seed-card" : "probe-card-\(Int(Date().timeIntervalSince1970))"))
    card["tier"] = "HIGH"; card["headline"] = "seed"; card["detail"] = "seed"
    card["project"] = "seed"; card["kind"] = "question"
    card["options"] = ["a", "b"]; card["alert"] = "stop"
    card["sessionTitle"] = "seed"
    // Every field mirror() writes, or Production never learns it: the seed
    // missed these four from 2026-09-30, and Production refused canAlways
    // on every card a newer bridge mirrored (2026-10-02).
    card["plan"] = "seed"; card["facts"] = "[]"; card["sessionId"] = "seed"
    card["canAlways"] = 1 as Int64
    card["planMarked"] = "seed"
    card["allowLabel"] = "seed"; card["denyLabel"] = "seed"
    card["agent"] = "seed"
    card["multiSelect"] = 1 as Int64
    card["questionHeader"] = "seed"; card["optionDetails"] = ["a", "b"]
    card.encryptedValues["encDetail"] = "seed"; card.encryptedValues["encPlan"] = "seed"
    card.encryptedValues["encFacts"] = "[]"
    card.encryptedValues["encInteraction"] = #"{"version":1,"fields":[{"id":"seed","label":"seed","kind":"text","required":true}],"can_decline":false}"#
    card["marker"] = 1 as Int64
    // Every field mirrorFinished() writes (#1009).
    let finished = CKRecord(recordType: "Finished", recordID: CKRecord.ID(recordName: seeding
        ? "seed-finished" : "probe-finished-\(Int(Date().timeIntervalSince1970))"))
    finished["heading"] = "seed"; finished["title"] = "seed"
    finished["sessionId"] = "seed"; finished["agent"] = "seed"
    finished["marker"] = 1 as Int64
    let decision = CKRecord(recordType: "Decision", recordID: CKRecord.ID(recordName: seeding
        ? "seed-decision" : "probe-decision-\(Int(Date().timeIntervalSince1970))"))
    decision["cardId"] = "seed"; decision["verdict"] = "allow"
    decision["answer"] = "seed"; decision["marker"] = 1 as Int64
    decision.encryptedValues["encAnswer"] = "seed"
    decision["receiptV1"] = "pending"; decision["receiptReason"] = "expired"
    if probing {
        let cardTaken = await probeProduction(card)
        let finishedTaken = await probeProduction(finished)
        let decisionTaken = await probeProduction(decision)
        exit(cardTaken && finishedTaken && decisionTaken ? 0 : 1)
    }
    specimens.append(card)
    specimens.append(finished)
    specimens.append(decision)
    let presence = CKRecord(recordType: "Presence",
                            recordID: CKRecord.ID(recordName: "watch-presence"))
    presence["at"] = Date()
    specimens.append(presence)
    // A record of its own: in an account whose bridge already left the
    // real "relay-info", saving one by that name is refused ("record to
    // insert already exists"), and the fields added since never register
    // (encToken, 2026-10-23).
    let info = CKRecord(recordType: "RelayInfo",
                        recordID: CKRecord.ID(recordName: "seed-relay-info"))
    info["url"] = "https://seed.example"; info["tailscale"] = "https://seed"
    info["token"] = "seed"
    info.encryptedValues["encToken"] = "seed"
    info.encryptedValues["encTls"] = #"{"port":1,"sha256":"seed"}"#
    specimens.append(info)
    for record in specimens {
        do {
            _ = try await cloud { try await $0.save(record) }
            log("seeded \(record.recordType)")
        } catch {
            log("seed \(record.recordType) FAILED: \(error.localizedDescription)")
        }
    }
    // The types survive their specimens; leave no seed data behind.
    for name in ["seed-card", "seed-finished", "seed-decision", "seed-relay-info"] {
        _ = try? await cloud { try await $0.deleteRecord(withID: CKRecord.ID(recordName: name)) }
    }
    exit(0)
}

// --check-alerts: can this iCloud account's database hold the watch's alert
// subscriptions? Lists the ones it has, then saves and deletes a probe of
// each shape the watch saves, with a predicate that can never match, so it
// never fires. CloudKit keeps a subscription's title in a schema of its own,
// with one field per title argument, and Production refuses a shape it has
// not been given. Until 2026-12-16 this tried the one-part title only, and
// said OK while build 245's two-part title ("MEDIUM · project") was refused
// and the old alerts went with it. The shapes are held equal to the watch's
// Alerts.swift by test_the_alert_check_asks_with_the_watchs_own_shapes.
// Run by Bridge/seed-development.sh, against either environment.
let alertShapes: [(name: String, recordType: String, predicate: NSPredicate,
                   titleKey: String, titleArgs: [String], textArgs: [String],
                   category: String, desiredKeys: [String]?)] = [
    ("card", "Card", NSPredicate(format: "alert == %@", "probe-never-matches"),
     "%1$@ · %2$@", ["tier", "project"], ["headline"], "careful", nil),
    ("question", "Card", NSPredicate(format: "alert == %@", "probe-never-matches"),
     "%1$@", ["project"], ["headline"], "ask", nil),
    ("card, plain title", "Card", NSPredicate(format: "alert == %@", "probe-never-matches"),
     "%1$@", ["tier"], ["headline"], "careful", nil),
    ("finished", "Finished", NSPredicate(format: "marker == -1"),
     "%1$@", ["heading"], ["title"], "finished", ["sessionId", "agent"]),
]
if CommandLine.arguments.contains("--check-alerts") {
    var ok = true
    do {
        let ids = Set(try await cloud { try await $0.allSubscriptions() }.map(\.subscriptionID))
        print("subscriptions: \(ids.sorted().joined(separator: ", "))")
        for bucket in ["go", "careful", "stop", "ask"] {
            print("  alerts-\(bucket): \(ids.contains("alerts-\(bucket)") ? "present" : "MISSING")")
        }
    } catch {
        ok = false
        print("listing subscriptions FAILED: \(error.localizedDescription)")
    }
    for (index, shape) in alertShapes.enumerated() {
        let probeID = "probe-alerts-\(Int(Date().timeIntervalSince1970))-\(index)"
        let probe = CKQuerySubscription(
            recordType: shape.recordType, predicate: shape.predicate,
            subscriptionID: probeID, options: [.firesOnRecordCreation])
        let info = CKSubscription.NotificationInfo()
        info.titleLocalizationKey = shape.titleKey
        info.titleLocalizationArgs = shape.titleArgs
        info.alertLocalizationKey = "%1$@"
        info.alertLocalizationArgs = shape.textArgs
        info.category = shape.category
        info.desiredKeys = shape.desiredKeys
        info.soundName = "default"
        probe.notificationInfo = info
        do {
            _ = try await cloud { try await $0.save(probe) }
            print("probe save (\(shape.name)): OK")
        } catch {
            ok = false
            let code = (error as? CKError).map { " [CKError \($0.code.rawValue)]" } ?? ""
            print("probe save (\(shape.name)): REFUSED\(code): \(error.localizedDescription)")
        }
        do {
            _ = try await cloud { try await $0.deleteSubscription(withID: probeID) }
        } catch let error as CKError where error.code == .unknownItem {
            // Refused above, so there is nothing to delete.
        } catch {
            ok = false
            print("probe delete FAILED, remove \(probeID) by hand: \(error.localizedDescription)")
        }
    }
    print(ok ? "alert check: OK — this environment can hold every alert the watch asks for"
             : "alert check: FAILED")
    exit(ok ? 0 : 1)
}

// --agent: started by the login item. Its job file is sealed in the app and
// cannot name a home folder, so the bridge sends its own output to
// bridge.log beside the app, where the helper's job file used to send it.
if CommandLine.arguments.contains("--agent") {
    let logPath = Bundle.main.bundleURL.deletingLastPathComponent()
        .appendingPathComponent("bridge.log").path
    // The owner's alone: every card's headline, the command itself, is
    // written here, and 0644 let any account on the Mac read them. fchmod
    // too, for a log an earlier bridge made (2026-11-22b review).
    let fd = open(logPath, O_WRONLY | O_APPEND | O_CREAT, 0o600)
    if fd >= 0 {
        fchmod(fd, 0o600)
        dup2(fd, STDOUT_FILENO)
        dup2(fd, STDERR_FILENO)
        close(fd)
    }
    wakeRelay()
}

/// Wake the relay at login, in place of the relay's own job file (which
/// Login Items listed under the interpreter's name). The helper writes
/// which Python and which watch_relay.py; the bridge runs exactly that with
/// --ensure, once, and does not wait: --ensure starts the relay in a
/// session of its own and returns at once if it is already up.
func wakeRelay() {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let file = home + "/.tapproval/data/relay-start.json"
    guard let data = FileManager.default.contents(atPath: file) else { return }
    guard let start = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let python = start["python"] as? String,
          let relay = start["relay"] as? String else {
        log("relay-start.json unreadable; the relay starts with the next Claude Code session")
        return
    }
    // Only the helper's own relay, run by a real interpreter: this file
    // can make the bridge start a program, so it starts nothing else.
    // The two places the helper lives: a terminal install, a plugin install
    // (bridge_install.RELAY_HOMES says the same).
    let real = URL(fileURLWithPath: relay).resolvingSymlinksInPath().path
    guard [home + "/.tapproval/", home + "/.claude/plugins/"].contains(where: real.hasPrefix),
          (real as NSString).lastPathComponent == "watch_relay.py",
          FileManager.default.fileExists(atPath: real),
          python.hasPrefix("/"),
          FileManager.default.isExecutableFile(atPath: python) else {
        log("relay-start.json names something other than the helper's relay; not started")
        return
    }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: python)
    process.arguments = [real, "--ensure"]
    do {
        try process.run()
        log("woke the relay")
    } catch {
        log("could not wake the relay: \(error.localizedDescription)")
    }
}

let startingICloud = iCloudName(try? await CKContainer(
    identifier: "iCloud.app.tapproval").accountStatus())
lastSeenICloud = startingICloud
log("starting — iCloud account: \(iCloudWords(startingICloud))")

// Answers have a loop of their own: inside the tick they waited behind
// every iCloud save, so a wrist's answer could sit there for a minute
// (2026-10-16 review, L4). Every second while anything is mirrored — a
// decision exists only for a mirrored card — and otherwise every 30 s, which
// still collects one left from before a restart.
Task { @MainActor in
    var seconds = 0
    while true {
        if !mirrored.isEmpty || seconds % 30 == 0 { await drainDecisions() }
        seconds += 1
        try? await Task.sleep(nanoseconds: 1_000_000_000)
    }
}

while true {
    if relayInfoDue(ticks: ticks, mirroredOnce: !lastMirroredInfo.isEmpty, iCloud: lastSeenICloud) {
        await mirrorRelayInfo()
    }
    if ticks % 150 == 0 {   // every ~5 min, and at startup
        relayTookICloud = nil   // a relay that restarted has forgotten it
        relayTookSavesFailing = nil
    }
    // Every 30 s: a change of account reaches the wrist within that.
    if ticks % 15 == 0 { await reportICloud() }
    if ticks % 150 == 0 { await sweepInteractionReceipts() }
    await tick()            // increments ticks
    try? await Task.sleep(nanoseconds: 2_000_000_000)
}
