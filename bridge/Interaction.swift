import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Plan changes use the legacy text response, but require a deliberate
/// review of the exact text that will be sent. A changed draft revokes it.
struct PlanChangesDraft: Equatable {
    var words = "" { didSet { reviewedAnswer = nil } }
    private(set) var reviewedAnswer: String?
    var candidate: String? {
        let text = words.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        let answer = "Suggest edits: " + text
        return answer.unicodeScalars.count <= 2000 ? answer : nil
    }
    var answer: String? {
        guard let reviewedAnswer, reviewedAnswer == candidate else { return nil }
        return reviewedAnswer
    }
    mutating func review() { reviewedAnswer = candidate }
    mutating func edit() { reviewedAnswer = nil }
}

/// A reused ID or changed plan must not inherit an earlier review.
struct PlanChangesIdentity: DraftIdentity {
    let cardID: String
    let agent: String
    let sessionID: String
    let headline: String
    let detail: String
    let plan: String
    let planMarked: String?
    let options: [String]?
}

/// What was typed for a card and not sent, kept in memory while its card
/// waits: at most 32 cards, a day each. Nothing is written to disk,
/// preferences, logs or iCloud. Both kinds of draft age, and are withdrawn,
/// by this one set of rules.
struct DraftStore<Identity: DraftIdentity, Kept: Equatable> {
    private struct Entry {
        let identity: Identity
        let kept: Kept
        let editedAt: TimeInterval
    }
    private var entries: [String: Entry] = [:]

    /// Nil withdraws what was kept for this card.
    fileprivate mutating func keep(_ kept: Kept?, for identity: Identity, now: TimeInterval) {
        expire(now: now)
        guard now.isFinite, let kept else {
            entries.removeValue(forKey: identity.cardID); return
        }
        // A view restoring the same words is not a new edit or a renewed TTL.
        if let entry = entries[identity.cardID], entry.identity == identity, entry.kept == kept { return }
        entries[identity.cardID] = Entry(identity: identity, kept: kept, editedAt: now)
        if entries.count > 32, let oldest = entries.min(by: { $0.value.editedAt < $1.value.editedAt })?.key {
            entries.removeValue(forKey: oldest)
        }
    }

    /// Reading an old screen is not evidence that the current request
    /// changed. Only save/reconcile may replace or withdraw its draft.
    fileprivate mutating func kept(for identity: Identity, now: TimeInterval) -> Kept? {
        expire(now: now)
        guard let entry = entries[identity.cardID], entry.identity == identity else { return nil }
        return entry.kept
    }

    mutating func reconcile(_ identities: [Identity], authoritative: Bool,
                            preserving: Set<String> = [], now: TimeInterval) {
        expire(now: now)
        var current: [String: Identity] = [:]
        var ambiguous: Set<String> = []
        for identity in identities {
            if let old = current[identity.cardID], old != identity { ambiguous.insert(identity.cardID) }
            current[identity.cardID] = identity
        }
        entries = entries.filter { id, entry in
            if ambiguous.contains(id) { return false }
            if let identity = current[id] { return entry.identity == identity }
            return !authoritative || preserving.contains(id)
        }
    }

    mutating func remove(_ cardID: String) { entries.removeValue(forKey: cardID) }
    mutating func clear() { entries.removeAll() }
    private mutating func expire(now: TimeInterval) {
        entries = entries.filter { now.isFinite && now >= $0.value.editedAt && now - $0.value.editedAt < 86400 }
    }
}

/// Which card, and exactly what it asked, a draft was typed for.
protocol DraftIdentity: Hashable {
    var cardID: String { get }
}

/// Words only: returning to a plan restores the draft, never its Send intent.
typealias PlanChangesDraftStore = DraftStore<PlanChangesIdentity, String>

extension DraftStore where Identity == PlanChangesIdentity, Kept == String {
    mutating func save(_ draft: PlanChangesDraft, for identity: PlanChangesIdentity, now: TimeInterval) {
        // Keep invalid-but-editable text too, with a separate memory bound.
        let fits = !draft.words.isEmpty && draft.words.unicodeScalars.count <= 16000
        keep(fits ? draft.words : nil, for: identity, now: now)
    }

    mutating func draft(for identity: PlanChangesIdentity, now: TimeInterval) -> PlanChangesDraft {
        var draft = PlanChangesDraft()
        if let words = kept(for: identity, now: now) { draft.words = words }
        return draft
    }
}

/// A versioned form, shared by the Watch and the encrypted iCloud bridge.
/// Native response mappings and permission grants stay on the computer.
struct InteractionForm: Codable, Hashable {
    let version: Int
    let fields: [InteractionField]
    let canDecline: Bool
    /// Local removal only. Never resolves the native question or grants permission.
    let canHide: Bool
    /// Full native tool context, rendered literally before choosing or sending.
    let context: String?
    private var unknownFields = false
    private var withinSizeLimit = true
    private var hasCanHide = false

    enum CodingKeys: String, CodingKey {
        case version, fields, context
        case canDecline = "can_decline"
        case canHide = "can_hide"
    }

    init(from decoder: Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        version = try box.decode(Int.self, forKey: .version)
        fields = try box.decode([InteractionField].self, forKey: .fields)
        canDecline = try box.decode(Bool.self, forKey: .canDecline)
        hasCanHide = box.contains(.canHide)
        canHide = hasCanHide ? try box.decode(Bool.self, forKey: .canHide) : false
        // A present-but-null/invalid context must never become an ordinary
        // answerable form with its tool details silently removed.
        context = box.contains(.context) ? try box.decode(String.self, forKey: .context) : nil
        let all = try decoder.container(keyedBy: InteractionKey.self)
        unknownFields = !Set(all.allKeys.map(\.stringValue))
            .isSubset(of: ["version", "fields", "can_decline", "context", "can_hide"])
        // Cache the normalized whole-form size once, not on every keystroke.
        // Count Unicode scalars and JSON framing, including escaped controls;
        // numbers reserve a fixed budget independent of their JSON spelling.
        // byte count would reject otherwise valid non-ASCII forms too early.
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let data = try encoder.encode(self)
        withinSizeLimit = Self.formUnits(data) <= 64000
    }

    func encode(to encoder: Encoder) throws {
        var box = encoder.container(keyedBy: CodingKeys.self)
        try box.encode(version, forKey: .version)
        try box.encode(fields, forKey: .fields)
        try box.encode(canDecline, forKey: .canDecline)
        try box.encodeIfPresent(context, forKey: .context)
        // Ordinary forms keep the wire shape understood by older clients.
        if hasCanHide { try box.encode(canHide, forKey: .canHide) }
    }

    var isSupported: Bool {
        version == 1 && !unknownFields && withinSizeLimit && !(canHide && canDecline) && (1...32).contains(fields.count)
            && Set(fields.map(\.id)).count == fields.count
            && fields.allSatisfy(\.isSupported)
            && (context.map { (1...4000).contains($0.unicodeScalars.count) } ?? true)
    }

    /// The form's only field, when it is a plain choice that needs an
    /// answer and nothing else has to be read first. Everything else,
    /// a tool's own context above all, keeps the longer form and its review.
    var oneChoice: InteractionField? {
        guard isSupported, context == nil, fields.count == 1, let field = fields.first, field.required,
              field.kind == "single" || (field.kind == "multi" && (field.minItems ?? 0) > 0) else { return nil }
        return field
    }

    private static func formUnits(_ data: Data) -> Int {
        // Match the helper's JSON framing plus 32 units per numeric value.
        // This consumes JSONEncoder output, not unvalidated source text.
        var count = 0, quoted = false, escaped = false, number = false
        for scalar in String(decoding: data, as: UTF8.self).unicodeScalars {
            if !quoted {
                if number, ("0"..."9").contains(scalar) || ["-", "+", ".", "e", "E"].contains(scalar) { continue }
                number = false
                if scalar == "-" || ("0"..."9").contains(scalar) {
                    count += 32
                    number = true
                    if count > 64000 { return count }
                    continue
                }
            }
            count += 1
            if quoted {
                if escaped { escaped = false }
                else if scalar == "\\" { escaped = true }
                else if scalar == "\"" { quoted = false }
            } else if scalar == "\"" { quoted = true }
            else if scalar == "," || scalar == ":" { count += 1 }
            if count > 64000 { return count }
        }
        return count
    }

    func answer(_ values: [String: InteractionValue]) -> String? {
        guard isSupported, Set(values.keys).isSubset(of: Set(fields.map(\.id))),
              fields.allSatisfy({ field in
                  values[field.id].map { field.accepts($0) } ?? !field.required
              }) else { return nil }
        let response = InteractionAnswer(version: 1, values: values)
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let data = try? encoder.encode(response),
              let text = String(data: data, encoding: .utf8),
              text.unicodeScalars.count <= 16000 else { return nil }
        return text
    }
}

/// A report has no native answer. Dismissal only removes its reminder.
struct InteractionReport: Codable, Hashable {
    let version: Int
    let type: String
    let status: String
    private var unknownFields = false
    init() { version = 1; type = "report"; status = "unverified" }
    enum CodingKeys: String, CodingKey { case version, type, status }
    init(from decoder: Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        version = try box.decode(Int.self, forKey: .version)
        type = try box.decode(String.self, forKey: .type)
        status = try box.decode(String.self, forKey: .status)
        let all = try decoder.container(keyedBy: InteractionKey.self)
        unknownFields = Set(all.allKeys.map(\.stringValue)) != ["version", "type", "status"]
    }
    var isSupported: Bool { version == 1 && type == "report" && status == "unverified" && !unknownFields }
}

/// Malformed/unknown payloads stay non-answerable without losing other cards.
struct InteractionPayload: Codable, Hashable {
    let form: InteractionForm?
    let report: InteractionReport?
    init(form: InteractionForm? = nil, report: InteractionReport? = nil) {
        self.form = form; self.report = report
    }
    init(from decoder: Decoder) throws {
        form = try? InteractionForm(from: decoder)
        report = try? InteractionReport(from: decoder)
    }
    var isSupported: Bool {
        (form?.isSupported == true && report == nil) || (report?.isSupported == true && form == nil)
    }
    func encode(to encoder: Encoder) throws {
        guard isSupported else {
            // Re-encoding must not drop unknown constraints and turn an
            // unsupported payload into an answerable form or dismissible
            // report. Keep a non-null unsupported marker across round trips.
            var box = encoder.container(keyedBy: InteractionKey.self)
            try box.encode(0, forKey: InteractionKey(stringValue: "version")!)
            return
        }
        if let form, report == nil { try form.encode(to: encoder) }
        else if let report, form == nil { try report.encode(to: encoder) }
        else { var box = encoder.singleValueContainer(); try box.encodeNil() }
    }
}

/// Unsent input stays in memory, never UserDefaults, logs or iCloud. Keep
/// invalid written numbers too, so returning to a card does not erase the
/// text the wearer was correcting.
struct InteractionDraft: Equatable {
    var values: [String: InteractionValue] = [:]
    var text: [String: String] = [:]

    func answer(for form: InteractionForm) -> String? {
        guard !form.fields.contains(where: {
            ["number", "integer"].contains($0.kind)
                && !(text[$0.id] ?? "").isEmpty && values[$0.id] == nil
        }) else { return nil }
        return form.answer(values)
    }

    var isEmpty: Bool { values.isEmpty && text.values.allSatisfy(\.isEmpty) }

    /// Is this one of the answers picked for the field?
    func picked(_ choice: String, in field: InteractionField) -> Bool {
        switch values[field.id] {
        case .text(let value): value == choice
        case .list(let chosen): chosen.contains(choice)
        default: false
        }
    }

    /// A tap on an answer: in a multiple choice it goes on or off; in any
    /// other it takes the place of what was there, typed words included.
    mutating func pick(_ choice: String, in field: InteractionField) {
        if field.kind == "multi" {
            var chosen: [String] = []
            if case .list(let existing) = values[field.id] { chosen = existing }
            if chosen.contains(choice) { chosen.removeAll { $0 == choice } } else { chosen.append(choice) }
            values[field.id] = .list(chosen)
        } else {
            values[field.id] = .text(choice)
            text.removeValue(forKey: field.id)
        }
    }

    /// Words of the wearer's own for a choice: in a multiple choice beside
    /// the picked ones, otherwise in their place. None left is no answer.
    mutating func write(_ words: String, in field: InteractionField) {
        text[field.id] = words
        if field.kind == "multi" {
            var chosen: [String] = []
            if case .list(let existing) = values[field.id] { chosen = existing.filter { field.choices.contains($0) } }
            if !words.isEmpty && !chosen.contains(words) { chosen.append(words) }
            values[field.id] = .list(chosen)
        } else {
            values[field.id] = words.isEmpty ? nil : .text(words)
        }
    }

    func hasWords(in field: InteractionField) -> Bool { !(text[field.id] ?? "").isEmpty }

    /// A choice's whole answer, one line each.
    func words(in field: InteractionField) -> String {
        switch values[field.id] {
        case .text(let value): value
        case .list(let chosen): chosen.joined(separator: "\n")
        default: ""
        }
    }

    /// Bound raw and parsed input together, while retaining unfinished or
    /// invalid values for correction. Never keep a truncated partial draft.
    func canRetain(for form: InteractionForm) -> Bool {
        guard form.isSupported else { return false }
        let fields = Set(form.fields.map(\.id))
        guard Set(values.keys).isSubset(of: fields), Set(text.keys).isSubset(of: fields) else { return false }
        var remaining = 32000
        func consume(_ value: String) -> Bool {
            let count = value.unicodeScalars.prefix(remaining + 1).count
            guard count <= remaining else { return false }
            remaining -= count
            return true
        }
        for value in text.values where !consume(value) { return false }
        for value in values.values {
            switch value {
            case .text(let words): if !consume(words) { return false }
            case .list(let choices):
                // Empty strings still occupy a list slot.
                guard choices.count <= remaining else { return false }
                remaining -= choices.count
                for choice in choices where !consume(choice) { return false }
            case .number(let number): if !number.isFinite { return false }
            case .integer, .boolean: break
            }
        }
        return true
    }
}

/// A review belongs to the exact form and input the wearer saw. Keep it
/// separate from saved drafts, and recheck synchronously before sending.
struct InteractionReview {
    private var reviewedDraft: InteractionDraft?
    private var reviewedForm: InteractionForm?

    mutating func review(_ draft: InteractionDraft, for form: InteractionForm) {
        edit()
        guard draft.answer(for: form) != nil else { return }
        reviewedDraft = draft
        reviewedForm = form
    }

    mutating func edit() {
        reviewedDraft = nil
        reviewedForm = nil
    }

    func answer(for draft: InteractionDraft, form: InteractionForm) -> String? {
        guard reviewedDraft == draft, reviewedForm == form else { return nil }
        return draft.answer(for: form)
    }
}

/// A card ID alone is insufficient: reused IDs, changed terms or a new
/// schema must never inherit an earlier answer.
struct InteractionDraftIdentity: DraftIdentity {
    let cardID: String
    let agent: String
    let sessionID: String
    let headline: String
    let detail: String
    let form: InteractionForm
}

typealias InteractionDraftStore = DraftStore<InteractionDraftIdentity, InteractionDraft>

extension DraftStore where Identity == InteractionDraftIdentity, Kept == InteractionDraft {
    mutating func save(_ draft: InteractionDraft, for identity: InteractionDraftIdentity,
                       now: TimeInterval) {
        let fits = !draft.isEmpty && draft.canRetain(for: identity.form)
        keep(fits ? draft : nil, for: identity, now: now)
    }

    mutating func draft(for identity: InteractionDraftIdentity, now: TimeInterval) -> InteractionDraft {
        kept(for: identity, now: now) ?? InteractionDraft()
    }
}

private struct InteractionKey: CodingKey {
    var stringValue: String
    var intValue: Int? { nil }
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

/// Keep integer constraints exact rather than rounding them through Double.
/// Floating constraints retain their native floating-point meaning.
enum InteractionNumber: Hashable {
    case integer(Int64), floating(Double)

    var isFinite: Bool {
        switch self { case .integer: true; case .floating(let value): value.isFinite }
    }
    var text: String {
        switch self { case .integer(let value): String(value); case .floating(let value): String(value) }
    }

    func compare(_ other: InteractionNumber) -> ComparisonResult? {
        guard isFinite && other.isFinite else { return nil }
        switch (self, other) {
        case (.integer(let left), .integer(let right)):
            return left < right ? .orderedAscending : left > right ? .orderedDescending : .orderedSame
        case (.floating(let left), .floating(let right)):
            return left < right ? .orderedAscending : left > right ? .orderedDescending : .orderedSame
        case (.integer(let left), .floating(let right)):
            return Self.compare(left, to: right)
        case (.floating(let left), .integer(let right)):
            switch Self.compare(right, to: left) {
            case .orderedAscending: return .orderedDescending
            case .orderedDescending: return .orderedAscending
            case .orderedSame: return .orderedSame
            }
        }
    }

    private static func compare(_ integer: Int64, to floating: Double) -> ComparisonResult {
        // Double(Int64.max) is 2^63, outside Int64. Test before converting.
        if floating >= Double(Int64.max) { return .orderedAscending }
        if floating < Double(Int64.min) { return .orderedDescending }
        let truncated = Int64(floating)
        if integer < truncated { return .orderedAscending }
        if integer > truncated { return .orderedDescending }
        // Equal to the truncated part: fractions only occur where the integer
        // is exactly representable; large floating values already are integral.
        return Double(integer) < floating ? .orderedAscending
            : Double(integer) > floating ? .orderedDescending : .orderedSame
    }
}

struct InteractionField: Codable, Hashable, Identifiable {
    let id: String
    let label: String
    let kind: String
    let required: Bool
    let options: [String]?
    let optionDetails: [String]?
    let allowOther: Bool?
    let format: String?
    let minLength: Int?
    let maxLength: Int?
    let minimum: Double?
    let maximum: Double?
    let minimumInteger: String?
    let maximumInteger: String?
    let minItems: Int?
    let maxItems: Int?
    private var unknownFields = false

    enum CodingKeys: String, CodingKey, CaseIterable {
        case id, label, kind, required, options, minimum, maximum, format
        case optionDetails = "option_details"
        case allowOther = "allow_other"
        case minLength = "min_length"
        case maxLength = "max_length"
        case minimumInteger = "minimum_integer"
        case maximumInteger = "maximum_integer"
        case minItems = "min_items"
        case maxItems = "max_items"
    }

    init(from decoder: Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        id = try box.decode(String.self, forKey: .id)
        label = try box.decode(String.self, forKey: .label)
        kind = try box.decode(String.self, forKey: .kind)
        required = try box.decode(Bool.self, forKey: .required)
        options = box.contains(.options) ? try box.decode([String].self, forKey: .options) : nil
        optionDetails = box.contains(.optionDetails) ? try box.decode([String].self, forKey: .optionDetails) : nil
        allowOther = box.contains(.allowOther) ? try box.decode(Bool.self, forKey: .allowOther) : nil
        format = box.contains(.format) ? try box.decode(String.self, forKey: .format) : nil
        minLength = box.contains(.minLength) ? try box.decode(Int.self, forKey: .minLength) : nil
        maxLength = box.contains(.maxLength) ? try box.decode(Int.self, forKey: .maxLength) : nil
        minimum = box.contains(.minimum) ? try box.decode(Double.self, forKey: .minimum) : nil
        maximum = box.contains(.maximum) ? try box.decode(Double.self, forKey: .maximum) : nil
        minimumInteger = box.contains(.minimumInteger) ? try box.decode(String.self, forKey: .minimumInteger) : nil
        maximumInteger = box.contains(.maximumInteger) ? try box.decode(String.self, forKey: .maximumInteger) : nil
        minItems = box.contains(.minItems) ? try box.decode(Int.self, forKey: .minItems) : nil
        maxItems = box.contains(.maxItems) ? try box.decode(Int.self, forKey: .maxItems) : nil
        let all = try decoder.container(keyedBy: InteractionKey.self)
        unknownFields = !Set(all.allKeys.map(\.stringValue))
            .isSubset(of: Set(CodingKeys.allCases.map(\.rawValue)))
    }

    private static func exactInteger(_ text: String?) -> Int64? {
        guard let text, let value = Int64(text), String(value) == text else { return nil }
        return value
    }
    var minimumBound: InteractionNumber? {
        if let integer = Self.exactInteger(minimumInteger) { return .integer(integer) }
        return minimum.map(InteractionNumber.floating)
    }
    var maximumBound: InteractionNumber? {
        if let integer = Self.exactInteger(maximumInteger) { return .integer(integer) }
        return maximum.map(InteractionNumber.floating)
    }
    var choices: [String] { options ?? [] }
    /// The helper puts a question's short heading on a line above it. Both
    /// agents keep that heading to a word or two; a longer first line is
    /// part of the question, and stays in it.
    var topic: String? {
        guard let end = label.firstIndex(of: "\n"), label[..<end].count <= 24,
              !label[end...].allSatisfy(\.isWhitespace), label.startIndex < end else { return nil }
        return String(label[..<end])
    }
    var question: String {
        guard topic != nil, let end = label.firstIndex(of: "\n") else { return label }
        return String(label[label.index(after: end)...])
    }
    var isSupported: Bool {
        guard !unknownFields, !id.isEmpty, id.unicodeScalars.count <= 256,
              !label.isEmpty, label.unicodeScalars.count <= 2000,
              ["text", "single", "multi", "boolean", "number", "integer"].contains(kind),
              choices.count <= 128, Set(choices).count == choices.count,
              choices.allSatisfy({ !$0.isEmpty && $0.unicodeScalars.count <= 2000 }),
              ["single", "multi"].contains(kind) == !choices.isEmpty,
              (optionDetails ?? []).isEmpty || optionDetails?.count == choices.count,
              (optionDetails ?? []).allSatisfy({ $0.unicodeScalars.count <= 2000 }),
              [minLength, maxLength, minItems, maxItems].compactMap({ $0 }).allSatisfy({ $0 >= 0 }),
              [minimum, maximum].compactMap({ $0 }).allSatisfy(\.isFinite)
        else { return false }
        if minimumInteger != nil, minimum != nil || Self.exactInteger(minimumInteger) == nil { return false }
        if maximumInteger != nil, maximum != nil || Self.exactInteger(maximumInteger) == nil { return false }
        if minimumBound != nil || maximumBound != nil, !["number", "integer"].contains(kind) { return false }
        if minLength != nil || maxLength != nil, !["text", "single"].contains(kind) { return false }
        if minItems != nil || maxItems != nil, kind != "multi" { return false }
        if allowOther == true, !["single", "multi"].contains(kind) { return false }
        if let format, kind != "text" || !["email", "uri", "date", "date-time"].contains(format) { return false }
        if let low = minimumBound, let high = maximumBound, low.compare(high) == .orderedDescending { return false }
        if let low = minLength, let high = maxLength, low > high { return false }
        if let low = minItems, let high = maxItems, low > high { return false }
        return true
    }

    func accepts(_ value: InteractionValue) -> Bool {
        guard isSupported else { return false }
        switch (kind, value) {
        case ("text", .text(let text)), ("single", .text(let text)):
            return text.unicodeScalars.count >= (minLength ?? 0)
                && text.unicodeScalars.count <= (maxLength ?? 2000)
                && (kind == "text" || allowOther == true || choices.contains(text))
                && InteractionStringFormat.accepts(text, format: format)
        case ("multi", .list(let selected)):
            return Set(selected).count == selected.count
                && selected.count >= (minItems ?? 0) && selected.count <= (maxItems ?? choices.count + 1)
                && selected.allSatisfy { !$0.isEmpty && $0.unicodeScalars.count <= 2000 && (allowOther == true || choices.contains($0)) }
        case ("boolean", .boolean): return true
        case ("integer", .integer(let number)), ("number", .integer(let number)):
            return withinRange(.integer(number))
        case ("number", .number(let number)): return withinRange(.floating(number))
        default: return false
        }
    }

    private func withinRange(_ number: InteractionNumber) -> Bool {
        guard number.isFinite else { return false }
        if let minimum = minimumBound {
            guard let order = number.compare(minimum), order != .orderedAscending else { return false }
        }
        if let maximum = maximumBound {
            guard let order = number.compare(maximum), order != .orderedDescending else { return false }
        }
        return true
    }
}

struct InteractionAnswer: Encodable {
    let version: Int
    let values: [String: InteractionValue]
}

enum InteractionValue: Codable, Hashable {
    case text(String), integer(Int64), number(Double), boolean(Bool), list([String])

    static func numberInput(_ text: String) -> InteractionValue? {
        if let integer = Int64(text) { return .integer(integer) }
        guard !integerInputIsOutOfRange(text) else { return nil }
        guard let number = Double(text), number.isFinite else { return nil }
        return .number(number)
    }

    static func integerInputIsOutOfRange(_ text: String) -> Bool {
        let digits = text.first == "+" || text.first == "-" ? text.dropFirst() : text[...]
        return !digits.isEmpty && digits.utf8.allSatisfy { (48...57).contains($0) } && Int64(text) == nil
    }

    init(from decoder: Decoder) throws {
        let box = try decoder.singleValueContainer()
        if let value = try? box.decode(Bool.self) { self = .boolean(value) }
        else if let value = try? box.decode(Int64.self) { self = .integer(value) }
        else if let value = try? box.decode(Double.self) { self = .number(value) }
        else if let value = try? box.decode(String.self) { self = .text(value) }
        else { self = .list(try box.decode([String].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var box = encoder.singleValueContainer()
        switch self {
        case .text(let value): try box.encode(value)
        case .integer(let value): try box.encode(value)
        case .number(let value): try box.encode(value)
        case .boolean(let value): try box.encode(value)
        case .list(let value): try box.encode(value)
        }
    }
}

/// The authenticated relay response, not an HTTP 200 or an iCloud deletion,
/// is the evidence that a form answer was accepted.
enum InteractionRelayOutcome: Codable, Equatable, Sendable {
    case accepted
    case refused(String?)
    case retry

    private struct Reply: Decodable {
        let ok: Bool
        let retry: Bool?
        let reason: String?
    }

    static func read(status: Int, data: Data) -> Self {
        if status == 403 || status == 429 || status >= 500 { return .retry }
        if status == 400 || status == 404 || status == 410 { return .refused(nil) }
        guard (200..<300).contains(status),
              let reply = try? JSONDecoder().decode(Reply.self, from: data) else { return .retry }
        if reply.retry == true { return .retry }
        return reply.ok ? .accepted : .refused(safeReason(reply.reason))
    }

    static func safeReason(_ reason: String?) -> String? {
        guard let reason, ["answered-here", "answered-elsewhere", "hook-gone", "expired", "dismissed"].contains(reason)
        else { return nil }
        return reason
    }
}

/// A failed CloudKit save must not cause another relay post. Only an
/// authenticated relay outcome is remembered, bound to the exact record
/// version, verdict and answer. Optional disk storage is authenticated and
/// encrypted with a key derived from this computer's relay bootstrap key.
struct InteractionReceiptCache {
    private struct Entry: Codable {
        let changeTag: String?
        let verdict: String
        let answer: String?
        let outcome: InteractionRelayOutcome
        let at: TimeInterval
    }
    private struct Snapshot: Codable {
        let version: Int
        let entries: [String: Entry]
    }
    private static let lifetime: TimeInterval = 86400
    private static let diskBytes = 2 * 1024 * 1024
    private var entries: [String: Entry] = [:]
    private let storage: URL?
    private let secret: String?

    init(storage: URL? = nil, key: String? = nil, now: TimeInterval = Date().timeIntervalSince1970) {
        self.storage = storage
        self.secret = key
        #if canImport(CryptoKit)
        guard let storage, let key = storageKey, let handle = try? FileHandle(forReadingFrom: storage) else { return }
        defer { try? handle.close() }
        do {
            let data = try handle.read(upToCount: Self.diskBytes + 129) ?? Data()
            guard data.count <= Self.diskBytes + 128 else { return }
            let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key)
            guard plain.count <= Self.diskBytes else { return }
            let snapshot = try JSONDecoder().decode(Snapshot.self, from: plain)
            guard snapshot.version == 1, snapshot.entries.count <= 256 else { return }
            entries = snapshot.entries.filter {
                Self.fresh($0.value, now: now) && Self.persistable($0.value)
            }
        } catch { /* Missing, incomplete or unreadable evidence never means accepted. */ }
        #endif
    }

    @discardableResult
    mutating func remember(id: String, changeTag: String?, verdict: String, answer: String?,
                           outcome: InteractionRelayOutcome, now: TimeInterval) -> Bool {
        guard outcome != .retry else { return true }
        entries = entries.filter { Self.fresh($0.value, now: now) }
        entries[id] = Entry(changeTag: changeTag, verdict: verdict, answer: answer, outcome: outcome, at: now)
        if entries.count > 256, let oldest = entries.min(by: { $0.value.at < $1.value.at })?.key {
            entries.removeValue(forKey: oldest)
        }
        return persist(now: now, keeping: id)
    }

    func outcome(id: String, changeTag: String?, verdict: String, answer: String?,
                 now: TimeInterval) -> InteractionRelayOutcome? {
        guard let entry = entries[id], Self.fresh(entry, now: now),
              entry.changeTag == changeTag, entry.verdict == verdict, entry.answer == answer else { return nil }
        return entry.outcome
    }

    private static func fresh(_ entry: Entry, now: TimeInterval) -> Bool {
        let age = now - entry.at
        return age.isFinite && age >= 0 && age < lifetime
    }

    private static func persistable(_ entry: Entry) -> Bool {
        guard let tag = entry.changeTag, !tag.isEmpty, ["answer", "deny", "dismiss"].contains(entry.verdict),
              entry.verdict != "dismiss" || entry.answer == nil else { return false }
        switch entry.outcome {
        case .accepted: return true
        case .refused(let reason): return reason == nil || InteractionRelayOutcome.safeReason(reason) == reason
        case .retry: return false
        }
    }

    #if canImport(CryptoKit)
    private var storageKey: SymmetricKey? {
        guard let secret, !secret.isEmpty else { return nil }
        let data = Data(("tapproval-interaction-receipts-v1\u{0}" + secret).utf8)
        return SymmetricKey(data: Data(SHA256.hash(data: data)))
    }
    #endif

    private func persist(now: TimeInterval, keeping id: String) -> Bool {
        guard let storage else { return true }  // Explicit memory-only use, including Watch model tests.
        #if canImport(CryptoKit)
        guard let key = storageKey else { return false }
        do {
            let encoder = JSONEncoder()
            var kept: [String: Entry] = [:]
            var bytes = 64  // Version, container and punctuation, with headroom.
            for (id, entry) in entries.sorted(by: { $0.value.at > $1.value.at }) {
                guard Self.fresh(entry, now: now), Self.persistable(entry) else { continue }
                let size = try encoder.encode(entry).count + encoder.encode(id).count + 2
                if bytes + size > Self.diskBytes { break }
                kept[id] = entry
                bytes += size
            }
            let plain = try encoder.encode(Snapshot(version: 1, entries: kept))
            guard plain.count <= Self.diskBytes,
                  let sealed = try AES.GCM.seal(plain, using: key).combined else { return false }
            try FileManager.default.createDirectory(at: storage.deletingLastPathComponent(),
                withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try sealed.write(to: storage, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storage.path)
            return kept[id] != nil
        } catch { return false }  // The in-memory evidence remains usable after a disk failure.
        #else
        return false
        #endif
    }
}

/// The same syntactic form checks as tapproval_wire; values are never repaired.
enum InteractionStringFormat {
    private static func captures(_ pattern: String, _ value: String) -> [String]? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let whole = NSRange(value.startIndex..<value.endIndex, in: value)
        guard let match = regex.firstMatch(in: value, range: whole), match.range == whole else { return nil }
        return (0..<match.numberOfRanges).map { index in
            guard let range = Range(match.range(at: index), in: value) else { return "" }
            return String(value[range])
        }
    }

    private static func matches(_ pattern: String, _ value: String) -> Bool {
        captures(pattern, value) != nil
    }

    static func accepts(_ value: String, format: String?) -> Bool {
        switch format {
        case nil: return true
        case "email": return email(value)
        case "uri": return uri(value)
        case "date":
            guard matches(#"[0-9]{4}-[0-9]{2}-[0-9]{2}"#, value) else { return false }
            let parts = value.split(separator: "-").compactMap { Int($0) }
            return parts.count == 3 && validDate(parts[0], parts[1], parts[2])
        case "date-time": return timestamp(value)
        default: return false
        }
    }

    private static func ipLiteral(_ value: String) -> Bool {
        if matches(#"[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+"#, value) { return true }
        var address = in6_addr()
        return !value.contains("%") && value.withCString { inet_pton(AF_INET6, $0, &address) == 1 }
    }

    private static func uri(_ value: String) -> Bool {
        guard matches(#"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"#, value),
              value.range(of: #"%(?![0-9a-fA-F]{2})"#, options: .regularExpression) == nil else { return false }
        let fragments = value.split(separator: "#", omittingEmptySubsequences: false)
        guard fragments.count <= 2, let main = fragments.first, let colon = main.firstIndex(of: ":"),
              matches(#"[A-Za-z][A-Za-z0-9+.-]*"#, String(main[..<colon])) else { return false }
        let queryParts = main[main.index(after: colon)...].split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        var path = String(queryParts[0])
        let query = queryParts.count == 2 ? String(queryParts[1]) : ""
        let fragment = fragments.count == 2 ? String(fragments[1]) : ""
        guard [query, fragment].allSatisfy({ matches(#"[A-Za-z0-9._~!$&'()*+,;=:%@/?-]*"#, $0) }) else { return false }
        if path.hasPrefix("//") {
            let pieces = path.dropFirst(2).split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
            let authority = String(pieces[0])
            path = pieces.count == 2 ? "/" + pieces[1] : ""
            let userParts = authority.split(separator: "@", omittingEmptySubsequences: false)
            guard userParts.count <= 2 else { return false }
            if userParts.count == 2, !matches(#"[A-Za-z0-9._~!$&'()*+,;=:%-]*"#, String(userParts[0])) { return false }
            let hostPort = String(userParts.last ?? "")
            if hostPort.hasPrefix("[") {
                guard let close = hostPort.firstIndex(of: "]"),
                      ipLiteral(String(hostPort[hostPort.index(after: hostPort.startIndex)..<close])),
                      matches(#"(?::[0-9]*)?"#, String(hostPort[hostPort.index(after: close)...])) else { return false }
            } else {
                let parts = hostPort.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                guard matches(#"[A-Za-z0-9._~!$&'()*+,;=%-]*"#, String(parts[0])),
                      parts.count == 1 || matches(#"[0-9]*"#, String(parts[1])) else { return false }
            }
        }
        return matches(#"[A-Za-z0-9._~!$&'()*+,;=:%@/-]*"#, path)
    }

    private static func email(_ value: String) -> Bool {
        guard value.utf8.allSatisfy({ $0 < 128 }), let at = value.lastIndex(of: "@") else { return false }
        let local = String(value[..<at]), domain = String(value[value.index(after: at)...])
        let atom = #"[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~-]+"#
        let quoted = #""(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*""#
        guard matches("(?:" + atom + "(?:\\." + atom + ")*|" + quoted + ")", local) else { return false }
        let label = #"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"#
        guard domain.hasPrefix("["), domain.hasSuffix("]") else {
            return matches(label + "(?:\\." + label + ")*", domain)
        }
        let literal = String(domain.dropFirst().dropLast())
        if literal.lowercased().hasPrefix("ipv6:") {
            var address = in6_addr()
            return !literal.contains("%") && String(literal.dropFirst(5)).withCString { inet_pton(AF_INET6, $0, &address) == 1 }
        }
        if let colon = literal.firstIndex(of: ":") {
            return matches(label, String(literal[..<colon]))
                && matches(#"[\x21-\x5a\x5e-\x7e]+"#, String(literal[literal.index(after: colon)...]))
        }
        let parts = literal.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { matches(#"[0-9]{1,3}"#, String($0)) && (Int($0) ?? 256) <= 255 }
    }

    private static func monthLength(_ year: Int, _ month: Int) -> Int {
        if month == 2 { return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) ? 29 : 28 }
        return [4, 6, 9, 11].contains(month) ? 30 : 31
    }

    private static func validDate(_ year: Int, _ month: Int, _ day: Int) -> Bool {
        (1...9999).contains(year) && (1...12).contains(month) && (1...monthLength(year, month)).contains(day)
    }

    private static func timestamp(_ value: String) -> Bool {
        guard let groups = captures(#"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?([Zz]|[+-]([0-9]{2}):([0-9]{2}))"#, value) else { return false }
        var year = Int(groups[1]) ?? 0, month = Int(groups[2]) ?? 0, day = Int(groups[3]) ?? 0
        let hour = Int(groups[4]) ?? 24, minute = Int(groups[5]) ?? 60, second = Int(groups[6]) ?? 61
        let zoneHour = Int(groups[8]) ?? 0, zoneMinute = Int(groups[9]) ?? 0
        guard validDate(year, month, day), hour < 24, minute < 60, second <= 60, zoneHour < 24, zoneMinute < 60 else { return false }
        if second != 60 { return true }
        // A leap-second spelling must land at the end of June or December
        // in UTC. This checks syntax, not the historical leap-second table.
        let offset = (zoneHour * 60 + zoneMinute) * (groups[7].hasPrefix("-") ? -1 : 1)
        var utcMinute = hour * 60 + minute - offset
        if utcMinute < 0 {
            utcMinute += 1440
            day -= 1
            if day == 0 {
                month -= 1
                if month == 0 { year -= 1; month = 12 }
                day = monthLength(year, month)
            }
        } else if utcMinute >= 1440 {
            utcMinute -= 1440
            day += 1
            if day > monthLength(year, month) {
                day = 1; month += 1
                if month == 13 { year += 1; month = 1 }
            }
        }
        return validDate(year, month, day) && utcMinute == 1439 && ((month == 6 && day == 30) || (month == 12 && day == 31))
    }
}
