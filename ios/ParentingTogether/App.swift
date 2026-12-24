import SwiftUI
import UIKit
import CryptoKit
import Security
import LocalAuthentication
import UserNotifications
import PhotosUI
import UniformTypeIdentifiers
import PDFKit
import CoreText

private let accent = PT.purple

enum RecordKind: String, CaseIterable, Codable, Identifiable {
    case event, handover, child, communication, decision, expense, agreement
    var id: String { rawValue }
    var title: String {
        switch self {
        case .event: return "Calendar"
        case .handover: return "Handovers"
        case .child: return "Children"
        case .communication: return "Communication log"
        case .decision: return "Decisions"
        case .expense: return "Expenses"
        case .agreement: return "Agreements"
        }
    }
    var singular: String {
        switch self {
        case .event: return "Event"
        case .handover: return "Handover"
        case .child: return "Child"
        case .communication: return "Communication"
        case .decision: return "Decision"
        case .expense: return "Expense"
        case .agreement: return "Agreement"
        }
    }
    var icon: String {
        switch self {
        case .event: return "calendar"
        case .handover: return "arrow.left.arrow.right"
        case .child: return "person.2"
        case .communication: return "bubble.left.and.bubble.right"
        case .decision: return "checkmark.seal"
        case .expense: return "sterlingsign.circle"
        case .agreement: return "doc.text"
        }
    }
    var colour: Color {
        switch self {
        case .event: return accent
        case .handover: return PT.teal
        case .child: return PT.purple
        case .communication: return PT.purple
        case .decision: return PT.purple
        case .expense: return PT.warning
        case .agreement: return PT.teal
        }
    }
    var scheduled: Bool { self == .event || self == .handover }
    var hasStatus: Bool { self == .decision || self == .expense || self == .agreement || self == .handover }
    var statuses: [String] {
        switch self {
        case .decision, .agreement: return ["Pending", "Agreed", "Declined"]
        case .expense: return ["Unpaid", "Paid", "Disputed"]
        case .handover: return ["Planned", "Completed", "Cancelled"]
        default: return [""]
        }
    }
}

enum RepeatRule: String, CaseIterable, Codable, Identifiable {
    case never = "Never", daily = "Daily", weekly = "Weekly", monthly = "Monthly"
    var id: String { rawValue }
    var component: Calendar.Component {
        switch self {
        case .daily: return .day
        case .weekly: return .weekOfYear
        case .monthly: return .month
        case .never: return .day
        }
    }
}

struct Attachment: Codable, Equatable {
    var name: String
    var type: String
    var bytes: Data
}

struct FamilyRecord: Codable, Identifiable, Equatable {
    var id = UUID()
    var kind: RecordKind
    var title = ""
    var notes = ""
    var start = Date()
    var end = Date().addingTimeInterval(3600)
    var childID: UUID?
    var location = ""
    var contact = ""
    var status = ""
    var amountPence: Int64 = 0
    var ruleType: String?
    var ruleValue: String?
    var recurrence: RepeatRule = .never
    var reminder: Int = -1
    var attachment: Attachment?
    var created = Date()
    var modified = Date()

    init(kind: RecordKind, date: Date = Date()) {
        self.kind = kind
        self.start = date
        self.end = date.addingTimeInterval(3600)
        self.status = kind.statuses.first ?? ""
    }

    var money: String {
        (Double(amountPence) / 100).formatted(.currency(code: "GBP"))
    }

    func occurrences(from lower: Date, through upper: Date, maximum: Int = 100) -> [Date] {
        guard kind.scheduled, upper >= lower, maximum > 0 else { return [] }
        guard recurrence != .never else { return start >= lower && start <= upper ? [start] : [] }
        let cal = Calendar.current
        let distance = cal.dateComponents([recurrence.component], from: start, to: lower).value(for: recurrence.component) ?? 0
        var step = max(0, distance - 2)
        var found: [Date] = []
        for _ in 0..<(maximum + 8) {
            guard let date = cal.date(byAdding: recurrence.component, value: step, to: start) else { break }
            if date > upper { break }
            if date >= lower {
                found.append(date)
                if found.count == maximum { break }
            }
            step += 1
        }
        return found
    }
}

struct AuditEntry: Codable, Identifiable {
    var id = UUID()
    var when = Date()
    var action: String
    var kind: String
    var title: String
}

struct FamilyVault: Codable {
    var version = 1
    var records: [FamilyRecord] = []
    var audit: [AuditEntry] = []
}

enum VaultError: LocalizedError {
    case missingKey, keychain(OSStatus), invalidData, locked, limit
    var errorDescription: String? {
        switch self {
        case .missingKey: return "The local encryption key is unavailable. Existing records were not changed."
        case .keychain(let status): return "Secure storage could not be accessed (\(status)). Check that a device passcode is configured."
        case .invalidData: return "The encrypted vault could not be read. Existing records were not changed."
        case .locked: return "Unlock the vault first."
        case .limit: return "The vault exceeds its local storage limit. Remove an unneeded receipt before adding more."
        }
    }
}

private enum VaultDisk {
    static func path() throws -> URL {
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        var dir = root.appendingPathComponent("NativeFamilyVault", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try dir.setResourceValues(values)
        return dir.appendingPathComponent("family.vault")
    }
    static let service = "parenting-together.native.local.v1"
    static func loadKey(context: LAContext, existingVault: Bool) throws -> SymmetricKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "family-encryption-key",
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let bytes = result as? Data, bytes.count == 32 else { throw VaultError.invalidData }
            return SymmetricKey(data: bytes)
        }
        guard status == errSecItemNotFound else { throw VaultError.keychain(status) }
        guard !existingVault else { throw VaultError.missingKey }
        let key = SymmetricKey(size: .bits256)
        let bytes = key.withUnsafeBytes { Data($0) }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, &error) else {
            throw VaultError.invalidData
        }
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "family-encryption-key",
            kSecAttrAccessControl as String: control,
            kSecUseAuthenticationContext as String: context,
            kSecValueData as String: bytes
        ]
        let added = SecItemAdd(add as CFDictionary, nil)
        guard added == errSecSuccess else { throw VaultError.keychain(added) }
        return key
    }
    static func read(key: SymmetricKey, path: URL) throws -> FamilyVault {
        guard FileManager.default.fileExists(atPath: path.path) else { return FamilyVault() }
        let bytes = try Data(contentsOf: path)
        guard bytes.count <= 100 * 1024 * 1024 else { throw VaultError.limit }
        let box = try AES.GCM.SealedBox(combined: bytes)
        let clear = try AES.GCM.open(box, using: key)
        let vault = try JSONDecoder().decode(FamilyVault.self, from: clear)
        guard vault.version == 1 else { throw VaultError.invalidData }
        return vault
    }
    static func write(_ vault: FamilyVault, key: SymmetricKey) throws {
        let bytes = try JSONEncoder().encode(vault)
        guard bytes.count <= 96 * 1024 * 1024 else { throw VaultError.limit }
        let encrypted = try AES.GCM.seal(bytes, using: key)
        guard let combined = encrypted.combined else { throw VaultError.invalidData }
        try combined.write(to: path(), options: [.atomic, .completeFileProtection])
    }
}

struct ScheduledItem: Identifiable {
    var record: FamilyRecord
    var date: Date
    var id: String { "\(record.id.uuidString)-\(date.timeIntervalSince1970)" }
}

@MainActor
final class FamilyStore: ObservableObject {
    @Published private(set) var vault: FamilyVault?
    @Published private(set) var authenticating = false
    @Published var errorMessage: String?
    @Published private(set) var notificationStatus = "Checking"
    private var key: SymmetricKey?
    private var refreshTask: Task<Void, Never>?
    private var authenticationEpoch = 0
    var locked: Bool { vault == nil }
    var records: [FamilyRecord] { vault?.records ?? [] }
    var children: [FamilyRecord] { records.filter { $0.kind == .child }.sorted { $0.title.localizedCompare($1.title) == .orderedAscending } }
    func childName(_ id: UUID?) -> String? { children.first { $0.id == id }?.title }

    func unlock() async {
        guard locked && !authenticating else { return }
        authenticating = true
        let epoch = authenticationEpoch
        defer { authenticating = false }
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var failure: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &failure) else {
            errorMessage = "Configure Face ID or a device passcode in iPhone Settings to use the local vault."
            return
        }
        do {
            let accepted = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock your private family records")
            guard accepted && authenticationEpoch == epoch else { return }
            let file = try VaultDisk.path()
            let temp = FileManager.default.temporaryDirectory
            if let files = try? FileManager.default.contentsOfDirectory(at: temp, includingPropertiesForKeys: nil) {
                for item in files where item.lastPathComponent.hasPrefix("Parenting-Together-") && item.pathExtension == "pdf" {
                    try? FileManager.default.removeItem(at: item)
                }
            }
            let freshKey = try VaultDisk.loadKey(context: context, existingVault: FileManager.default.fileExists(atPath: file.path))
            let data = try VaultDisk.read(key: freshKey, path: file)
            guard authenticationEpoch == epoch else { return }
            key = freshKey
            vault = data
            scheduleReminders()
        } catch {
            if authenticationEpoch == epoch {
                errorMessage = error.localizedDescription
            }
        }
        context.invalidate()
    }

    func lock() {
        authenticationEpoch += 1
        key = nil
        vault = nil
        errorMessage = nil
    }

    func save(_ input: FamilyRecord) throws {
        guard var data = vault, let key else { throw VaultError.locked }
        var record = input
        record.title = record.title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !record.title.isEmpty else { throw VaultError.invalidData }
        record.modified = Date()
        if let index = data.records.firstIndex(where: { $0.id == record.id }) {
            data.records[index] = record
            data.audit.append(.init(action: "Updated", kind: record.kind.singular, title: record.title))
        } else {
            data.records.append(record)
            data.audit.append(.init(action: "Added", kind: record.kind.singular, title: record.title))
        }
        try VaultDisk.write(data, key: key)
        vault = data
        scheduleReminders()
    }

    func delete(_ record: FamilyRecord) throws {
        guard var data = vault, let key else { throw VaultError.locked }
        data.records.removeAll { $0.id == record.id }
        if record.kind == .child {
            for i in data.records.indices where data.records[i].childID == record.id {
                data.records[i].childID = nil
            }
        }
        data.audit.append(.init(action: "Removed", kind: record.kind.singular, title: record.title))
        try VaultDisk.write(data, key: key)
        vault = data
        scheduleReminders()
    }

    func items(from: Date, to: Date, includeClosed: Bool = false) -> [ScheduledItem] {
        records.filter { $0.kind.scheduled && (includeClosed || ($0.status != "Cancelled" && $0.status != "Completed")) }.flatMap { record in
            record.occurrences(from: from, through: to).map { ScheduledItem(record: record, date: $0) }
        }.sorted { $0.date < $1.date }
    }

    func requestNotifications() async {
        do {
            _ = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
            scheduleReminders()
        } catch { errorMessage = error.localizedDescription }
    }

    func scheduleReminders() {
        refreshTask?.cancel()
        let snapshot: [FamilyRecord] = records
        refreshTask = Task<Void, Never> { [weak self] in
            guard let self else { return }
            await self.reschedule(snapshot)
        }
    }

    private func reschedule(_ records: [FamilyRecord]) async {
        let centre = UNUserNotificationCenter.current()
        let settings = await centre.notificationSettings()
        guard !Task.isCancelled else { return }
        let auth = settings.authorizationStatus
        let allowed = auth == .authorized || auth == .provisional || auth == .ephemeral
        if allowed { notificationStatus = "Enabled" }
        else if auth == .denied { notificationStatus = "Off in Settings" }
        else { notificationStatus = "Not enabled" }
        guard allowed else { return }
        let current = Date()
        let cal = Calendar.current
        let through = cal.date(byAdding: .day, value: 60, to: current) ?? current
        var reminders: [(identifier: String, time: Date)] = []
        for record in records {
            guard record.kind.scheduled, record.reminder >= 0, record.status != "Cancelled", record.status != "Completed" else { continue }
            let dates = record.occurrences(from: current, through: through, maximum: 60)
            for date in dates {
                let time = date.addingTimeInterval(-Double(record.reminder * 60))
                guard time > current else { continue }
                let id = record.id.uuidString + "-" + String(date.timeIntervalSince1970)
                reminders.append((identifier: id, time: time))
            }
        }
        reminders.sort { first, second in first.time < second.time }
        guard !Task.isCancelled else { return }
        centre.removeAllPendingNotificationRequests()
        for reminder in reminders.prefix(60) {
            guard !Task.isCancelled else { return }
            let content = UNMutableNotificationContent()
            content.title = "Parenting Together"
            content.body = "You have an upcoming family reminder."
            content.sound = .default
            let components = cal.dateComponents([.year,.month,.day,.hour,.minute,.second], from: reminder.time)
            let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
            let request = UNNotificationRequest(identifier: reminder.identifier, content: content, trigger: trigger)
            do { try await centre.add(request) }
            catch { notificationStatus = "Some reminders could not be scheduled" }
        }
    }

}

final class NotificationDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }
}

@main
@MainActor
struct ParentingTogetherApp: App {
    @UIApplicationDelegateAdaptor(NotificationDelegate.self) var notificationDelegate
    @StateObject private var store = FamilyStore()
    @Environment(\.scenePhase) private var phase
    @AppStorage("nativeAppearance") private var appearance = "System"

    var body: some Scene {
        WindowGroup {
            ZStack {
                if store.locked {
                    LockScreen()
                } else {
                    MainTabs()
                }
                if phase != .active && !store.locked {
                    PT.bg.ignoresSafeArea()
                    Image(systemName: "lock.fill").font(.system(size: 36)).foregroundStyle(accent)
                }
            }
            .environmentObject(store)
            .tint(accent)
            .preferredColorScheme(appearance == "Dark" ? .dark : appearance == "Light" ? .light : nil)
            .onChange(of: phase) { newPhase in
                if newPhase == .background { store.lock() }
            }
            .alert("Parenting Together", isPresented: Binding(get: { store.errorMessage != nil }, set: { if !$0 { store.errorMessage = nil } })) {
                Button("OK", role: .cancel) { store.errorMessage = nil }
            } message: { Text(store.errorMessage ?? "") }
        }
    }
}

private enum PT {
    static func shade(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let value = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: CGFloat((value >> 16) & 255) / 255,
                           green: CGFloat((value >> 8) & 255) / 255,
                           blue: CGFloat(value & 255) / 255, alpha: 1)
        })
    }
    static let bg = shade(0xf5f7fb, 0x090d16)
    static let panel = shade(0xffffff, 0x111723)
    static let panel2 = shade(0xf0f3f9, 0x171e2d)
    static let text = shade(0x101626, 0xf4f7fb)
    static let muted = shade(0x68758b, 0x8b98ae)
    static let line = shade(0xe4e9f1, 0x242d3f)
    static let purple = shade(0x6d55f7, 0x8a74ff)
    static let teal = shade(0x35bdc8, 0x49cbd3)
    static let soft = shade(0xefedff, 0x24203e)
    static let input = shade(0xffffff, 0x141b29)
    static let sidebar = shade(0xffffff, 0x080c14)
    static let success = shade(0x18784f, 0x38c98a)
    static let warning = shade(0xa26408, 0xeead49)
    static let danger = shade(0xc2394a, 0xf07886)
    static let welcomeStart = shade(0xffffff, 0x10182a)
    static let welcomeEnd = shade(0xeef4ff, 0x18243c)
    static let welcomeText = shade(0x101626, 0xffffff)
    static let welcomeMuted = shade(0x68758b, 0xaeb8cc)
    static let radius: CGFloat = 18
}

private struct PTCard<Content: View>: View {
    let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) { content }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(PT.panel, in: RoundedRectangle(cornerRadius: PT.radius))
            .overlay { RoundedRectangle(cornerRadius: PT.radius).strokeBorder(PT.line, lineWidth: 1) }
    }
}

private struct PTHeading: View {
    let title: String
    var subtitle: String = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.system(size: 17, weight: .bold)).foregroundStyle(PT.text)
            if !subtitle.isEmpty {
                Text(subtitle).font(.subheadline).foregroundStyle(PT.muted).fixedSize(horizontal: false, vertical: true)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct PTButtonStyle: ButtonStyle {
    var filled = false
    var compact = false
    @Environment(\.isEnabled) private var enabled
    init(filled: Bool = false, compact: Bool = false) { self.filled = filled; self.compact = compact }
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: compact ? 12 : 15, weight: .bold))
            .foregroundStyle(filled ? Color.white : PT.text)
            .padding(.horizontal, compact ? 10 : 14)
            .frame(minHeight: compact ? 36 : 44)
            .background {
                RoundedRectangle(cornerRadius: compact ? 10 : 13)
                    .fill(filled ? PT.purple : (configuration.isPressed ? PT.panel2 : PT.panel))
            }
            .overlay { RoundedRectangle(cornerRadius: compact ? 10 : 13).strokeBorder(filled ? PT.purple : PT.line, lineWidth: 1) }
            .opacity(enabled ? (configuration.isPressed ? 0.78 : 1) : 0.5)
    }
}

private struct PTIcon: View {
    let symbol: String
    var body: some View {
        Image(systemName: symbol).font(.system(size: 17, weight: .medium))
            .foregroundStyle(PT.text).frame(width: 38, height: 38)
            .background(PT.panel, in: RoundedRectangle(cornerRadius: 11))
            .overlay { RoundedRectangle(cornerRadius: 11).strokeBorder(PT.line, lineWidth: 1) }
    }
}

private struct PTBrand: View {
    var size: CGFloat = 42
    var body: some View {
        Text("PT").font(.system(size: size * 0.36, weight: .heavy)).foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(LinearGradient(colors: [PT.purple, PT.teal], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: size * 0.29))
    }
}

private struct PTField<Content: View>: View {
    let title: String
    let content: Content
    init(title: String, @ViewBuilder content: () -> Content) { self.title = title; self.content = content() }
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(PT.muted)
            content
                .foregroundStyle(PT.text)
                .padding(11)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .background(PT.input, in: RoundedRectangle(cornerRadius: 13))
                .overlay { RoundedRectangle(cornerRadius: 13).strokeBorder(PT.line, lineWidth: 1) }
        }
    }
}

private struct PTScroll<Content: View>: View {
    let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) { content }
                .frame(maxWidth: 1120)
                .padding(14)
                .frame(maxWidth: .infinity)
        }.scrollDismissesKeyboard(.interactively).background(PT.bg)
    }
}

private struct PTStatus: View {
    let status: String
    var colour: Color {
        switch status {
        case "Paid", "Agreed", "Completed": return PT.success
        case "Declined", "Cancelled", "Disputed": return PT.danger
        case "Pending", "Planned", "Unpaid": return PT.warning
        default: return PT.muted
        }
    }
    var body: some View {
        Text(status.uppercased()).font(.system(size: 10, weight: .bold))
            .foregroundStyle(colour).padding(.vertical, 5).padding(.horizontal, 8)
            .background(colour.opacity(0.13), in: Capsule())
    }
}

@MainActor
struct LockScreen: View {
    @EnvironmentObject var store: FamilyStore
    @AppStorage("nativeAppearance") private var appearance = "System"
    var body: some View {
        ZStack(alignment: .topTrailing) {
            PT.bg.ignoresSafeArea()
            GeometryReader { geometry in
            ScrollView {
                VStack(spacing: 18) {
                    PTBrand(size: 58)
                    Text("Parenting Together").font(.title2.weight(.heavy)).foregroundStyle(PT.text)
                    Text("Unlock your private family space.").font(.subheadline).foregroundStyle(PT.muted).multilineTextAlignment(.center)
                    Button {
                        Task { await store.unlock() }
                    } label: {
                        Label(store.authenticating ? "Unlocking…" : "Unlock with Face ID", systemImage: "faceid").frame(maxWidth: .infinity)
                    }.buttonStyle(PTButtonStyle(filled: true)).disabled(store.authenticating)
                    Text("Your device passcode can be used instead. Records are encrypted on this device.")
                        .font(.footnote).foregroundStyle(PT.muted).multilineTextAlignment(.center)
                }.padding(26).frame(maxWidth: 430)
                    .background(PT.panel, in: RoundedRectangle(cornerRadius: 28))
                    .overlay { RoundedRectangle(cornerRadius: 28).strokeBorder(PT.line, lineWidth: 1) }
                    .padding(20).frame(maxWidth: .infinity, minHeight: geometry.size.height, alignment: .center)
            }
            }
            Button { appearance = appearance == "Dark" ? "Light" : "Dark" } label: {
                PTIcon(symbol: "sun.max")
            }.buttonStyle(.plain).padding(14).accessibilityLabel("Toggle theme")
        }.foregroundStyle(PT.text)
    }
}

private enum ShellPage: String, CaseIterable, Identifiable {
    case home, messages, calendar, handovers, decisions, expenses, rules, evidence, search, children, settings
    var id: String { rawValue }
    var label: String {
        switch self {
        case .home: return "Home"
        case .messages: return "Messages"
        case .calendar: return "Calendar"
        case .handovers: return "Handovers"
        case .decisions: return "Decisions"
        case .expenses: return "Expenses"
        case .rules: return "Rules"
        case .evidence: return "Evidence"
        case .search: return "Search"
        case .children: return "Children"
        case .settings: return "Settings"
        }
    }
    var icon: String {
        switch self {
        case .home: return "house"
        case .messages: return "bubble.left"
        case .calendar: return "calendar"
        case .handovers: return "arrow.left.arrow.right"
        case .decisions: return "checkmark"
        case .expenses: return "creditcard"
        case .rules: return "list.bullet"
        case .evidence: return "checkmark.shield"
        case .search: return "magnifyingglass"
        case .children: return "person.2"
        case .settings: return "gearshape"
        }
    }
    static let mobile: [ShellPage] = [.home,.messages,.calendar,.handovers,.decisions,.rules,.evidence]
    static let sidebarPages: [ShellPage] = [.home,.messages,.calendar,.handovers,.decisions,.expenses,.rules,.evidence,.search,.children,.settings]
}

@MainActor
struct MainTabs: View {
    @EnvironmentObject var store: FamilyStore
    @Environment(\.colorScheme) private var scheme
    @AppStorage("nativeAppearance") private var appearance = "System"
    @State private var page: ShellPage = .home
    @State private var keyboardVisible = false

    var body: some View {
        NavigationStack {
            GeometryReader { geometry in
                let tablet = geometry.size.width >= 760
                HStack(spacing: 0) {
                    if tablet {
                        sidebar
                        Rectangle().fill(PT.line).frame(width: 1)
                    }
                    VStack(spacing: 0) {
                        header
                        Rectangle().fill(PT.line).frame(height: 1)
                        content(wide: geometry.size.width >= 1120)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                        if !tablet && !(page == .messages && keyboardVisible) { bottomBar }
                    }
                }.background(PT.bg)
            }
            .toolbar(.hidden, for: .navigationBar)
        }.foregroundStyle(PT.text)
            .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in keyboardVisible = true }
            .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in keyboardVisible = false }
    }

    private var header: some View {
        HStack(spacing: 6) {
            Text(page.label.uppercased()).font(.system(size: 15, weight: .heavy)).tracking(1.4)
                .foregroundStyle(PT.muted).lineLimit(1).minimumScaleFactor(0.7)
            Spacer(minLength: 0)
            Button { toggleTheme() } label: { PTIcon(symbol: scheme == .dark ? "sun.max" : "moon") }
                .buttonStyle(.plain).accessibilityLabel("Toggle theme")
            Button { page = .settings } label: { PTIcon(symbol: "bell") }
                .buttonStyle(.plain).accessibilityLabel("Reminder settings")
            Button { page = .search } label: { PTIcon(symbol: "magnifyingglass") }
                .buttonStyle(.plain).accessibilityLabel("Search")
            Menu {
                Button { page = .children } label: { Label("Children", systemImage: "person.2") }
                Button { page = .expenses } label: { Label("Expenses", systemImage: "creditcard") }
                Button { page = .settings } label: { Label("Settings", systemImage: "gearshape") }
                Button { store.lock() } label: { Label("Lock app", systemImage: "lock") }
            } label: {
                Text("PT").font(.system(size: 14, weight: .heavy)).foregroundStyle(PT.text)
                    .frame(width: 40, height: 40)
                    .background(PT.panel, in: RoundedRectangle(cornerRadius: 12))
                    .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(PT.line, lineWidth: 1) }
            }
                .accessibilityLabel("Account and settings")
        }.padding(.horizontal, 16).frame(height: 70).background(PT.bg)
    }

    private var bottomBar: some View {
        VStack(spacing: 0) {
            Rectangle().fill(PT.line).frame(height: 1)
            HStack(spacing: 0) {
                ForEach(ShellPage.mobile) { item in
                    Button { page = item } label: {
                        VStack(spacing: 3) {
                            Image(systemName: item.icon).font(.system(size: 25, weight: .regular))
                            Text(item.label).font(.system(size: 11, weight: .bold)).lineLimit(1).minimumScaleFactor(0.72)
                        }
                        .foregroundStyle(page == item ? PT.purple : PT.muted)
                        .frame(maxWidth: .infinity, minHeight: 60)
                        .contentShape(Rectangle())
                    }.buttonStyle(.plain)
                        .accessibilityLabel(item.label)
                        .accessibilityAddTraits(page == item ? .isSelected : [])
                }
            }.padding(.horizontal, 3)
        }.background(PT.panel.ignoresSafeArea(edges: .bottom))
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                PTBrand()
                VStack(alignment: .leading, spacing: 2) {
                    Text("Parenting").font(.headline)
                    Text("Together").font(.subheadline).foregroundStyle(PT.muted)
                }
            }.padding(.horizontal, 5)
            VStack(alignment: .leading, spacing: 4) {
                Text("Your family space").font(.subheadline.weight(.bold))
                Text("Private • On this device").font(.caption).foregroundStyle(PT.muted)
            }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
                .background(PT.panel2, in: RoundedRectangle(cornerRadius: 15))
                .overlay { RoundedRectangle(cornerRadius: 15).strokeBorder(PT.line, lineWidth: 1) }
            ScrollView {
                VStack(spacing: 3) {
                    ForEach(ShellPage.sidebarPages) { item in
                        Button { page = item } label: {
                            HStack(spacing: 12) {
                                Image(systemName: item.icon).frame(width: 22)
                                Text(item.label).font(.subheadline.weight(.semibold))
                                Spacer(minLength: 0)
                            }.padding(.horizontal, 12).frame(height: 44)
                                .foregroundStyle(page == item ? PT.text : PT.muted)
                                .background(page == item ? PT.panel2 : Color.clear, in: RoundedRectangle(cornerRadius: 12))
                                .overlay(alignment: .leading) {
                                    if page == item { RoundedRectangle(cornerRadius: 2).fill(PT.purple).frame(width: 3).padding(.vertical, 6) }
                                }
                        }.buttonStyle(.plain).accessibilityAddTraits(page == item ? .isSelected : [])
                    }
                }
            }
            HStack {
                Button { toggleTheme() } label: { Label("Theme", systemImage: scheme == .dark ? "sun.max" : "moon") }
                    .buttonStyle(PTButtonStyle(compact: true))
                Button { store.lock() } label: { Label("Lock", systemImage: "lock") }.buttonStyle(PTButtonStyle(compact: true))
            }
        }.padding(16).frame(width: 240).background(PT.sidebar.ignoresSafeArea())
    }

    private func toggleTheme() { appearance = scheme == .dark ? "Light" : "Dark" }

    @ViewBuilder private func content(wide: Bool) -> some View {
        switch page {
        case .home: TodayView(open: { page = $0 })
        case .messages: LocalMessagesPage()
        case .calendar: CalendarPage(wide: wide)
        case .handovers: CategoryPage(kind: .handover)
        case .decisions: CategoryPage(kind: .decision)
        case .expenses: CategoryPage(kind: .expense)
        case .rules: RulesPage()
        case .evidence: AuditPage()
        case .search: RecordsPage()
        case .children: CategoryPage(kind: .child)
        case .settings: PreferencesPage()
        }
    }
}

struct KindIcon: View {
    let kind: RecordKind
    var body: some View {
        Image(systemName: kind.icon).font(.system(size: 18, weight: .medium))
            .foregroundStyle(kind.colour).frame(width: 38, height: 38)
            .background(kind.colour.opacity(0.13), in: RoundedRectangle(cornerRadius: 12))
    }
}

@MainActor
struct RecordRow: View {
    @EnvironmentObject var store: FamilyStore
    let record: FamilyRecord
    var date: Date? = nil
    var body: some View {
        HStack(spacing: 10) {
            KindIcon(kind: record.kind)
            VStack(alignment: .leading, spacing: 4) {
                Text(record.title).font(.subheadline.weight(.bold)).foregroundStyle(PT.text).lineLimit(2)
                if let child = store.childName(record.childID) {
                    Text(child).font(.caption).foregroundStyle(PT.muted)
                }
                if record.kind.scheduled || record.kind == .communication || record.kind == .expense {
                    Text((date ?? record.start).formatted(date: .abbreviated, time: record.kind.scheduled ? .shortened : .omitted))
                        .font(.caption).foregroundStyle(PT.muted)
                } else if !record.notes.isEmpty {
                    Text(record.notes).lineLimit(2).font(.caption).foregroundStyle(PT.muted)
                }
            }
            Spacer(minLength: 4)
            VStack(alignment: .trailing, spacing: 5) {
                if record.kind == .expense { Text(record.money).font(.subheadline.weight(.semibold)).foregroundStyle(PT.text) }
                if !record.status.isEmpty { PTStatus(status: record.status) }
            }
            Image(systemName: "chevron.right").font(.caption.weight(.medium)).foregroundStyle(PT.muted)
        }.padding(12).frame(maxWidth: .infinity, alignment: .leading)
            .background(PT.panel, in: RoundedRectangle(cornerRadius: 15))
            .overlay { RoundedRectangle(cornerRadius: 15).strokeBorder(PT.line, lineWidth: 1) }
            .contentShape(Rectangle())
    }
}

struct EmptyMessage: View {
    let icon: String
    let title: String
    let message: String
    var body: some View {
        VStack(spacing: 7) {
            Text(title).font(.subheadline.weight(.bold)).foregroundStyle(PT.text)
            Text(message).font(.subheadline).foregroundStyle(PT.muted).multilineTextAlignment(.center)
        }.frame(maxWidth: .infinity).padding(.horizontal, 14).padding(.vertical, 35)
            .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(PT.line, style: StrokeStyle(lineWidth: 1, dash: [5,4])) }
    }
}

private struct MetricTile: View {
    let title: String
    let value: String
    let description: String
    var square = false
    var body: some View {
        if square {
            tile.aspectRatio(1, contentMode: .fit)
        } else { tile }
    }
    private var tile: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(PT.muted)
            Text(value).font(.system(size: 30, weight: .heavy)).tracking(-1).foregroundStyle(PT.text).lineLimit(1).minimumScaleFactor(0.6)
            Text(description).font(.caption).foregroundStyle(PT.muted).fixedSize(horizontal: false, vertical: true)
        }.padding(15).frame(maxWidth: .infinity, minHeight: 133, maxHeight: square ? .infinity : nil, alignment: .leading)
            .background(LinearGradient(colors: [PT.panel, PT.soft.opacity(0.55)], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: PT.radius))
            .overlay { RoundedRectangle(cornerRadius: PT.radius).strokeBorder(PT.line, lineWidth: 1) }
    }
}

@MainActor
private struct TodayView: View {
    @EnvironmentObject var store: FamilyStore
    let open: (ShellPage) -> Void
    @State private var editing: FamilyRecord?
    var upcoming: [ScheduledItem] {
        store.items(from: Date(), to: Calendar.current.date(byAdding: .day, value: 60, to: Date()) ?? Date())
    }
    var pendingCount: Int {
        store.records.filter { ($0.kind == .handover && $0.status == "Planned") || ($0.kind == .decision && $0.status == "Pending") || ($0.kind == .expense && $0.status == "Unpaid") }.count
    }
    var body: some View {
        PTScroll {
            welcome
            LazyVGrid(columns: [GridItem(.flexible(minimum: 0), spacing: 11), GridItem(.flexible(minimum: 0), spacing: 11)], spacing: 11) {
                MetricTile(title: "Open items", value: String(pendingCount), description: "Handovers, decisions and expenses awaiting action.", square: true)
                Button { open(.rules) } label: {
                    MetricTile(title: "Rules", value: String(store.records.filter { $0.kind == .agreement }.count), description: "Saved agreement rules on this device.", square: true)
                }.buttonStyle(.plain)
            }
            PTCard {
                HStack(alignment: .center, spacing: 10) {
                    PTHeading(title: "Upcoming events", subtitle: "Your next family plans.")
                    Button("View calendar") { open(.calendar) }.buttonStyle(PTButtonStyle(compact: true))
                }
                if upcoming.isEmpty {
                    EmptyMessage(icon: "calendar", title: "Nothing coming up", message: "Add school runs, appointments, clubs or holidays.")
                }
                ForEach(Array(upcoming.prefix(8))) { item in
                    NavigationLink { DetailPage(recordID: item.record.id) } label: { RecordRow(record: item.record, date: item.date) }.buttonStyle(.plain)
                }
            }
        }.sheet(item: $editing) { record in RecordEditor(record: record) }
    }

    private var welcome: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("YOUR FAMILY SPACE").font(.system(size: 11, weight: .heavy)).tracking(1.5).foregroundStyle(PT.welcomeMuted)
            Text("Parenting Together").font(.system(size: 25, weight: .heavy)).tracking(-0.8).foregroundStyle(PT.welcomeText)
            Text("You are in solo mode. Organise your family plans, records and agreements privately on this device.")
                .font(.subheadline).foregroundStyle(PT.welcomeMuted).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("Add event") { editing = FamilyRecord(kind: .event) }
                Button("Add child") { editing = FamilyRecord(kind: .child) }
            }.buttonStyle(PTButtonStyle(compact: true))
        }.padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background {
                ZStack(alignment: .topTrailing) {
                    RoundedRectangle(cornerRadius: PT.radius)
                        .fill(LinearGradient(colors: [PT.welcomeStart, PT.welcomeEnd], startPoint: .leading, endPoint: .trailing))
                    Circle().fill(LinearGradient(colors: [PT.purple, PT.teal], startPoint: .topLeading, endPoint: .bottomTrailing))
                        .frame(width: 145, height: 145).blur(radius: 24).opacity(0.20).offset(x: 35, y: -55)
                }.clipShape(RoundedRectangle(cornerRadius: PT.radius))
            }
            .overlay { RoundedRectangle(cornerRadius: PT.radius).strokeBorder(PT.line, lineWidth: 1) }
    }
}

private enum AgreementRuleType {
    static let options = ["Holiday notice days", "Usual handover time", "Default expense split", "Custom rule"]
}

// Shared compact date control. A native picker keeps full touch targets even in two columns.
private struct PTDateControl: View {
    let label: String
    let date: Date?
    var includeTime = false
    var allowsClear = false
    let onSelect: (Date?) -> Void
    @State private var presented = false
    @State private var draft = Date()

    var body: some View {
        Button {
            draft = date ?? Date()
            presented = true
        } label: {
            HStack(spacing: 4) {
                if let date {
                    Text(date.formatted(date: .abbreviated, time: includeTime ? .shortened : .omitted))
                        .lineLimit(2).minimumScaleFactor(0.8)
                } else {
                    Text("Any date").foregroundStyle(PT.muted)
                }
                Spacer(minLength: 0)
                Image(systemName: "calendar").foregroundStyle(PT.muted)
            }.font(.system(size: 12)).frame(maxWidth: .infinity, minHeight: 18, alignment: .leading)
        }.buttonStyle(.plain)
            .accessibilityLabel(label)
            .accessibilityValue(date?.formatted(date: .abbreviated, time: includeTime ? .shortened : .omitted) ?? "Any date")
            .sheet(isPresented: $presented) {
                NavigationStack {
                    ScrollView {
                        DatePicker(label, selection: $draft, displayedComponents: includeTime ? [.date, .hourAndMinute] : [.date])
                            .datePickerStyle(.graphical).padding(16)
                        if allowsClear {
                            Button("Any date") { onSelect(nil); presented = false }.buttonStyle(PTButtonStyle())
                        }
                    }.background(PT.bg)
                        .navigationTitle(label).navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { presented = false } }
                            ToolbarItem(placement: .confirmationAction) { Button("Done") { onSelect(draft); presented = false } }
                        }
                }
            }
    }
}

@MainActor
private struct LocalMessagesPage: View {
    @EnvironmentObject var store: FamilyStore
    @State private var message = ""
    @State private var editing: FamilyRecord?
    private var entries: [FamilyRecord] {
        store.records.filter { $0.kind == .communication }.sorted { $0.start < $1.start }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Communication log").font(.system(size: 15, weight: .bold)).foregroundStyle(PT.text)
                    Text("Entries stay on this device. Nothing is sent.").font(.subheadline).foregroundStyle(PT.muted)
                }.frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: 5) {
                    Circle().fill(PT.muted).frame(width: 6, height: 6)
                    Text("Local only").font(.caption2.weight(.semibold))
                }.foregroundStyle(PT.muted)
            }.padding(14)
            Divider().overlay(PT.line)
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 11) {
                        if entries.isEmpty {
                            EmptyMessage(icon: "bubble.left", title: "No entries yet", message: "Keep notes about your family conversations here. Nothing is sent to another parent.")
                        }
                        ForEach(entries) { record in
                            NavigationLink {
                                DetailPage(recordID: record.id)
                            } label: {
                                VStack(alignment: .trailing, spacing: 5) {
                                    VStack(alignment: .leading, spacing: 5) {
                                        if record.notes.isEmpty || !record.notes.hasPrefix(record.title) {
                                            Text(record.title).font(.subheadline.weight(.semibold))
                                        }
                                        if !record.notes.isEmpty {
                                            Text(record.notes).font(.subheadline).multilineTextAlignment(.leading)
                                        }
                                    }.padding(12).foregroundStyle(PT.text)
                                        .background(PT.soft, in: RoundedRectangle(cornerRadius: 15))
                                    Text(record.start.formatted(date: .abbreviated, time: .shortened))
                                        .font(.caption).foregroundStyle(PT.muted)
                                }.frame(maxWidth: .infinity, alignment: .trailing)
                            }.buttonStyle(.plain)
                        }
                        Color.clear.frame(height: 1).id("latest")
                    }.padding(13)
                }.scrollDismissesKeyboard(.interactively)
                    .onAppear { proxy.scrollTo("latest", anchor: .bottom) }
                    .onChange(of: entries.count) { _ in proxy.scrollTo("latest", anchor: .bottom) }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Divider().overlay(PT.line)
            HStack(alignment: .bottom, spacing: 8) {
                Button { editing = FamilyRecord(kind: .communication) } label: { PTIcon(symbol: "plus") }
                    .buttonStyle(.plain).accessibilityLabel("New detailed entry")
                TextField("Write a local entry…", text: $message, axis: .vertical)
                    .lineLimit(1...4).font(.system(size: 16)).padding(12)
                    .frame(minHeight: 46)
                    .background(PT.input, in: RoundedRectangle(cornerRadius: 15))
                    .overlay { RoundedRectangle(cornerRadius: 15).strokeBorder(PT.line, lineWidth: 1) }
                Button { saveMessage() } label: {
                    Image(systemName: "paperplane").font(.system(size: 18, weight: .medium))
                        .foregroundStyle(PT.text).frame(width: 46, height: 46)
                        .background(PT.panel2, in: RoundedRectangle(cornerRadius: 14))
                        .overlay { RoundedRectangle(cornerRadius: 14).strokeBorder(PT.line, lineWidth: 1) }
                }.buttonStyle(.plain).disabled(trimmed.isEmpty || trimmed.count > 5000)
                    .opacity(trimmed.isEmpty || trimmed.count > 5000 ? 0.45 : 1)
                    .accessibilityLabel("Save local entry")
            }.padding(10)
            if trimmed.count > 5000 {
                Text("Entries can contain up to 5,000 characters.").font(.caption).foregroundStyle(PT.danger).padding(.bottom, 8)
            }
        }.background(PT.panel)
            .sheet(item: $editing) { RecordEditor(record: $0) }
    }

    private var trimmed: String { message.trimmingCharacters(in: .whitespacesAndNewlines) }
    private func saveMessage() {
        guard !trimmed.isEmpty, trimmed.count <= 5000 else { return }
        var entry = FamilyRecord(kind: .communication)
        entry.title = String(trimmed.prefix(80))
        entry.notes = trimmed
        do { try store.save(entry); message = "" }
        catch { store.errorMessage = error.localizedDescription }
    }
}

@MainActor
private struct RulesPage: View {
    @EnvironmentObject var store: FamilyStore
    @State private var title = ""
    @State private var type = AgreementRuleType.options[0]
    @State private var value = ""
    @State private var saved = false
    private var rules: [FamilyRecord] {
        store.records.filter { $0.kind == .agreement }.sorted { $0.created > $1.created }
    }

    var body: some View {
        PTScroll {
            PTCard {
                PTHeading(title: "Saved agreement rules", subtitle: "Turn parts of your parenting agreement into visible rules instead of relying on memory.")
                if rules.isEmpty {
                    EmptyMessage(icon: "list.bullet", title: "No rules yet", message: "Add the important rules you want to keep close at hand.")
                }
                ForEach(rules) { record in
                    NavigationLink { DetailPage(recordID: record.id) } label: {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(record.title).font(.subheadline.weight(.bold)).foregroundStyle(PT.text)
                            if let type = record.ruleType, let value = record.ruleValue {
                                Text("\(type) · \(value)").font(.subheadline).foregroundStyle(PT.muted).lineLimit(2)
                            } else if !record.notes.isEmpty {
                                Text(record.notes).font(.subheadline).foregroundStyle(PT.muted).lineLimit(2)
                            }
                        }.padding(13).frame(maxWidth: .infinity, alignment: .leading)
                            .background(PT.panel, in: RoundedRectangle(cornerRadius: 15))
                            .overlay { RoundedRectangle(cornerRadius: 15).strokeBorder(PT.line, lineWidth: 1) }
                    }.buttonStyle(.plain)
                }
            }
            PTCard {
                PTHeading(title: "Add rule", subtitle: "Save important rules for your own reference on this device.")
                PTField(title: "Rule name") { TextField("Holiday notice", text: $title) }
                PTField(title: "Type") {
                    Picker("Rule type", selection: $type) {
                        ForEach(AgreementRuleType.options, id: \.self) { Text($0).tag($0) }
                    }.pickerStyle(.menu).labelsHidden().tint(PT.text)
                }
                PTField(title: "Value") { TextField("28", text: $value) }
                Button { saveRule() } label: { Text("Save rule").frame(maxWidth: .infinity) }
                    .buttonStyle(PTButtonStyle())
                    .disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                if saved { Label("Rule saved", systemImage: "checkmark.circle").font(.caption).foregroundStyle(PT.success) }
            }
        }
    }

    private func saveRule() {
        var record = FamilyRecord(kind: .agreement)
        record.title = title
        record.ruleType = type
        record.ruleValue = value.trimmingCharacters(in: .whitespacesAndNewlines)
        do { try store.save(record); title = ""; value = ""; saved = true }
        catch { store.errorMessage = error.localizedDescription }
    }
}

@MainActor
struct CalendarPage: View {
    @EnvironmentObject var store: FamilyStore
    var wide = false
    @State private var selected = Date()
    @State private var month = Date()
    @State private var editing: FamilyRecord?
    @State private var draft = FamilyRecord(kind: .event, date: Date().addingTimeInterval(3600))
    @State private var saved = false
    @State private var showDay = false
    @State private var handoverAfterDay = false

    private var calendar: Calendar { Calendar.current }
    private var days: [Date] {
        guard let first = calendar.date(from: calendar.dateComponents([.year,.month], from: month)),
              let range = calendar.range(of: .day, in: .month, for: first) else { return [] }
        let gap = (calendar.component(.weekday, from: first) + 5) % 7
        let count = ((gap + range.count + 6) / 7) * 7
        return (0..<count).compactMap { calendar.date(byAdding: .day, value: $0 - gap, to: first) }
    }
    private var items: [ScheduledItem] {
        let start = calendar.startOfDay(for: selected)
        let end = calendar.date(byAdding: .day, value: 1, to: start)?.addingTimeInterval(-1) ?? start
        return store.items(from: start, to: end, includeClosed: true)
    }

    var body: some View {
        GeometryReader { geo in
            if wide {
                ScrollView {
                    HStack(alignment: .top, spacing: 14) {
                        monthCard(height: max(400, geo.size.height * 0.78))
                        quickCard.frame(maxWidth: 340)
                    }.padding(14)
                }.background(PT.bg)
            } else {
                // The PWA devotes approximately the upper two thirds to the calendar.
                // Scroll on short phones or with the keyboard open rather than clipping the form.
                ScrollView {
                    VStack(spacing: 0) {
                        monthCard(height: max(330, geo.size.height * 0.63))
                        Rectangle().fill(PT.line).frame(height: 1)
                        quickCard
                    }
                }.scrollDismissesKeyboard(.interactively)
                    .background(PT.panel)
            }
        }.sheet(item: $editing, onDismiss: {
            if store.records.contains(where: { $0.id == draft.id }) { draft = FamilyRecord(kind: .event, date: draft.start) }
        }) { record in RecordEditor(record: record) }
        .sheet(isPresented: $showDay, onDismiss: {
            if handoverAfterDay {
                handoverAfterDay = false
                editing = FamilyRecord(kind: .handover, date: draft.start)
            }
        }) {
            NavigationStack {
                PTScroll {
                    PTCard {
                        HStack {
                            PTHeading(title: selected.formatted(date: .complete, time: .omitted))
                            Button("Handover") {
                                handoverAfterDay = true
                                showDay = false
                            }.buttonStyle(PTButtonStyle(compact: true))
                        }
                        if items.isEmpty { EmptyMessage(icon: "calendar", title: "No events", message: "Nothing scheduled for this day.") }
                        ForEach(items) { item in
                            NavigationLink { DetailPage(recordID: item.record.id) } label: {
                                RecordRow(record: item.record, date: item.date)
                            }.buttonStyle(.plain)
                        }
                    }
                }.navigationTitle("Day schedule").navigationBarTitleDisplayMode(.inline)
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { showDay = false } } }
            }
        }
        .onChange(of: draft.start) { start in
            if draft.end < start { draft.end = start.addingTimeInterval(3600) }
        }
    }

    private func monthCard(height: CGFloat) -> some View {
        let visible = days
        let lower = visible.first ?? selected
        let upper = calendar.date(byAdding: .day, value: 1, to: visible.last ?? selected)?.addingTimeInterval(-1) ?? selected
        let groups = Dictionary(grouping: store.items(from: lower, to: upper, includeClosed: true)) { calendar.startOfDay(for: $0.date) }
        let rows = CGFloat(max(1, visible.count / 7))
        let cellHeight = max(42, (height - 76 - rows * 3) / rows)
        return VStack(spacing: 5) {
            HStack {
                Button { changeMonth(-1) } label: { PTIcon(symbol: "chevron.left") }.buttonStyle(.plain).accessibilityLabel("Previous month")
                Spacer()
                Text(month.formatted(.dateTime.month(.wide).year())).font(.system(size: 15, weight: .bold)).foregroundStyle(PT.text)
                Spacer()
                Button { changeMonth(1) } label: { PTIcon(symbol: "chevron.right") }.buttonStyle(.plain).accessibilityLabel("Next month")
            }.frame(height: 44)
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(minimum: 0), spacing: 3), count: 7), spacing: 3) {
                ForEach(["Mon","Tue","Wed","Thu","Fri","Sat","Sun"], id: \.self) { day in
                    Text(day).font(.system(size: 10, weight: .bold)).foregroundStyle(PT.muted).frame(height: 16)
                }
                ForEach(visible, id: \.self) { day in
                    dayCell(day, events: groups[calendar.startOfDay(for: day)] ?? [], height: cellHeight)
                }
            }
        }.padding(.horizontal, 9).padding(.vertical, 6)
            .frame(maxWidth: .infinity)
            .background(PT.panel)
    }

    private func dayCell(_ day: Date, events: [ScheduledItem], height: CGFloat) -> some View {
        let isSelected = calendar.isDate(day, inSameDayAs: selected)
        let isToday = calendar.isDateInToday(day)
        let inMonth = calendar.isDate(day, equalTo: month, toGranularity: .month)
        return Button {
            let wasSelected = calendar.isDate(day, inSameDayAs: selected)
            choose(day)
            if wasSelected && !events.isEmpty { showDay = true }
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(String(calendar.component(.day, from: day))).font(.system(size: 12, weight: .bold))
                    .foregroundStyle(inMonth ? PT.text : PT.muted.opacity(0.65))
                ForEach(Array(events.prefix(2))) { event in
                    Text(event.record.title).font(.system(size: 8, weight: .semibold)).lineLimit(1)
                        .foregroundStyle(event.record.kind == .handover ? PT.teal : PT.purple)
                        .padding(.horizontal, 3).padding(.vertical, 1)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background((event.record.kind == .handover ? PT.teal : PT.purple).opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
                }
                if events.count > 2 { Text("+\(events.count - 2)").font(.system(size: 8)).foregroundStyle(PT.muted) }
                Spacer(minLength: 0)
            }.padding(3).frame(maxWidth: .infinity, alignment: .topLeading).frame(height: height)
                .background(isSelected ? PT.soft.opacity(0.65) : PT.panel, in: RoundedRectangle(cornerRadius: 8))
                .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(isToday || isSelected ? PT.purple : PT.line, lineWidth: isToday ? 2 : 1) }
                .clipped()
        }.buttonStyle(.plain).accessibilityLabel("\(day.formatted(date: .complete, time: .omitted)), \(events.count) events")
            .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var quickCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                PTHeading(title: "Add event")
                Button("+ Add") { add() }.buttonStyle(PTButtonStyle(compact: true))
                    .disabled(draft.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            HStack(alignment: .top, spacing: 8) {
                compactField("Title") { TextField("School pickup", text: $draft.title) }
                compactField("Notes") { TextField("Optional", text: $draft.notes) }
            }
            HStack(alignment: .top, spacing: 8) {
                compactField("Starts") {
                    PTDateControl(label: "Starts", date: draft.start, includeTime: true) { value in
                        if let value {
                            let duration = max(3600, draft.end.timeIntervalSince(draft.start))
                            draft.start = value
                            draft.end = value.addingTimeInterval(duration)
                        }
                    }
                }
                compactField("Ends") {
                    PTDateControl(label: "Ends", date: draft.end, includeTime: true) { value in
                        if let value { draft.end = max(value, draft.start) }
                    }
                }
            }
            HStack(alignment: .top, spacing: 8) {
                compactField("Reminder") {
                    Picker("Reminder", selection: $draft.reminder) {
                        ForEach([-1,0,15,60,1440], id: \.self) { minutes in Text(reminderLabel(minutes)).tag(minutes) }
                    }.pickerStyle(.menu).labelsHidden().tint(PT.text)
                }
                compactField("Repeat") {
                    Picker("Repeat", selection: $draft.recurrence) {
                        ForEach(RepeatRule.allCases) { rule in Text(rule == .never ? "Does not repeat" : rule.rawValue).tag(rule) }
                    }.pickerStyle(.menu).labelsHidden().tint(PT.text)
                }
            }
            HStack {
                Button("View day (\(items.count))") { showDay = true }.buttonStyle(PTButtonStyle(compact: true))
                Spacer(minLength: 4)
                Button("More options") { editing = draft }.buttonStyle(PTButtonStyle(compact: true))
            }
            if saved { Label("Event added", systemImage: "checkmark.circle").font(.caption).foregroundStyle(PT.success) }
        }.padding(.horizontal, 12).padding(.vertical, 9)
            .frame(maxWidth: .infinity, alignment: .leading).background(PT.panel)
    }

    private func compactField<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.system(size: 11, weight: .semibold)).foregroundStyle(PT.muted)
            content().font(.system(size: 13)).foregroundStyle(PT.text)
                .padding(.horizontal, 8).frame(maxWidth: .infinity, minHeight: 35, alignment: .leading)
                .background(PT.input, in: RoundedRectangle(cornerRadius: 10))
                .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(PT.line, lineWidth: 1) }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private func changeMonth(_ delta: Int) {
        if let changed = calendar.date(byAdding: .month, value: delta, to: month) { month = changed }
    }
    private func choose(_ day: Date) {
        selected = day
        if !calendar.isDate(day, equalTo: month, toGranularity: .month) { month = day }
        let time = calendar.isDateInToday(day) ? Date().addingTimeInterval(3600) : calendar.startOfDay(for: day)
        draft.start = time
        draft.end = time.addingTimeInterval(3600)
        saved = false
    }
    private func add() {
        do {
            try store.save(draft)
            selected = draft.start
            month = draft.start
            draft = FamilyRecord(kind: .event, date: draft.start)
            saved = true
        } catch { store.errorMessage = error.localizedDescription }
    }
}

@MainActor
struct RecordsPage: View {
    @EnvironmentObject var store: FamilyStore
    @State private var search = ""
    var results: [FamilyRecord] {
        store.records.filter { record in
            let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
            return query.isEmpty || [record.title, record.notes, record.location, record.contact, record.ruleType ?? "", record.ruleValue ?? "", store.childName(record.childID) ?? "", record.kind.title].contains { $0.localizedCaseInsensitiveContains(query) }
        }.sorted { $0.modified > $1.modified }
    }
    var body: some View {
        PTScroll {
            PTCard {
                PTHeading(title: "Search private records")
                PTField(title: "Search") {
                    HStack { Image(systemName: "magnifyingglass").foregroundStyle(PT.muted); TextField("Search messages, events and records", text: $search) }
                }
                if results.isEmpty { EmptyMessage(icon: "magnifyingglass", title: search.isEmpty ? "No records yet" : "No matches", message: search.isEmpty ? "Add records to get started." : "Try a different search.") }
                ForEach(search.isEmpty ? Array(results.prefix(10)) : results) { record in
                    NavigationLink { DetailPage(recordID: record.id) } label: { RecordRow(record: record) }.buttonStyle(.plain)
                }
            }
        }
    }
}

@MainActor
struct CategoryPage: View {
    @EnvironmentObject var store: FamilyStore
    let kind: RecordKind
    @State private var editing: FamilyRecord?
    var records: [FamilyRecord] { store.records.filter { $0.kind == kind }.sorted { $0.start > $1.start } }
    private var heading: String {
        switch kind {
        case .handover: return "Handover record"
        case .decision: return "Structured decisions"
        case .expense: return "Expenses"
        case .agreement: return "Saved agreement rules"
        case .communication: return "Communication log"
        case .child: return "Children"
        case .event: return "Calendar events"
        }
    }
    private var subtitle: String {
        switch kind {
        case .handover: return "Make pickups and drop-offs explicit, not buried inside chat."
        case .decision: return "School trips, clubs, passports and other choices get a clear record and history."
        case .expense: return "Amounts, receipts and payment status."
        case .agreement: return "Keep important parenting rules close at hand."
        case .communication: return "Personal log only. Entries are not sent to another parent."
        case .child: return "Profiles and important details."
        case .event: return "Your upcoming family plans."
        }
    }
    private var emptyDescription: String {
        switch kind {
        case .handover: return "Create a structured pickup or drop-off record."
        case .decision: return "Keep a dedicated decision record instead of a long message thread."
        default: return "Add a record to get started."
        }
    }
    var body: some View {
        PTScroll {
            PTCard {
                HStack(alignment: .center, spacing: 8) {
                    PTHeading(title: heading, subtitle: subtitle)
                    Button(kind == .communication ? "New entry" : kind == .agreement ? "Add rule" : "New \(kind.singular.lowercased())") { editing = FamilyRecord(kind: kind) }
                        .buttonStyle(PTButtonStyle(compact: true)).fixedSize(horizontal: true, vertical: false)
                }
                if kind == .expense {
                    let unpaid = records.filter { $0.status == "Unpaid" }.reduce(Int64(0)) { $0 + $1.amountPence }
                    let total = records.reduce(Int64(0)) { $0 + $1.amountPence }
                    HStack(alignment: .top, spacing: 8) {
                        MetricTile(title: "Total", value: (Double(total)/100).formatted(.currency(code: "GBP")), description: "Recorded expenses")
                        MetricTile(title: "Unpaid", value: (Double(unpaid)/100).formatted(.currency(code: "GBP")), description: "Awaiting payment")
                    }
                }
                if records.isEmpty {
                    EmptyMessage(icon: kind.icon, title: kind == .communication ? "No entries yet" : "No \(kind == .agreement ? "rules" : kind.title.lowercased()) yet", message: emptyDescription)
                }
                ForEach(records) { record in
                    NavigationLink { DetailPage(recordID: record.id) } label: {
                        if kind == .communication {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(record.title).font(.subheadline.weight(.bold))
                                if !record.notes.isEmpty { Text(record.notes).font(.subheadline).lineLimit(5) }
                                Text(record.start.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(PT.muted)
                            }.padding(13).frame(maxWidth: .infinity, alignment: .leading).foregroundStyle(PT.text)
                                .background(PT.panel2, in: RoundedRectangle(cornerRadius: 15))
                                .overlay { RoundedRectangle(cornerRadius: 15).strokeBorder(PT.line, lineWidth: 1) }
                        } else { RecordRow(record: record) }
                    }.buttonStyle(.plain)
                }
            }
        }.sheet(item: $editing) { record in RecordEditor(record: record) }
    }
}

@MainActor
struct DetailPage: View {
    @EnvironmentObject var store: FamilyStore
    @Environment(\.dismiss) var dismiss
    let recordID: UUID
    @State private var editing: FamilyRecord?
    @State private var confirmDelete = false
    @State private var showExport = false
    @State private var share: ExportFile?
    @State private var showReceipt = false
    var body: some View {
        Group {
            if let record = store.records.first(where: { $0.id == recordID }) {
                PTScroll {
                    PTCard {
                        HStack(alignment: .top, spacing: 14) { KindIcon(kind: record.kind); VStack(alignment: .leading, spacing: 5) { Text(record.title).font(.title2.bold()); Text(record.kind.singular).foregroundStyle(.secondary) } }
                        if let child = store.childName(record.childID) { LabeledContent("Child", value: child) }
                        if record.kind != .agreement && record.kind != .decision { LabeledContent(record.kind == .child ? "Date of birth" : "Date", value: record.start.formatted(date: .abbreviated, time: record.kind.scheduled ? .shortened : .omitted)) }
                        if record.kind.scheduled { LabeledContent("Ends", value: record.end.formatted(date: .abbreviated, time: .shortened)); LabeledContent("Repeats", value: record.recurrence.rawValue); LabeledContent("Reminder", value: reminderLabel(record.reminder)) }
                        if !record.location.isEmpty { LabeledContent("Location", value: record.location) }
                        if !record.contact.isEmpty { LabeledContent("Contact", value: record.contact) }
                        if !record.status.isEmpty { LabeledContent("Status", value: record.status) }
                        if record.kind == .expense { LabeledContent("Amount", value: record.money) }
                        if let type = record.ruleType { LabeledContent("Rule type", value: type) }
                        if let value = record.ruleValue { LabeledContent("Value", value: value) }
                    }
                    if !record.notes.isEmpty { PTCard { PTHeading(title: "Notes"); Text(record.notes).textSelection(.enabled) } }
                    if let attachment = record.attachment {
                        PTCard {
                            PTHeading(title: "Receipt / attachment")
                            Button { showReceipt = true } label: { Label(attachment.name, systemImage: "paperclip").frame(maxWidth: .infinity, alignment: .leading) }.buttonStyle(PTButtonStyle())
                        }
                    }
                    PTCard { PTHeading(title: "History"); LabeledContent("Created", value: record.created.formatted()); LabeledContent("Updated", value: record.modified.formatted()) }
                    PTCard {
                        Button { showExport = true } label: { Label("Export record as PDF", systemImage: "square.and.arrow.up").frame(maxWidth: .infinity) }.buttonStyle(PTButtonStyle())
                        Button("Delete record", role: .destructive) { confirmDelete = true }.foregroundStyle(PT.danger).frame(maxWidth: .infinity)
                    }
                }.navigationTitle(record.kind.singular).navigationBarTitleDisplayMode(.inline)
                    .toolbar(.visible, for: .navigationBar)
                    .toolbarBackground(PT.bg, for: .navigationBar)
                    .toolbarBackground(.visible, for: .navigationBar)
                    .toolbar { ToolbarItem(placement: .navigationBarTrailing) { Button("Edit") { editing = record } } }
                    .confirmationDialog("Delete this record?", isPresented: $confirmDelete, titleVisibility: .visible) {
                        Button("Delete", role: .destructive) { do { try store.delete(record); dismiss() } catch { store.errorMessage = error.localizedDescription } }
                    }
                    .confirmationDialog("Export an unencrypted PDF?", isPresented: $showExport, titleVisibility: .visible) {
                        Button("Create PDF") {
                            do { share = try ExportFile.make(record: record, child: store.childName(record.childID)) }
                            catch { store.errorMessage = error.localizedDescription }
                        }
                    } message: { Text("Anyone you share the PDF with can read it. Its temporary copy is removed when sharing closes.") }
                    .sheet(isPresented: $showReceipt) {
                        if let attachment = record.attachment { ReceiptView(attachment: attachment) }
                    }
            } else { EmptyMessage(icon: "folder", title: "Record unavailable", message: "This record no longer exists.") }
        }.sheet(item: $editing) { record in RecordEditor(record: record) }
         .sheet(item: $share, onDismiss: { if let share { try? FileManager.default.removeItem(at: share.url); self.share = nil } }) { file in
             ActivitySheet(file: file.url) { try? FileManager.default.removeItem(at: file.url); share = nil }
                 .onDisappear { try? FileManager.default.removeItem(at: file.url) }
         }
    }
}

func reminderLabel(_ minutes: Int) -> String {
    switch minutes {
    case -1: return "None"
    case 0: return "At event time"
    case 15: return "15 minutes before"
    case 60: return "1 hour before"
    case 1440: return "1 day before"
    default: return "\(minutes) minutes before"
    }
}

@MainActor
struct RecordEditor: View {
    @EnvironmentObject var store: FamilyStore
    @Environment(\.dismiss) private var dismiss
    @State private var record: FamilyRecord
    @State private var amount: String
    @State private var photo: PhotosPickerItem?
    @State private var importing = false
    @State private var error: String?
    @State private var loadingReceipt = false

    init(record: FamilyRecord) {
        _record = State(initialValue: record)
        _amount = State(initialValue: record.amountPence == 0 ? "" : String(format: "%.2f", Double(record.amountPence) / 100))
    }
    var body: some View {
        NavigationStack {
            PTScroll {
                PTCard {
                    PTHeading(title: record.kind.singular)
                    PTField(title: record.kind == .child ? "Child's name" : "Title") {
                        TextField(record.kind == .child ? "Child's name" : "Title", text: $record.title)
                    }
                    if record.kind != .child && !store.children.isEmpty {
                        PTField(title: "Child") {
                            Picker("Child", selection: $record.childID) {
                                Text("All children").tag(Optional<UUID>.none)
                                ForEach(store.children) { child in Text(child.title).tag(Optional(child.id)) }
                            }.labelsHidden()
                        }
                    }
                    if record.kind == .child {
                        PTField(title: "Date of birth") { DatePicker("Date of birth", selection: $record.start, in: ...Date(), displayedComponents: .date).labelsHidden() }
                    } else if record.kind.scheduled {
                        PTField(title: "Starts") { DatePicker("Starts", selection: $record.start).labelsHidden() }
                        PTField(title: "Ends") { DatePicker("Ends", selection: $record.end, in: record.start...).labelsHidden() }
                        PTField(title: "Repeat") {
                            Picker("Repeat", selection: $record.recurrence) { ForEach(RepeatRule.allCases) { rule in Text(rule.rawValue).tag(rule) } }.labelsHidden()
                        }
                        PTField(title: "Reminder") {
                            Picker("Reminder", selection: $record.reminder) { ForEach([-1, 0, 15, 60, 1440], id: \.self) { minutes in Text(reminderLabel(minutes)).tag(minutes) } }.labelsHidden()
                        }
                        PTField(title: "Location") { TextField("Optional", text: $record.location) }
                    } else if record.kind == .expense || record.kind == .communication {
                        PTField(title: "Date") { DatePicker("Date", selection: $record.start, displayedComponents: record.kind == .expense ? .date : [.date,.hourAndMinute]).labelsHidden() }
                    }
                    if record.kind == .agreement {
                        PTField(title: "Type") {
                            Picker("Type", selection: Binding(get: { record.ruleType ?? "Custom rule" }, set: { record.ruleType = $0 })) {
                                ForEach(AgreementRuleType.options, id: \.self) { Text($0).tag($0) }
                            }.labelsHidden()
                        }
                        PTField(title: "Value") {
                            TextField("Value", text: Binding(get: { record.ruleValue ?? "" }, set: { record.ruleValue = $0 }))
                        }
                    }
                    if record.kind.hasStatus {
                        PTField(title: "Status") { Picker("Status", selection: $record.status) { ForEach(record.kind.statuses, id: \.self) { Text($0).tag($0) } }.labelsHidden() }
                    }
                    if record.kind == .expense {
                        PTField(title: "Amount (£)") { TextField("0.00", text: $amount).keyboardType(.decimalPad) }
                    }
                    if record.kind == .handover || record.kind == .communication || record.kind == .child {
                        PTField(title: record.kind == .child ? "School / emergency contact" : "Contact / other parent") { TextField("Optional", text: $record.contact) }
                    }
                    PTField(title: "Notes") { TextEditor(text: $record.notes).scrollContentBackground(.hidden).frame(minHeight: 100) }
                }
                if record.kind == .expense || record.kind == .communication {
                    PTCard {
                        PTHeading(title: "Receipt / attachment")
                        if let attachment = record.attachment {
                            Text(attachment.name).lineLimit(2)
                            Button("Remove attachment", role: .destructive) { record.attachment = nil }.foregroundStyle(PT.danger)
                        }
                        PhotosPicker(selection: $photo, matching: .images) { Label("Choose photo", systemImage: "photo").frame(maxWidth: .infinity) }.buttonStyle(PTButtonStyle())
                        Button { importing = true } label: { Label("Choose PDF or image", systemImage: "paperclip").frame(maxWidth: .infinity) }.buttonStyle(PTButtonStyle())
                        if loadingReceipt { ProgressView("Loading attachment") }
                        Text("Up to 8 MiB per attachment. Stored inside the encrypted vault.").font(.caption).foregroundStyle(PT.muted)
                    }
                }
                if let error { Text(error).font(.subheadline).foregroundStyle(PT.danger) }
                Button { save() } label: { Text("Save record").frame(maxWidth: .infinity) }
                    .buttonStyle(PTButtonStyle(filled: true))
                    .disabled(record.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || loadingReceipt)
            }.navigationTitle(store.records.contains { $0.id == record.id } ? "Edit \(record.kind.singular.lowercased())" : "New \(record.kind.singular.lowercased())").navigationBarTitleDisplayMode(.inline)
                .toolbarBackground(PT.bg, for: .navigationBar)
                .toolbarBackground(.visible, for: .navigationBar)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) { Button("Save") { save() }.disabled(record.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || loadingReceipt) }
                }
                .onChange(of: record.start) { value in if record.end < value { record.end = value.addingTimeInterval(3600) } }
                .onChange(of: photo) { item in
                    guard let item else { return }
                    loadingReceipt = true
                    Task {
                        defer { loadingReceipt = false }
                        do {
                            guard let data = try await item.loadTransferable(type: Data.self), data.count <= 8 * 1024 * 1024 else { throw VaultError.limit }
                            let type = item.supportedContentTypes.first ?? .image
                            record.attachment = Attachment(name: "Photo.\(type.preferredFilenameExtension ?? "jpg")", type: type.identifier, bytes: data)
                            error = nil
                        } catch { self.error = "Couldn't read that photo. Choose an image under 8 MiB." }
                    }
                }
                .fileImporter(isPresented: $importing, allowedContentTypes: [.pdf,.image]) { result in
                    do {
                        let url = try result.get()
                        let access = url.startAccessingSecurityScopedResource()
                        defer { if access { url.stopAccessingSecurityScopedResource() } }
                        let length = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                        guard length <= 8 * 1024 * 1024 else { throw VaultError.limit }
                        let data = try Data(contentsOf: url)
                        guard data.count <= 8 * 1024 * 1024 else { throw VaultError.limit }
                        record.attachment = Attachment(name: url.lastPathComponent, type: UTType(filenameExtension: url.pathExtension)?.identifier ?? UTType.data.identifier, bytes: data)
                        error = nil
                    } catch { self.error = "Couldn't import that attachment. Choose a PDF or image under 8 MiB." }
                }
        }
    }
    func save() {
        do {
            if record.kind == .expense {
                let value = amount.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: ",", with: ".")
                guard let decimal = Decimal(string: value, locale: Locale(identifier: "en_US_POSIX")), decimal >= 0, decimal <= 1000000 else {
                    error = "Enter a valid amount between £0 and £1,000,000."; return
                }
                var scaled = decimal * 100
                var rounded = Decimal()
                NSDecimalRound(&rounded, &scaled, 0, .plain)
                guard rounded == scaled else { error = "Use no more than two decimal places."; return }
                record.amountPence = NSDecimalNumber(decimal: rounded).int64Value
            }
            guard !record.kind.scheduled || record.end >= record.start else { error = "End must be after start."; return }
            try store.save(record)
            dismiss()
        } catch { self.error = error.localizedDescription }
    }
}

struct PDFDocumentView: UIViewRepresentable {
    let data: Data
    func makeUIView(context: Context) -> PDFView { let view = PDFView(); view.autoScales = true; view.document = PDFDocument(data: data); return view }
    func updateUIView(_ uiView: PDFView, context: Context) {}
}
struct ReceiptView: View {
    @Environment(\.dismiss) private var dismiss
    let attachment: Attachment
    var body: some View {
        NavigationStack {
            Group {
                if let image = UIImage(data: attachment.bytes) {
                    ScrollView([.vertical, .horizontal]) { Image(uiImage: image).resizable().scaledToFit().padding() }
                } else if attachment.type == UTType.pdf.identifier { PDFDocumentView(data: attachment.bytes) }
                else { EmptyMessage(icon: "paperclip", title: attachment.name, message: "Preview unavailable.") }
            }.navigationTitle(attachment.name).navigationBarTitleDisplayMode(.inline)
                .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}

struct ExportFile: Identifiable {
    var id = UUID()
    let url: URL
    static func make(record: FamilyRecord, child: String?) throws -> ExportFile {
        var lines = [record.title, record.kind.singular, "Date: \(record.start.formatted())", "Created: \(record.created.formatted())", "Updated: \(record.modified.formatted())"]
        if let child { lines.append("Child: \(child)") }
        if !record.status.isEmpty { lines.append("Status: \(record.status)") }
        if record.kind == .expense { lines.append("Amount: \(record.money)") }
        if !record.contact.isEmpty { lines.append("Contact: \(record.contact)") }
        if !record.location.isEmpty { lines.append("Location: \(record.location)") }
        if let type = record.ruleType { lines.append("Rule type: \(type)") }
        if let value = record.ruleValue { lines.append("Value: \(value)") }
        if let attachment = record.attachment { lines.append("Attachment: \(attachment.name) (not included)") }
        lines.append("\nNotes:\n\(record.notes)")
        return try makePDF(lines: lines)
    }

    static func makeCommunications(records: [FamilyRecord], from: Date?, to: Date?) throws -> ExportFile {
        var lines = [
            "Parenting Together • Local communication log",
            "Private notes only. Not independently verified messages.",
            "Generated: \(Date().formatted())",
            "From: \(from?.formatted(date: .abbreviated, time: .omitted) ?? "Any date")",
            "To: \(to?.formatted(date: .abbreviated, time: .omitted) ?? "Any date")",
            "\(records.count) entries"
        ]
        for record in records {
            lines.append("\n\(record.start.formatted())")
            if record.notes.isEmpty || !record.notes.hasPrefix(record.title) { lines.append(record.title) }
            if !record.contact.isEmpty { lines.append("Contact: \(record.contact)") }
            if !record.notes.isEmpty { lines.append(record.notes) }
            if let attachment = record.attachment { lines.append("Attachment: \(attachment.name) (not included)") }
            lines.append("Created: \(record.created.formatted()) • Updated: \(record.modified.formatted())")
        }
        return try makePDF(lines: lines)
    }

    private static func makePDF(lines: [String]) throws -> ExportFile {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Parenting-Together-\(UUID().uuidString).pdf")
        let page = CGRect(x: 0, y: 0, width: 595, height: 842)
        let text = NSAttributedString(string: lines.joined(separator: "\n"), attributes: [.font: UIFont.systemFont(ofSize: 14)])
        let framesetter = CTFramesetterCreateWithAttributedString(text)
        let renderer = UIGraphicsPDFRenderer(bounds: page)
        let pdf = renderer.pdfData { context in
            var offset = 0
            repeat {
                context.beginPage()
                let cg = context.cgContext
                cg.saveGState()
                cg.translateBy(x: 0, y: page.height)
                cg.scaleBy(x: 1, y: -1)
                let path = CGPath(rect: CGRect(x: 40,y: 40,width: 515,height: 762), transform: nil)
                let frame = CTFramesetterCreateFrame(framesetter, CFRange(location: offset, length: 0), path, nil)
                CTFrameDraw(frame, cg)
                let used = CTFrameGetVisibleStringRange(frame).length
                cg.restoreGState()
                guard used > 0 else { break }
                offset += used
            } while offset < text.length
        }
        try pdf.write(to: url, options: [.atomic,.completeFileProtection])
        return ExportFile(url: url)
    }
}

struct ActivitySheet: UIViewControllerRepresentable {
    let file: URL
    let completed: () -> Void
    func makeUIViewController(context: Context) -> UIActivityViewController {
        let vc = UIActivityViewController(activityItems: [file], applicationActivities: nil)
        vc.completionWithItemsHandler = { _,_,_,_ in completed() }
        return vc
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

@MainActor
struct PreferencesPage: View {
    @EnvironmentObject var store: FamilyStore
    @AppStorage("nativeAppearance") private var appearance = "System"
    var body: some View {
        PTScroll {
            PTCard {
                PTHeading(title: "Appearance")
                Picker("Theme", selection: $appearance) { ForEach(["System","Light","Dark"], id: \.self) { Text($0).tag($0) } }.pickerStyle(.segmented)
            }
            PTCard {
                PTHeading(title: "Privacy")
                Label("Face ID / device passcode required", systemImage: "faceid")
                Label("AES-256-GCM encrypted local vault", systemImage: "lock.shield")
                Text("Data stays on this device. The key is protected by the device passcode and is not synced or backed up. Deleting the app or removing the device passcode may make records unrecoverable.").font(.footnote).foregroundStyle(PT.muted)
                Button { store.lock() } label: { Label("Lock now", systemImage: "lock").frame(maxWidth: .infinity) }.buttonStyle(PTButtonStyle())
            }
            PTCard {
                PTHeading(title: "Notifications")
                LabeledContent("Local reminders", value: store.notificationStatus)
                Button { Task { await store.requestNotifications() } } label: { Label("Enable reminders", systemImage: "bell.badge").frame(maxWidth: .infinity) }.buttonStyle(PTButtonStyle())
                if store.notificationStatus == "Off in Settings" {
                    Button("Open notification settings") { if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) } }.buttonStyle(PTButtonStyle())
                }
                Text("Calendar and handover reminders are scheduled locally for the next 60 days, up to 60 at a time. Reopen the app to renew future reminders. Notifications do not show family details.").font(.footnote).foregroundStyle(PT.muted)
            }
            PTCard {
                PTHeading(title: "About")
                LabeledContent("Storage", value: "This iPhone / iPad")
                LabeledContent("Sync", value: "Not connected")
                LabeledContent("Version", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.1")
                Text("Native local edition. No website, login server or internet connection is required. Co-parent sharing and remote push notifications are not available in this build.").font(.footnote).foregroundStyle(PT.muted)
            }
        }
    }
}

@MainActor
struct AuditPage: View {
    @EnvironmentObject var store: FamilyStore
    @State private var fromDate: Date?
    @State private var toDate: Date?
    @State private var confirmExport = false
    @State private var share: ExportFile?
    private var records: [FamilyRecord] { store.records.filter { $0.kind == .communication } }
    private var filteredRecords: [FamilyRecord] {
        let calendar = Calendar.current
        let start = fromDate.map { calendar.startOfDay(for: $0) }
        let end = toDate.flatMap { calendar.date(byAdding: .day, value: 1, to: calendar.startOfDay(for: $0)) }
        return records.filter { entry in
            (start.map { entry.start >= $0 } ?? true) && (end.map { entry.start < $0 } ?? true)
        }.sorted { $0.start < $1.start }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                section {
                    PTHeading(title: "Message records", subtitle: "Communication entries saved locally.")
                    Text("Local history").font(.system(size: 30, weight: .heavy)).tracking(-0.8).foregroundStyle(PT.purple)
                    Text("\(records.count) saved \(records.count == 1 ? "entry" : "entries")").font(.caption).foregroundStyle(PT.muted)
                    Text("These records are private notes, not independently verified messages or proof of authorship.")
                        .font(.footnote).foregroundStyle(PT.warning)
                        .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                        .background(PT.warning.opacity(0.09), in: RoundedRectangle(cornerRadius: 12))
                        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(PT.warning.opacity(0.25), lineWidth: 1) }
                }
                Rectangle().fill(PT.line).frame(height: 1)
                section {
                    PTHeading(title: "Export Messages", subtitle: "Download local communication entries from any date range as a PDF.")
                    PTField(title: "From") {
                        PTDateControl(label: "From", date: fromDate, allowsClear: true) { date in
                            fromDate = date
                            if let date, let to = toDate, Calendar.current.startOfDay(for: date) > Calendar.current.startOfDay(for: to) { toDate = date }
                        }
                    }
                    PTField(title: "To") {
                        PTDateControl(label: "To", date: toDate, allowsClear: true) { date in
                            toDate = date
                            if let date, let from = fromDate, Calendar.current.startOfDay(for: date) < Calendar.current.startOfDay(for: from) { fromDate = date }
                        }
                    }
                    Button { confirmExport = true } label: { Text("Download messages").frame(maxWidth: .infinity) }.buttonStyle(PTButtonStyle())
                }
                Rectangle().fill(PT.line).frame(height: 1)
                section {
                    PTHeading(title: "Recent activity", subtitle: "Actions are automatically timestamped in your local history.")
                    let history = Array((store.vault?.audit ?? []).reversed())
                    if history.isEmpty { EmptyMessage(icon: "clock", title: "No recent activity yet", message: "Activity will appear here automatically.") }
                    ForEach(history) { item in
                        HStack(alignment: .top, spacing: 12) {
                            Circle().strokeBorder(PT.purple, lineWidth: 2).frame(width: 10, height: 10).padding(.top, 4)
                            VStack(alignment: .leading, spacing: 5) {
                                Text("\(item.action) \(item.kind.lowercased())".uppercased()).font(.caption2.weight(.heavy)).foregroundStyle(PT.purple)
                                Text(item.title).font(.subheadline.weight(.bold)).foregroundStyle(PT.text)
                                Text(item.when.formatted()).font(.caption).foregroundStyle(PT.muted)
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }.padding(.vertical, 5)
                    }
                }
            }.frame(maxWidth: 1120).frame(maxWidth: .infinity, alignment: .center)
        }.background(PT.panel)
            .confirmationDialog("Export an unencrypted PDF?", isPresented: $confirmExport, titleVisibility: .visible) {
                Button("Create PDF") {
                    do { share = try ExportFile.makeCommunications(records: filteredRecords, from: fromDate, to: toDate) }
                    catch { store.errorMessage = error.localizedDescription }
                }
            } message: {
                Text("The PDF contains private local entries and is readable by anyone you share it with. It is not verified evidence.")
            }
            .sheet(item: $share, onDismiss: { if let share { try? FileManager.default.removeItem(at: share.url); self.share = nil } }) { file in
                ActivitySheet(file: file.url) { try? FileManager.default.removeItem(at: file.url); share = nil }
                    .onDisappear { try? FileManager.default.removeItem(at: file.url) }
            }
    }

    private func section<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 14, content: content)
            .padding(16).frame(maxWidth: .infinity, alignment: .leading).background(PT.panel)
    }
}
