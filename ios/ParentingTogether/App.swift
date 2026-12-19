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

private let accent = Color(red: 0.15, green: 0.52, blue: 0.49)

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
        case .handover: return .indigo
        case .child: return .pink
        case .communication: return .blue
        case .decision: return .purple
        case .expense: return .orange
        case .agreement: return .green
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
                    Color(uiColor: .systemBackground).ignoresSafeArea()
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

@MainActor
struct LockScreen: View {
    @EnvironmentObject var store: FamilyStore
    var body: some View {
        VStack(spacing: 22) {
            Spacer()
            ZStack {
                RoundedRectangle(cornerRadius: 30).fill(accent.gradient).frame(width: 102, height: 102)
                Image(systemName: "heart.text.square.fill").font(.system(size: 45, weight: .semibold)).foregroundStyle(.white)
            }
            Text("Parenting Together").font(.largeTitle.bold()).multilineTextAlignment(.center)
            Text("Your private family space").foregroundStyle(.secondary)
            Spacer()
            Button {
                Task { await store.unlock() }
            } label: {
                Label(store.authenticating ? "Unlocking…" : "Unlock with Face ID", systemImage: "faceid")
                    .font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent).disabled(store.authenticating)
            Text("Device passcode is available if Face ID cannot authenticate.").font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Text("Only this device · Encrypted storage").font(.caption).foregroundStyle(.secondary)
        }.padding(30).frame(maxWidth: 480).frame(maxWidth: .infinity, maxHeight: .infinity).background(Color(uiColor: .systemGroupedBackground))
    }
}

@MainActor
struct MainTabs: View {
    var body: some View {
        TabView {
            NavigationStack { TodayView() }.tabItem { Label("Today", systemImage: "house") }
            NavigationStack { CalendarPage() }.tabItem { Label("Calendar", systemImage: "calendar") }
            NavigationStack { RecordsPage() }.tabItem { Label("Records", systemImage: "folder") }
            NavigationStack { PreferencesPage() }.tabItem { Label("Settings", systemImage: "gearshape") }
        }
    }
}

struct KindIcon: View {
    let kind: RecordKind
    var body: some View {
        Image(systemName: kind.icon).font(.system(size: 19, weight: .semibold))
            .foregroundStyle(kind.colour).frame(width: 44, height: 44)
            .background(kind.colour.opacity(0.12), in: RoundedRectangle(cornerRadius: 13))
    }
}

@MainActor
struct RecordRow: View {
    @EnvironmentObject var store: FamilyStore
    let record: FamilyRecord
    var date: Date? = nil
    var body: some View {
        HStack(spacing: 12) {
            KindIcon(kind: record.kind)
            VStack(alignment: .leading, spacing: 4) {
                Text(record.title).font(.headline).lineLimit(2)
                if let child = store.childName(record.childID) {
                    Text(child).font(.subheadline).foregroundStyle(.secondary)
                }
                if record.kind.scheduled || record.kind == .communication || record.kind == .expense {
                    Text((date ?? record.start).formatted(date: .abbreviated, time: record.kind.scheduled ? .shortened : .omitted))
                        .font(.caption).foregroundStyle(.secondary)
                } else if !record.notes.isEmpty {
                    Text(record.notes).lineLimit(1).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 6)
            VStack(alignment: .trailing, spacing: 4) {
                if record.kind == .expense { Text(record.money).font(.subheadline.weight(.semibold)) }
                if !record.status.isEmpty { Text(record.status).font(.caption.weight(.medium)).foregroundStyle(record.status == "Paid" || record.status == "Agreed" || record.status == "Completed" ? .green : .secondary) }
            }
        }.padding(.vertical, 4)
    }
}

struct EmptyMessage: View {
    let icon: String
    let title: String
    let message: String
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: icon).font(.system(size: 30)).foregroundStyle(accent)
            Text(title).font(.headline)
            Text(message).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
        }.frame(maxWidth: .infinity).padding(.vertical, 24)
    }
}

@MainActor
struct TodayView: View {
    @EnvironmentObject var store: FamilyStore
    @State private var editing: FamilyRecord?
    var upcoming: [ScheduledItem] {
        store.items(from: Date(), to: Calendar.current.date(byAdding: .day, value: 14, to: Date()) ?? Date())
    }
    var unpaid: Double {
        Double(store.records.filter { $0.kind == .expense && $0.status == "Unpaid" }.reduce(Int64(0)) { $0 + $1.amountPence }) / 100
    }
    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 14) {
                    Text(Date().formatted(.dateTime.weekday(.wide).day().month(.wide))).font(.subheadline).foregroundStyle(.secondary)
                    Text("Your family at a glance").font(.title2.bold())
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(upcoming.count)").font(.title.bold())
                            Text("Next 14 days").font(.caption).foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity, alignment: .leading)
                        Divider()
                        VStack(alignment: .leading, spacing: 4) {
                            Text(unpaid.formatted(.currency(code: "GBP"))).font(.title2.bold())
                            Text("Unpaid expenses").font(.caption).foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }
                }.padding(.vertical, 8)
            }
            Section("Quick add") {
                ForEach([RecordKind.event, .handover, .expense, .communication], id: \.self) { kind in
                    Button { editing = FamilyRecord(kind: kind) } label: {
                        HStack { KindIcon(kind: kind); Text("Add \(kind.singular.lowercased())").foregroundStyle(.primary); Spacer(); Image(systemName: "plus.circle").foregroundStyle(accent) }
                    }.buttonStyle(.plain)
                }
            }
            Section("Upcoming") {
                if upcoming.isEmpty { EmptyMessage(icon: "calendar.badge.checkmark", title: "Nothing scheduled", message: "Add an event or handover to get started.") }
                ForEach(Array(upcoming.prefix(8))) { item in
                    NavigationLink { DetailPage(recordID: item.record.id) } label: { RecordRow(record: item.record, date: item.date) }
                }
            }
            if !store.children.isEmpty {
                Section("Children") {
                    ForEach(store.children) { child in
                        NavigationLink { DetailPage(recordID: child.id) } label: { RecordRow(record: child) }
                    }
                }
            }
        }.navigationTitle("Today").toolbar { ToolbarItem(placement: .navigationBarTrailing) { Button { store.lock() } label: { Image(systemName: "lock") }.accessibilityLabel("Lock app") } }
        .sheet(item: $editing) { record in RecordEditor(record: record) }
    }
}

@MainActor
struct CalendarPage: View {
    @EnvironmentObject var store: FamilyStore
    @State private var selected = Date()
    @State private var editing: FamilyRecord?
    var items: [ScheduledItem] {
        let start = Calendar.current.startOfDay(for: selected)
        let end = Calendar.current.date(byAdding: .day, value: 1, to: start)?.addingTimeInterval(-1) ?? start
        return store.items(from: start, to: end, includeClosed: true)
    }
    var body: some View {
        List {
            Section {
                DatePicker("Selected date", selection: $selected, displayedComponents: .date).datePickerStyle(.graphical).labelsHidden()
            }
            Section(selected.formatted(date: .complete, time: .omitted)) {
                if items.isEmpty { EmptyMessage(icon: "calendar", title: "No events", message: "Add a calendar event or a handover.") }
                ForEach(items) { item in
                    NavigationLink { DetailPage(recordID: item.record.id) } label: { RecordRow(record: item.record, date: item.date) }
                }
            }
            Section {
                Button { editing = FamilyRecord(kind: .event, date: selected) } label: { Label("Add event", systemImage: "plus.circle.fill") }
                Button { editing = FamilyRecord(kind: .handover, date: selected) } label: { Label("Add handover", systemImage: "arrow.left.arrow.right") }
            }
        }.navigationTitle("Calendar").toolbar { ToolbarItem(placement: .navigationBarTrailing) { Button("Today") { selected = Date() } } }
        .sheet(item: $editing) { record in RecordEditor(record: record) }
    }
}

@MainActor
struct RecordsPage: View {
    @EnvironmentObject var store: FamilyStore
    @State private var search = ""
    var results: [FamilyRecord] {
        store.records.filter { record in
            let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
            return query.isEmpty || [record.title, record.notes, record.location, record.contact, store.childName(record.childID) ?? "", record.kind.title].contains { $0.localizedCaseInsensitiveContains(query) }
        }.sorted { $0.modified > $1.modified }
    }
    var body: some View {
        List {
            if search.isEmpty {
                Section {
                    ForEach(RecordKind.allCases) { kind in
                        NavigationLink {
                            CategoryPage(kind: kind)
                        } label: {
                            HStack(spacing: 12) { KindIcon(kind: kind); Text(kind.title).font(.headline); Spacer(); Text("\(store.records.filter { $0.kind == kind }.count)").foregroundStyle(.secondary) }
                        }
                    }
                }
                Section("Recently updated") {
                    if results.isEmpty { EmptyMessage(icon: "folder", title: "No records yet", message: "Choose a category to add your first record.") }
                    ForEach(Array(results.prefix(5))) { record in
                        NavigationLink { DetailPage(recordID: record.id) } label: { RecordRow(record: record) }
                    }
                }
            } else {
                if results.isEmpty { EmptyMessage(icon: "magnifyingglass", title: "No matches", message: "Try a different search.") }
                ForEach(results) { record in
                    NavigationLink { DetailPage(recordID: record.id) } label: { RecordRow(record: record) }
                }
            }
        }.navigationTitle("Records").searchable(text: $search, prompt: "Search private records")
    }
}

@MainActor
struct CategoryPage: View {
    @EnvironmentObject var store: FamilyStore
    let kind: RecordKind
    @State private var editing: FamilyRecord?
    var records: [FamilyRecord] { store.records.filter { $0.kind == kind }.sorted { $0.start > $1.start } }
    var body: some View {
        List {
            if kind == .communication {
                Section { Text("Personal log only. Entries are not sent to another parent.").font(.footnote).foregroundStyle(.secondary) }
            }
            if records.isEmpty { EmptyMessage(icon: kind.icon, title: "No \(kind.title.lowercased()) yet", message: "Use + to add a record.") }
            ForEach(records) { record in
                NavigationLink { DetailPage(recordID: record.id) } label: { RecordRow(record: record) }
            }
        }.navigationTitle(kind.title).toolbar { ToolbarItem(placement: .navigationBarTrailing) {
            Button { editing = FamilyRecord(kind: kind) } label: { Image(systemName: "plus.circle.fill").font(.title3) }.accessibilityLabel("Add \(kind.singular)")
        } }.sheet(item: $editing) { record in RecordEditor(record: record) }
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
                List {
                    Section {
                        HStack(alignment: .top, spacing: 14) { KindIcon(kind: record.kind); VStack(alignment: .leading, spacing: 5) { Text(record.title).font(.title2.bold()); Text(record.kind.singular).foregroundStyle(.secondary) } }
                        if let child = store.childName(record.childID) { LabeledContent("Child", value: child) }
                        if record.kind != .agreement && record.kind != .decision { LabeledContent(record.kind == .child ? "Date of birth" : "Date", value: record.start.formatted(date: .abbreviated, time: record.kind.scheduled ? .shortened : .omitted)) }
                        if record.kind.scheduled { LabeledContent("Ends", value: record.end.formatted(date: .abbreviated, time: .shortened)); LabeledContent("Repeats", value: record.recurrence.rawValue); LabeledContent("Reminder", value: reminderLabel(record.reminder)) }
                        if !record.location.isEmpty { LabeledContent("Location", value: record.location) }
                        if !record.contact.isEmpty { LabeledContent("Contact", value: record.contact) }
                        if !record.status.isEmpty { LabeledContent("Status", value: record.status) }
                        if record.kind == .expense { LabeledContent("Amount", value: record.money) }
                    }
                    if !record.notes.isEmpty { Section("Notes") { Text(record.notes).textSelection(.enabled) } }
                    if let attachment = record.attachment {
                        Section("Receipt / attachment") {
                            Button { showReceipt = true } label: { Label(attachment.name, systemImage: "paperclip") }
                        }
                    }
                    Section("History") { LabeledContent("Created", value: record.created.formatted()); LabeledContent("Updated", value: record.modified.formatted()) }
                    Section {
                        Button { showExport = true } label: { Label("Export record as PDF", systemImage: "square.and.arrow.up") }
                        Button("Delete record", role: .destructive) { confirmDelete = true }
                    }
                }.navigationTitle(record.kind.singular).navigationBarTitleDisplayMode(.inline)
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
            Form {
                Section(record.kind.singular) {
                    TextField(record.kind == .child ? "Child's name" : "Title", text: $record.title)
                    if record.kind != .child && !store.children.isEmpty {
                        Picker("Child", selection: $record.childID) {
                            Text("All children").tag(Optional<UUID>.none)
                            ForEach(store.children) { child in Text(child.title).tag(Optional(child.id)) }
                        }
                    }
                    if record.kind == .child { DatePicker("Date of birth", selection: $record.start, in: ...Date(), displayedComponents: .date) }
                    else if record.kind.scheduled {
                        DatePicker("Starts", selection: $record.start)
                        DatePicker("Ends", selection: $record.end, in: record.start...)
                        Picker("Repeat", selection: $record.recurrence) { ForEach(RepeatRule.allCases) { rule in Text(rule.rawValue).tag(rule) } }
                        Picker("Reminder", selection: $record.reminder) { ForEach([-1, 0, 15, 60, 1440], id: \.self) { minutes in Text(reminderLabel(minutes)).tag(minutes) } }
                        TextField("Location", text: $record.location)
                    } else if record.kind == .expense || record.kind == .communication {
                        DatePicker("Date", selection: $record.start, displayedComponents: record.kind == .expense ? .date : [.date,.hourAndMinute])
                    }
                    if record.kind.hasStatus { Picker("Status", selection: $record.status) { ForEach(record.kind.statuses, id: \.self) { Text($0).tag($0) } } }
                    if record.kind == .expense {
                        TextField("Amount (£)", text: $amount).keyboardType(.decimalPad)
                    }
                    if record.kind == .handover || record.kind == .communication || record.kind == .child {
                        TextField(record.kind == .child ? "School / emergency contact" : "Contact / other parent", text: $record.contact)
                    }
                }
                Section("Notes") { TextEditor(text: $record.notes).frame(minHeight: 130) }
                if record.kind == .expense || record.kind == .communication {
                    Section("Receipt / attachment") {
                        if let attachment = record.attachment {
                            Text(attachment.name).lineLimit(2)
                            Button("Remove attachment", role: .destructive) { record.attachment = nil }
                        }
                        PhotosPicker(selection: $photo, matching: .images) { Label("Choose photo", systemImage: "photo") }
                        Button { importing = true } label: { Label("Choose PDF or image", systemImage: "paperclip") }
                        if loadingReceipt { ProgressView("Loading attachment") }
                        Text("Up to 8 MiB per attachment. Stored inside the encrypted vault.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let error { Section { Text(error).foregroundStyle(.red) } }
            }.navigationTitle(store.records.contains { $0.id == record.id } ? "Edit \(record.kind.singular.lowercased())" : "New \(record.kind.singular.lowercased())").navigationBarTitleDisplayMode(.inline)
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
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Parenting-Together-\(UUID().uuidString).pdf")
        let page = CGRect(x: 0, y: 0, width: 595, height: 842)
        var lines = [record.title, record.kind.singular, "Date: \(record.start.formatted())", "Created: \(record.created.formatted())", "Updated: \(record.modified.formatted())"]
        if let child { lines.append("Child: \(child)") }
        if !record.status.isEmpty { lines.append("Status: \(record.status)") }
        if record.kind == .expense { lines.append("Amount: \(record.money)") }
        if !record.contact.isEmpty { lines.append("Contact: \(record.contact)") }
        if !record.location.isEmpty { lines.append("Location: \(record.location)") }
        if let attachment = record.attachment { lines.append("Attachment: \(attachment.name) (not included)") }
        lines.append("\nNotes:\n\(record.notes)")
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
        List {
            Section("Privacy") {
                Label("Face ID / device passcode required", systemImage: "faceid")
                Label("AES-256-GCM encrypted local vault", systemImage: "lock.shield")
                Button { store.lock() } label: { Label("Lock now", systemImage: "lock") }
                Text("Data stays on this device. The key is protected by the device passcode and is not synced or backed up. Deleting the app or removing the device passcode may make records unrecoverable.").font(.footnote).foregroundStyle(.secondary)
            }
            Section("Notifications") {
                LabeledContent("Local reminders", value: store.notificationStatus)
                Button { Task { await store.requestNotifications() } } label: { Label("Enable reminders", systemImage: "bell.badge") }
                if store.notificationStatus == "Off in Settings" {
                    Button("Open notification settings") { if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) } }
                }
                Text("Calendar and handover reminders are scheduled locally for the next 60 days, up to 60 at a time. Reopen the app to renew future reminders. Notifications do not show family details.").font(.footnote).foregroundStyle(.secondary)
            }
            Section("Appearance") {
                Picker("Theme", selection: $appearance) { ForEach(["System","Light","Dark"], id: \.self) { Text($0).tag($0) } }
            }
            Section("Activity") {
                NavigationLink("Local change history") { AuditPage() }
            }
            Section("About") {
                LabeledContent("Storage", value: "This iPhone / iPad")
                LabeledContent("Sync", value: "Not connected")
                LabeledContent("Version", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.1")
                Text("Native local edition. No website, login server or internet connection is required. Co-parent sharing and remote push notifications are not available in this build.").font(.footnote).foregroundStyle(.secondary)
            }
        }.navigationTitle("Settings")
    }
}

@MainActor
struct AuditPage: View {
    @EnvironmentObject var store: FamilyStore
    var body: some View {
        List {
            Section { Text("A private local history, not independently verified evidence of authorship.").font(.footnote).foregroundStyle(.secondary) }
            ForEach(Array((store.vault?.audit ?? []).reversed())) { item in
                VStack(alignment: .leading, spacing: 5) {
                    Text("\(item.action) \(item.kind.lowercased())").font(.headline)
                    Text(item.title).font(.subheadline)
                    Text(item.when.formatted()).font(.caption).foregroundStyle(.secondary)
                }
            }
        }.navigationTitle("Change history")
    }
}
