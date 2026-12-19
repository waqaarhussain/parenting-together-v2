import UIKit
import WebKit

private let siteURL = URL(string: "https://parenting-together-v2.waqaar06.chatgpt.site/")!
private let siteHost = siteURL.host!

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: "Default", sessionRole: session.role)
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var privacyCover: UIView?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = BrowserController()
        self.window = window
        window.makeKeyAndVisible()
    }

    func sceneWillResignActive(_ scene: UIScene) {
        guard let window = window, privacyCover == nil else { return }
        let cover = UIView(frame: window.bounds)
        cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cover.backgroundColor = .systemBackground
        window.addSubview(cover)
        privacyCover = cover
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        privacyCover?.removeFromSuperview()
        privacyCover = nil
    }
}

final class BrowserController: UIViewController, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
    private var webView: WKWebView!
    private let toolbar = UIStackView()
    private let hostLabel = UILabel()
    private let configuration: WKWebViewConfiguration
    private let isPopup: Bool
    private let isExport: Bool
    private var progressObserver: NSKeyValueObservation?
    private let progress = UIProgressView(progressViewStyle: .default)
    private var downloadFiles = [ObjectIdentifier: URL]()

    init(configuration: WKWebViewConfiguration? = nil, isPopup: Bool = false, isExport: Bool = false) {
        let config = configuration ?? WKWebViewConfiguration()
        if configuration == nil {
            config.websiteDataStore = .default()
            config.allowsInlineMediaPlayback = true
            config.preferences.javaScriptCanOpenWindowsAutomatically = true
        }
        self.configuration = config
        self.isPopup = isPopup
        self.isExport = isExport
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("Not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsBackForwardNavigationGestures = !isPopup
        webView.scrollView.contentInsetAdjustmentBehavior = .never

        hostLabel.font = .preferredFont(forTextStyle: .footnote)
        hostLabel.textColor = .secondaryLabel
        hostLabel.textAlignment = .center
        hostLabel.lineBreakMode = .byTruncatingMiddle
        hostLabel.text = isExport ? "Message export" : (isPopup ? "Sign in" : siteHost)
        hostLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let back = UIButton(type: .system)
        back.setTitle(isPopup ? "Close" : "Back", for: .normal)
        back.addTarget(self, action: #selector(backAction), for: .touchUpInside)
        let action = UIButton(type: .system)
        action.setTitle(isExport ? "Print / PDF" : "Reload", for: .normal)
        action.addTarget(self, action: #selector(toolbarAction), for: .touchUpInside)
        toolbar.axis = .horizontal
        toolbar.alignment = .center
        toolbar.spacing = 12
        toolbar.isLayoutMarginsRelativeArrangement = true
        toolbar.layoutMargins = UIEdgeInsets(top: 2, left: 14, bottom: 2, right: 14)
        [back, hostLabel, action].forEach { toolbar.addArrangedSubview($0) }
        let toolbarHeight = toolbar.heightAnchor.constraint(equalToConstant: 44)
        toolbarHeight.priority = .defaultHigh
        toolbarHeight.isActive = true
        toolbar.isHidden = !isPopup

        let stack = UIStackView(arrangedSubviews: [toolbar, progress, webView])
        stack.axis = .vertical
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            stack.topAnchor.constraint(equalTo: safe.topAnchor),
            stack.bottomAnchor.constraint(equalTo: safe.bottomAnchor)
        ])
        progress.isHidden = true
        progressObserver = webView.observe(\.estimatedProgress, options: [.new]) { [weak self] browser, _ in
            DispatchQueue.main.async {
                self?.progress.progress = Float(browser.estimatedProgress)
                self?.progress.isHidden = browser.estimatedProgress >= 1
            }
        }
        if !isPopup { webView.load(URLRequest(url: siteURL)) }
    }

    @objc private func backAction() {
        if isPopup { dismiss(animated: true) }
        else if webView.canGoBack { webView.goBack() }
        else { webView.load(URLRequest(url: siteURL)) }
    }

    @objc private func toolbarAction() {
        if isExport { printPage() }
        else { webView.reload() }
    }

    private func printPage() {
        let controller = UIPrintInteractionController.shared
        let info = UIPrintInfo(dictionary: nil)
        info.jobName = "Parenting Together messages"
        controller.printInfo = info
        controller.printFormatter = webView.viewPrintFormatter()
        if traitCollection.userInterfaceIdiom == .pad {
            controller.present(from: toolbar.bounds, in: toolbar, animated: true, completionHandler: nil)
        } else {
            controller.present(animated: true, completionHandler: nil)
        }
    }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        if !isExport || (webView.url?.host != nil && webView.url?.host != siteHost) {
            let host = webView.url?.host
            toolbar.isHidden = !isPopup && host == siteHost
            hostLabel.text = host ?? "Parenting Together"
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else { decisionHandler(.cancel); return }
        let scheme = url.scheme?.lowercased()
        if navigationAction.shouldPerformDownload && (scheme == "https" || scheme == "blob") {
            decisionHandler(.download)
        } else if scheme == "https" || scheme == "about" || scheme == "blob" {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
            if navigationAction.navigationType == .linkActivated,
               let scheme = scheme, ["mailto", "tel"].contains(scheme) {
                UIApplication.shared.open(url)
            }
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        decisionHandler(navigationResponse.canShowMIMEType ? .allow : .download)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        let blank = navigationAction.request.url == nil || navigationAction.request.url?.absoluteString == "about:blank"
        let export = blank && webView.url?.host == siteHost
        let popup = BrowserController(configuration: configuration, isPopup: true, isExport: export)
        popup.modalPresentationStyle = .fullScreen
        popup.loadViewIfNeeded()
        present(popup, animated: true)
        return popup.webView
    }

    func webViewDidClose(_ webView: WKWebView) {
        if isPopup { dismiss(animated: true) }
    }

    func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin,
                 initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType,
                 decisionHandler: @escaping (WKPermissionDecision) -> Void) {
        decisionHandler(origin.host == siteHost && origin.protocol == "https" && type == .camera ? .prompt : .deny)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse,
                  suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let name = URL(fileURLWithPath: suggestedFilename).lastPathComponent
            let file = folder.appendingPathComponent(name.isEmpty || name == "." || name == ".." ? "download" : name)
            downloadFiles[ObjectIdentifier(download)] = file
            completionHandler(file)
        } catch { completionHandler(nil) }
    }

    func downloadDidFinish(_ download: WKDownload) {
        guard let file = downloadFiles.removeValue(forKey: ObjectIdentifier(download)) else { return }
        let share = UIActivityViewController(activityItems: [file], applicationActivities: nil)
        share.popoverPresentationController?.sourceView = view
        share.popoverPresentationController?.sourceRect = CGRect(x: view.bounds.midX, y: view.bounds.midY, width: 1, height: 1)
        share.completionWithItemsHandler = { _, _, _, _ in
            try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
        }
        present(share, animated: true)
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        if let file = downloadFiles.removeValue(forKey: ObjectIdentifier(download)) {
            try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
        }
        showError("Download failed", message: error.localizedDescription, retry: false)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled { return }
        showError("Could not open Parenting Together", message: error.localizedDescription, retry: true)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled { return }
        showError("Connection interrupted", message: error.localizedDescription, retry: true)
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        webView.reload()
    }

    private func showError(_ title: String, message: String, retry: Bool) {
        guard presentedViewController == nil else { return }
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        if retry {
            alert.addAction(UIAlertAction(title: "Retry", style: .default) { [weak self] _ in
                guard let self = self else { return }
                if self.webView.url != nil { self.webView.reload() }
                else { self.webView.load(URLRequest(url: siteURL)) }
            })
            alert.addAction(UIAlertAction(title: "Open in Safari", style: .default) { _ in
                UIApplication.shared.open(siteURL)
            })
        }
        alert.addAction(UIAlertAction(title: "Close", style: .cancel))
        present(alert, animated: true)
    }
}
