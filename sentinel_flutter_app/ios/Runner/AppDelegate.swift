import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
  private var privacyOverlay: UIView?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)

    NotificationCenter.default.addObserver(
      self,
      selector: #selector(screenCaptureDidChange),
      name: UIScreen.capturedDidChangeNotification,
      object: nil
    )

    if UIScreen.main.isCaptured {
      showPrivacyOverlay(message: "SCREEN RECORDING DETECTED\n\nSentinel credentials are protected.")
    }

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func applicationWillResignActive(_ application: UIApplication) {
    // Shield sensitive keys and auth views from iOS app-switcher snapshots.
    showPrivacyOverlay(message: "CICADA SENTINEL")
    super.applicationWillResignActive(application)
  }

  override func applicationDidBecomeActive(_ application: UIApplication) {
    super.applicationDidBecomeActive(application)
    if UIScreen.main.isCaptured {
      showPrivacyOverlay(message: "SCREEN RECORDING DETECTED\n\nSentinel credentials are protected.")
    } else {
      hidePrivacyOverlay()
    }
  }

  @objc private func screenCaptureDidChange() {
    if UIScreen.main.isCaptured {
      showPrivacyOverlay(message: "SCREEN RECORDING DETECTED\n\nSentinel credentials are protected.")
    } else {
      hidePrivacyOverlay()
    }
  }

  private func showPrivacyOverlay(message: String) {
    guard let keyWindow = window else { return }
    if let existing = privacyOverlay {
      if let label = existing.viewWithTag(1001) as? UILabel {
        label.text = message
      }
      keyWindow.bringSubviewToFront(existing)
      return
    }

    let overlay = UIView(frame: keyWindow.bounds)
    overlay.backgroundColor = UIColor.black
    overlay.autoresizingMask = [.flexibleWidth, .flexibleHeight]

    let label = UILabel()
    label.tag = 1001
    label.text = message
    label.textColor = UIColor.white
    label.textAlignment = .center
    label.numberOfLines = 0
    label.font = UIFont.boldSystemFont(ofSize: 16)
    label.translatesAutoresizingMaskIntoConstraints = false

    overlay.addSubview(label)
    NSLayoutConstraint.activate([
      label.centerXAnchor.constraint(equalTo: overlay.centerXAnchor),
      label.centerYAnchor.constraint(equalTo: overlay.centerYAnchor),
      label.leadingAnchor.constraint(equalTo: overlay.leadingAnchor, constant: 32),
      label.trailingAnchor.constraint(equalTo: overlay.trailingAnchor, constant: -32),
    ])

    keyWindow.addSubview(overlay)
    privacyOverlay = overlay
  }

  private func hidePrivacyOverlay() {
    privacyOverlay?.removeFromSuperview()
    privacyOverlay = nil
  }

  deinit {
    NotificationCenter.default.removeObserver(
      self,
      name: UIScreen.capturedDidChangeNotification,
      object: nil
    )
  }
}
