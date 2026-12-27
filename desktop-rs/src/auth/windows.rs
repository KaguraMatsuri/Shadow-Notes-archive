//! Windows Hello desktop verification. No credential storage or console helpers.
use ::windows::{
    Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    },
    Win32::{
        Foundation::HWND,
        System::WinRT::{
            IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize,
        },
        UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
    },
    core::{HSTRING, Result, factory},
};
use windows_future::IAsyncOperation;

// Keep WinRT initialization and completion on an MTA thread. The caller's GUI
// thread may already use the single-threaded COM apartment.
fn run(operation: fn() -> Result<bool>) -> bool {
    std::thread::Builder::new()
        .spawn(move || {
            // SAFETY: The fresh worker has no apartment. Pair every successful
            // initialization with RoUninitialize after WinRT objects are dropped.
            unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
            let result = operation();
            unsafe { RoUninitialize() };
            result
        })
        .is_ok_and(|worker| matches!(worker.join(), Ok(Ok(true))))
}

fn belongs_to_app(window: HWND) -> bool {
    let mut owner = 0;
    // SAFETY: User32 checks the handle, and the out parameter remains writable.
    let thread = unsafe { GetWindowThreadProcessId(window, Some(&mut owner)) };
    thread != 0 && owner == std::process::id()
}

pub(super) fn available() -> bool {
    run(|| {
        // Older Windows builds may expose the UWP class without the Win32 interface.
        factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        Ok(UserConsentVerifier::CheckAvailabilityAsync()?.join()?
            == UserConsentVerifierAvailability::Available)
    })
}

pub(super) fn verify() -> bool {
    run(|| {
        let verifier = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        let prompt = HSTRING::from(crate::i18n::tr("unlock"));
        // SAFETY: User32 lends the current foreground handle. Only an app-owned
        // window can parent this request. No handle is retained between calls.
        let window = unsafe { GetForegroundWindow() };
        if window.0.is_null() || !belongs_to_app(window) {
            return Ok(false);
        }
        // SAFETY: The parent and prompt live through this call. The operation's
        // interface is the result type specified by IUserConsentVerifierInterop.
        let operation: IAsyncOperation<UserConsentVerificationResult> =
            unsafe { verifier.RequestVerificationForWindowAsync(window, &prompt)? };
        Ok(operation.join()? == UserConsentVerificationResult::Verified && belongs_to_app(window))
    })
}
