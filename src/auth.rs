//! OS-level user authentication (Touch ID / fingerprint / password) before revealing
//! or copying sensitive sync secrets.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Authenticated,
    Cancelled,
    Unavailable(String),
}

/// Prompts the local device owner to authenticate via biometrics (Touch ID / fingerprint)
/// or their OS account password. Blocks the calling thread until the user completes or
/// dismisses the prompt, so callers should invoke it on a background thread.
pub fn authenticate(reason: &str) -> AuthOutcome {
    platform::authenticate(reason)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::sync::mpsc;

    use block2::RcBlock;
    use objc2::{
        msg_send,
        rc::Retained,
        runtime::{AnyClass, AnyObject, Bool},
    };
    use objc2_foundation::{NSError, NSString};

    use super::AuthOutcome;

    #[link(name = "LocalAuthentication", kind = "framework")]
    unsafe extern "C" {}

    /// `LAPolicyDeviceOwnerAuthentication`: biometrics (Touch ID / Watch) with automatic
    /// fallback to the macOS login password.
    const LA_POLICY_DEVICE_OWNER_AUTHENTICATION: isize = 2;

    /// `LAErrorUserCancel`, `LAErrorSystemCancel`, `LAErrorAppCancel`.
    const LA_ERROR_USER_CANCEL: isize = -2;
    const LA_ERROR_SYSTEM_CANCEL: isize = -4;
    const LA_ERROR_APP_CANCEL: isize = -9;

    pub fn authenticate(reason: &str) -> AuthOutcome {
        let Some(cls) = AnyClass::get(c"LAContext") else {
            return AuthOutcome::Unavailable("LocalAuthentication framework unavailable".into());
        };
        let context: Retained<AnyObject> = unsafe {
            let alloc: *mut AnyObject = msg_send![cls, alloc];
            let init: *mut AnyObject = msg_send![alloc, init];
            match Retained::from_raw(init) {
                Some(ctx) => ctx,
                None => return AuthOutcome::Unavailable("failed to allocate LAContext".into()),
            }
        };

        // Check policy availability first so missing biometrics/password produces a clear error.
        let mut can_err: *mut NSError = std::ptr::null_mut();
        let can_evaluate: Bool = unsafe {
            msg_send![
                &*context,
                canEvaluatePolicy: LA_POLICY_DEVICE_OWNER_AUTHENTICATION,
                error: &mut can_err
            ]
        };
        if !can_evaluate.as_bool() {
            let detail = unsafe { describe_error(can_err) }
                .unwrap_or_else(|| "Device authentication is not available".into());
            unsafe {
                let _: () = msg_send![&*context, invalidate];
            }
            return AuthOutcome::Unavailable(detail);
        }

        let (tx, rx) = mpsc::sync_channel::<AuthOutcome>(1);
        let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
            let outcome = if success.as_bool() {
                AuthOutcome::Authenticated
            } else {
                unsafe { classify_error(error) }
            };
            let _ = tx.send(outcome);
        });

        let ns_reason = NSString::from_str(reason);
        unsafe {
            let _: () = msg_send![
                &*context,
                evaluatePolicy: LA_POLICY_DEVICE_OWNER_AUTHENTICATION,
                localizedReason: &*ns_reason,
                reply: &*reply
            ];
        }

        let outcome = rx
            .recv()
            .unwrap_or_else(|_| AuthOutcome::Unavailable("authentication did not complete".into()));
        unsafe {
            let _: () = msg_send![&*context, invalidate];
        }
        outcome
    }

    unsafe fn describe_error(error: *mut NSError) -> Option<String> {
        let err = unsafe { error.as_ref()? };
        Some(err.localizedDescription().to_string())
    }

    unsafe fn classify_error(error: *mut NSError) -> AuthOutcome {
        let Some(err) = (unsafe { error.as_ref() }) else {
            return AuthOutcome::Unavailable("authentication failed".into());
        };
        let code = err.code();
        if matches!(
            code,
            LA_ERROR_USER_CANCEL | LA_ERROR_SYSTEM_CANCEL | LA_ERROR_APP_CANCEL
        ) {
            return AuthOutcome::Cancelled;
        }
        AuthOutcome::Unavailable(err.localizedDescription().to_string())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::process::Command;

    use super::AuthOutcome;

    pub fn authenticate(_reason: &str) -> AuthOutcome {
        let pid = std::process::id().to_string();
        let output = Command::new("pkcheck")
            .args([
                "--action-id",
                "org.freedesktop.policykit.exec",
                "--process",
                &pid,
                "--allow-user-interaction",
            ])
            .output();
        match output {
            Ok(out) => match out.status.code() {
                Some(0) => AuthOutcome::Authenticated,
                Some(126) | Some(127) => AuthOutcome::Cancelled,
                Some(1) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if stderr.to_ascii_lowercase().contains("dismiss")
                        || stderr.to_ascii_lowercase().contains("cancel")
                    {
                        AuthOutcome::Cancelled
                    } else {
                        AuthOutcome::Unavailable(
                            stderr
                                .trim()
                                .is_empty()
                                .then(|| "Authentication was not granted".to_string())
                                .unwrap_or_else(|| stderr.trim().to_string()),
                        )
                    }
                }
                _ => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    AuthOutcome::Unavailable(if stderr.is_empty() {
                        "PolicyKit authentication failed".into()
                    } else {
                        stderr
                    })
                }
            },
            Err(err) => AuthOutcome::Unavailable(format!(
                "Could not launch PolicyKit authentication (`pkcheck`): {err}"
            )),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    use super::AuthOutcome;

    pub fn authenticate(_reason: &str) -> AuthOutcome {
        AuthOutcome::Unavailable("User authentication is not supported on this platform".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_outcome_variants_are_distinct() {
        assert_ne!(AuthOutcome::Authenticated, AuthOutcome::Cancelled);
        assert_ne!(
            AuthOutcome::Cancelled,
            AuthOutcome::Unavailable("err".into())
        );
    }
}
