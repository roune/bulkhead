//! Host-side [`CredentialProvider`] implementations (`env://`, `file://`,
//! `keychain://`) for `bulkhead-cli` (RFC-006 §3.1).
//!
//! Real credential bytes are immediately wrapped in [`SecretValue`] (zeroizing
//! on drop, redacted in `Debug`/`Display`) and never appear in error messages.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use bulkhead_core::{
    BoxFuture, CredentialError, CredentialProvider, CredentialRequest, ResolvedCredential,
    SecretValue, Zeroizing,
};

use crate::state::expand_home_path;

/// Returns the default set of host-side credential providers (`env://`,
/// `file://`, `keychain://`).
#[must_use]
pub fn default_providers() -> Vec<Arc<dyn CredentialProvider>> {
    vec![
        Arc::new(EnvCredentialProvider),
        Arc::new(FileCredentialProvider),
        Arc::new(KeychainCredentialProvider),
    ]
}

/// Resolves `env://<VAR_NAME>` from the trusted host process environment.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvCredentialProvider;

impl CredentialProvider for EnvCredentialProvider {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn resolve(
        &self,
        req: CredentialRequest,
    ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let Some(var_name) = req.source_uri.strip_prefix("env://") else {
                return Err(CredentialError::UnsupportedScheme(
                    scheme_of(&req.source_uri).to_owned(),
                ));
            };
            if var_name.is_empty() {
                return Err(CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: "empty environment variable name in env:// URI".to_owned(),
                });
            }
            let raw =
                std::env::var(var_name).map_err(|_| CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: format!("host environment variable '{var_name}' is not set"),
                })?;
            if raw.is_empty() {
                return Err(CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: format!("host environment variable '{var_name}' is empty"),
                });
            }
            Ok(ResolvedCredential {
                slot: req.slot,
                secret: SecretValue::new(raw),
                expires_at_ms: None,
            })
        })
    }
}

/// Resolves `file://<path>` from an owner-only, non-symlink host file.
#[derive(Debug, Default, Clone, Copy)]
pub struct FileCredentialProvider;

impl CredentialProvider for FileCredentialProvider {
    fn scheme(&self) -> &'static str {
        "file"
    }

    fn resolve(
        &self,
        req: CredentialRequest,
    ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let Some(raw_path) = req.source_uri.strip_prefix("file://") else {
                return Err(CredentialError::UnsupportedScheme(
                    scheme_of(&req.source_uri).to_owned(),
                ));
            };
            let path = expand_file_uri_path(raw_path).map_err(|detail| {
                CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail,
                }
            })?;
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: format!("cannot stat credential file: {err}"),
                }
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: "credential file must be a regular non-symlink file".to_owned(),
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(CredentialError::ProviderUnavailable {
                        slot: req.slot.to_string(),
                        detail: format!(
                            "credential file permissions {mode:04o} are too broad (expected 0600 or 0400)"
                        ),
                    });
                }
            }
            let content = Zeroizing::new(fs::read_to_string(&path).map_err(|err| {
                CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: format!("failed to read credential file: {err}"),
                }
            })?);
            let trimmed = content.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: "credential file is empty".to_owned(),
                });
            }
            Ok(ResolvedCredential {
                slot: req.slot,
                secret: SecretValue::new(trimmed.to_owned()),
                expires_at_ms: None,
            })
        })
    }
}

/// Resolves `keychain://<service>/<account>` from the macOS Keychain via
/// `/usr/bin/security`; fails closed on unsupported platforms.
#[derive(Debug, Default, Clone, Copy)]
pub struct KeychainCredentialProvider;

impl CredentialProvider for KeychainCredentialProvider {
    fn scheme(&self) -> &'static str {
        "keychain"
    }

    fn resolve(
        &self,
        req: CredentialRequest,
    ) -> BoxFuture<'_, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let Some(rest) = req.source_uri.strip_prefix("keychain://") else {
                return Err(CredentialError::UnsupportedScheme(
                    scheme_of(&req.source_uri).to_owned(),
                ));
            };
            #[cfg(target_os = "macos")]
            {
                let (service, account) = match rest.split_once('/') {
                    Some((svc, acct)) if !svc.is_empty() && !acct.is_empty() => (svc, Some(acct)),
                    None if !rest.is_empty() => (rest, None),
                    _ => {
                        return Err(CredentialError::ProviderUnavailable {
                            slot: req.slot.to_string(),
                            detail: "invalid keychain:// target (expected keychain://<service>[/<account>])".to_owned(),
                        });
                    }
                };
                let mut cmd = tokio::process::Command::new("/usr/bin/security");
                cmd.arg("find-generic-password").arg("-s").arg(service);
                if let Some(acct) = account {
                    cmd.arg("-a").arg(acct);
                }
                cmd.arg("-w");
                let output =
                    cmd.output()
                        .await
                        .map_err(|err| CredentialError::ProviderUnavailable {
                            slot: req.slot.to_string(),
                            detail: format!("failed to invoke macOS security tool: {err}"),
                        })?;
                if !output.status.success() {
                    return Err(CredentialError::ProviderUnavailable {
                        slot: req.slot.to_string(),
                        detail: "keychain lookup returned no matching item".to_owned(),
                    });
                }
                let raw = Zeroizing::new(String::from_utf8(output.stdout).map_err(|_| {
                    CredentialError::ProviderUnavailable {
                        slot: req.slot.to_string(),
                        detail: "keychain item is not valid UTF-8".to_owned(),
                    }
                })?);
                let trimmed = raw.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    return Err(CredentialError::ProviderUnavailable {
                        slot: req.slot.to_string(),
                        detail: "keychain item is empty".to_owned(),
                    });
                }
                Ok(ResolvedCredential {
                    slot: req.slot,
                    secret: SecretValue::new(trimmed.to_owned()),
                    expires_at_ms: None,
                })
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = rest;
                Err(CredentialError::ProviderUnavailable {
                    slot: req.slot.to_string(),
                    detail: "keychain:// provider is only supported on macOS in v0.1".to_owned(),
                })
            }
        })
    }
}

fn scheme_of(uri: &str) -> &str {
    uri.split_once("://").map_or("<missing>", |(s, _)| s)
}

fn expand_file_uri_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("empty file:// path".to_owned());
    }
    expand_home_path(raw)
}
