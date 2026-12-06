// SPDX-License-Identifier: GPL-2.0-or-later
//! The one fixed-identity Windows service's lifecycle, not remote UAC readiness.
//!
//! Read-only status is callable by presentation. Mutations require a real
//! elevated Windows token and validated protected installation; no caller can
//! supply a service name, executable, account, credential or freeform command line.
//! Running means completed local service bootstrap, not remote readiness. Raw
//! SCM Running without readiness controls projects as product StartPending.
//! The service owns a bounded native pairing-helper rendezvous; GUI initiation
//! and full ceremony/enrollment authority remain separate. Windows prompt, phone pairing,
//! credential entry and encrypted transport activation remain unimplemented.

#![deny(unsafe_code)]

#[cfg(test)]
#[path = "../android_signer_config.rs"]
mod android_signer_config;

/// Fixed public invitation transport in a separate unelevated child only.
pub fn run_usb_bootstrap() -> Result<(), ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        ffi::usb_bootstrap::run().map_err(|_| ServiceError::PairingHandoffUnavailable)
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

mod build_policy {
    include!(concat!(env!("OUT_DIR"), "/android_signers.rs"));
}
mod contract;
mod diagnostic;
mod external_access;
#[cfg(any(windows, test))]
mod journal_recovery;
#[cfg(all(
    windows,
    target_pointer_width = "64",
    feature = "lab-client-diagnostics"
))]
mod lab_client_notes;
#[cfg(all(
    windows,
    target_pointer_width = "64",
    feature = "lab-client-diagnostics"
))]
mod lab_pairing_offer;
#[cfg(any(windows, test))]
mod public_diagnostics;
#[cfg(all(
    windows,
    target_pointer_width = "64",
    feature = "lab-client-diagnostics"
))]
pub use lab_pairing_offer::run as lab_probe_pairing_offer;
pub mod management_protocol;
/// Disposable lab builds only: the SCM exit code drops HRESULTs, so the lab
/// keeps the failure text next to the activity journal for the evidence upload.
#[cfg(all(windows, feature = "lab-software-identity"))]
mod lab {
    /// Appends one fixed-token note (no payloads) to the lab failure file.
    pub(crate) fn record_note(note: &str) {
        let Some(root) = std::env::var_os("ProgramData") else {
            return;
        };
        let path = std::path::Path::new(&root)
            .join(crate::INSTALLATION_FOLDER)
            .join("lab-failure.txt");
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
        {
            use std::io::Write as _;
            let _ = writeln!(file, "{note}");
        }
    }

    pub(crate) fn record_failure(failure: &crate::ServiceError) {
        let Some(root) = std::env::var_os("ProgramData") else {
            return;
        };
        let path = std::path::Path::new(&root)
            .join(crate::INSTALLATION_FOLDER)
            .join("lab-failure.txt");
        let mut text = format!("{failure}\n{failure:?}\n");
        if let Some(descriptor) = windows_identity::lab::take_descriptor() {
            text.push_str("last-key-descriptor-hex: ");
            for byte in descriptor {
                text.push_str(&format!("{byte:02x}"));
            }
            text.push('\n');
        }
        let _ = std::fs::write(path, text);
    }
}
#[cfg(any(all(windows, target_pointer_width = "64"), test))]
mod pairing_handoff;
#[cfg(any(windows, test))]
pub mod peer_runtime;
mod probe_supervisor;
#[cfg(windows)]
mod repair;
// Parsed only by the Windows repair verb; its tests run everywhere.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
mod repair_manifest;
#[cfg(any(windows, test))]
pub mod tls_signer;
mod trust_registry;
#[cfg(any(all(windows, target_pointer_width = "64"), test))]
mod usb_bootstrap_frame;
mod watch_session;
pub use diagnostic::{
    MAX_PROBE_DIAGNOSTIC_BYTES, PROBE_CONTROL_CODE, PROBE_DIAGNOSTIC_FILES, ProbeRequestAccepted,
};
pub use probe_supervisor::{
    ApplyOutcome, GoneReason, LaunchPrivilege, ProbeReport, ProbeSupervisorError, PromptAction,
    ReportOutcome, ServiceProbeSupervisor, SupervisorStage, TargetIdentity, WatchEvent,
    WatchSession,
};
pub use trust_registry::{
    CommittedRegistryChange, RegisteredDeviceKeys, RegistryError, ServiceRegistry,
};
#[cfg(any(windows, test))]
mod policy;

#[cfg(windows)]
#[allow(unsafe_code)]
mod entry;
#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod runtime;
#[cfg(any(windows, test))]
mod startup_phase;

pub use contract::{
    Command, ControlOutcome, InstallationState, ParkedPromptHandling, PendingElevationId,
    RendererInvocation, RuntimeCapabilities, ServiceControlIntent, ServiceError, ServiceOperation,
    ServiceSnapshot, ServiceState, SetupFailure,
};

// Opaque native integration resources, not UI/CLI/network commands. Server
// creation proves its fixed SCM context; clients independently authenticate
// that server and their own fixed installed role. No raw handle, path or caller
// authority claim is accepted. A peer observation alone cannot enroll a phone.
#[cfg(all(windows, target_pointer_width = "64"))]
pub use ffi::{
    PairingClient, PairingClientError, PairingClientProgress, PairingClientStage,
    PairingHelperLaunch, PairingLaunchError, PairingLaunchProgress, PairingPeer, PairingPeerError,
    PairingPeerRole, PairingPeerStage, PairingPipe, PairingPipeProgress, PairingServerEndpoint,
    PairingServerEndpoints,
};

pub const SERVICE_NAME: &str = "UacRemoteController";
/// The packaged background relay's fixed TCP port on this PC.
pub use relay_service::EMBEDDED_RELAY_PORT;

/// Open only the fixed, protected public diagnostic folder; no path argument.
pub fn open_diagnostics_folder() -> Result<(), ServiceError> {
    #[cfg(windows)]
    {
        // A dedicated thread owns its STA apartment; a reused Tauri worker may
        // already have incompatible COM state. No handles cross this seam.
        std::thread::Builder::new()
            .name("diagnostic-folder".into())
            .spawn(ffi::public_diagnostics::open_folder)
            .map_err(|_| ServiceError::OutputUnavailable)?
            .join()
            .map_err(|_| ServiceError::OutputUnavailable)?
    }
    #[cfg(not(windows))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}
#[cfg(windows)]
pub use ffi::{LanguageError, get_language_settings, set_language_preference};
#[cfg(windows)]
pub use ffi::{
    TaskbarOffer, TaskbarStatus, begin_taskbar_offer, begin_taskbar_pin,
    initialize_desktop_shell_identity, shutdown_desktop_shell,
};
pub use presentation_i18n::LanguageSettings;
pub const SERVICE_DISPLAY_NAME: &str = "휴대폰 승인";
pub const INSTALLATION_FOLDER: &str = "휴대폰 승인";
pub const SERVICE_EXECUTABLE: &str = "uac-service.exe";
pub const REPAIR_FOLDER: &str = "repair";
pub const REPAIR_MANIFEST: &str = "repair-manifest.json";
pub const ANDROID_SIGNER_SHA256: &[[u8; 32]] = build_policy::ANDROID_SIGNER_SHA256;

/// Successful repair result; names are fixed packaged executable leaves.
#[derive(Debug, Eq, PartialEq)]
pub struct RepairOutcome {
    restored: Vec<&'static str>,
}

impl RepairOutcome {
    #[cfg(windows)]
    fn new(restored: Vec<&'static str>) -> Self {
        Self { restored }
    }

    /// Returns repaired fixed leaf names in manifest order.
    pub fn restored(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.restored.iter().copied()
    }
}

/// Repairs the two fixed executables from the version-bound protected copy.
pub fn repair() -> Result<RepairOutcome, ServiceError> {
    #[cfg(windows)]
    {
        repair::run()
    }
    #[cfg(not(windows))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

#[cfg(any(windows, test))]
pub(crate) fn android_signer_digest_strings() -> Vec<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    ANDROID_SIGNER_SHA256
        .iter()
        .map(|digest| {
            let mut value = String::with_capacity(64);
            for byte in digest {
                value.push(char::from(HEX[usize::from(byte >> 4)]));
                value.push(char::from(HEX[usize::from(byte & 15)]));
            }
            value
        })
        .collect()
}

/// One fixed helper invocation. Zero means only authenticated terminal close
/// and local I/O drain, never a grant, enrollment or remote readiness result.
pub fn run_pair_helper(id: PendingElevationId) -> Result<(), ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        ffi::pairing_diagnostics::milestone(ffi::pairing_diagnostics::Point::HelperEnter);
        ffi::run_pair_helper(id).map_err(|error| {
            ffi::pairing_diagnostics::launch_failure(
                ffi::pairing_diagnostics::Point::HelperFailure,
                error,
            );
            error.service_error()
        })
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        let _ = id;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Fixed service-owned, authenticated nonvisual object inspector child.
pub fn run_pair_inspector() -> Result<(), ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        ffi::run_pair_inspector()
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Fixed nonvisual renderer bootstrap only; no window, QR, grant or enrollment.
pub fn run_pair_renderer(invocation: RendererInvocation) -> Result<(), ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        ffi::pairing_diagnostics::milestone(ffi::pairing_diagnostics::Point::RendererEnter);
        ffi::run_pair_renderer(invocation).map_err(|error| {
            ffi::pairing_diagnostics::launch_failure(
                ffi::pairing_diagnostics::Point::RendererFailure,
                error,
            );
            error.service_error()
        })
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        let _ = invocation;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Query this service only, without requesting elevation or changing Windows.
/// `NotInstalled` is returned only for ERROR_SERVICE_DOES_NOT_EXIST.
pub fn query_status() -> Result<ServiceSnapshot, ServiceError> {
    #[cfg(windows)]
    {
        native::query_status()
    }
    #[cfg(not(windows))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Read-only snapshot for the installed medium-integrity GUI over the verified
/// management pipe: public registry metadata only, never a mutation.
pub fn management_query() -> Result<management_protocol::ManagementResponse, ServiceError> {
    management_exchange(management_protocol::ManagementRequest::Query)
}

/// Optional read-only extension. Unsupported legacy services can refuse this
/// without invalidating the caller's independently acquired ordinary snapshot.
pub fn management_direct_query() -> Result<management_protocol::ManagementResponse, ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        // The one-shot management listener rearms after the preceding normal
        // snapshot (250ms). This optional read has one connect attempt, not a
        // retry around any rejected identity/ACL or uncertain cleanup.
        std::thread::sleep(std::time::Duration::from_millis(350));
        management_exchange_with_timeout(
            management_protocol::ManagementRequest::QueryDirect,
            std::time::Duration::from_secs(1),
        )
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Optional read-only extension for the external-access tab. Like the direct
/// read, an older service refuses it without invalidating the other reads.
pub fn management_external_query() -> Result<management_protocol::ManagementResponse, ServiceError>
{
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        // Same one-shot listener rearm spacing and single attempt as QueryDirect.
        std::thread::sleep(std::time::Duration::from_millis(350));
        management_exchange_with_timeout(
            management_protocol::ManagementRequest::QueryExternal,
            std::time::Duration::from_secs(1),
        )
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Optional read-only listener diagnostic, with its own short deadline.
pub fn management_listener_query() -> Result<management_protocol::ManagementResponse, ServiceError>
{
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        std::thread::sleep(std::time::Duration::from_millis(350));
        management_exchange_with_timeout(
            management_protocol::ManagementRequest::QueryListener,
            std::time::Duration::from_secs(1),
        )
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Optional read-only watcher health, with its own short deadline.
pub fn management_watcher_query() -> Result<management_protocol::ManagementResponse, ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        std::thread::sleep(std::time::Duration::from_millis(350));
        management_exchange_with_timeout(
            management_protocol::ManagementRequest::QueryWatcher,
            std::time::Duration::from_secs(1),
        )
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Optional read-only parked-prompt handling setting. Like `QueryExternal`, an
/// older or stopped service refuses it without inventing a current value.
pub fn management_parked_prompts_query()
-> Result<management_protocol::ManagementResponse, ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        std::thread::sleep(std::time::Duration::from_millis(350));
        management_exchange_with_timeout(
            management_protocol::ManagementRequest::QueryParkedPrompts,
            std::time::Duration::from_secs(1),
        )
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Elevated CLI verbs only (`remove`, `relay`, `external`, `parked`); the service refuses other clients.
#[cfg(windows)]
pub(crate) fn management_mutation(
    request: management_protocol::ManagementRequest,
) -> Result<(), ServiceError> {
    match management_exchange(request)? {
        management_protocol::ManagementResponse::Done => Ok(()),
        management_protocol::ManagementResponse::Refused(_) => Err(ServiceError::ManagementRefused),
        management_protocol::ManagementResponse::Snapshot { .. }
        | management_protocol::ManagementResponse::DirectStatus { .. }
        | management_protocol::ManagementResponse::ExternalStatus { .. }
        | management_protocol::ManagementResponse::ListenerStatus { .. }
        | management_protocol::ManagementResponse::WatcherStatus { .. }
        | management_protocol::ManagementResponse::ParkedPromptStatus { .. } => {
            Err(ServiceError::UnexpectedState)
        }
    }
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn management_client_error_at(_stage: &'static str, _error: PairingClientError) -> ServiceError {
    // CI-only fixed categories/stages. Never emit peer metadata, request bytes,
    // command arguments, keys or arbitrary OS text into diagnostics.
    #[cfg(feature = "lab-software-identity")]
    lab::record_note(&format!("management client {_stage}: {_error}"));
    #[cfg(feature = "lab-client-diagnostics")]
    {
        use lab_client_notes::Stage;
        let point = match _stage {
            "connect" => Some(Stage::ExchangeConnect),
            "begin_write" => Some(Stage::ExchangeBeginWrite),
            "poll_write" => Some(Stage::ExchangePollWrite),
            "begin_read" => Some(Stage::ExchangeBeginRead),
            "poll_read" => Some(Stage::ExchangePollRead),
            "cleanup" => Some(Stage::ExchangeCleanup),
            _ => None,
        };
        if let Some(point) = point {
            lab_client_notes::client::<()>(point, &Err(_error), false);
        }
    }
    ServiceError::ManagementRefused
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn management_exchange(
    request: management_protocol::ManagementRequest,
) -> Result<management_protocol::ManagementResponse, ServiceError> {
    management_exchange_with_timeout(request, std::time::Duration::from_secs(30))
}

/// The service's management listener takes one connection, and only after
/// that connection closes and the service loop drains it does a new pipe
/// instance exist (`peer_runtime::management`). A client gets exactly one
/// connect attempt, so an exchange that starts too soon after the previous one
/// finds no instance, and the app then shows the device list as unavailable.
/// That happened to the snapshot read right after the parked-prompt read and
/// right after the elevated helper's change (1.16.1 on the owner's PC). Each
/// exchange from this process therefore starts this long after the last one
/// it knows of, which is also the margin the optional queries already sleep.
#[cfg(any(all(windows, target_pointer_width = "64"), test))]
const MANAGEMENT_REARM_GAP: std::time::Duration = std::time::Duration::from_millis(350);

#[cfg(windows)]
static LAST_MANAGEMENT_EXCHANGE: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);

/// How long to wait before the next exchange, given when the last one ended.
#[cfg(any(all(windows, target_pointer_width = "64"), test))]
fn management_rearm_wait(
    last: Option<std::time::Instant>,
    now: std::time::Instant,
) -> std::time::Duration {
    last.map_or(std::time::Duration::ZERO, |last| {
        (last + MANAGEMENT_REARM_GAP).saturating_duration_since(now)
    })
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn wait_for_management_rearm() {
    let last = *LAST_MANAGEMENT_EXCHANGE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let wait = management_rearm_wait(last, std::time::Instant::now());
    if !wait.is_zero() {
        std::thread::sleep(wait);
    }
}

/// Records that a management connection from this process, or from the
/// elevated helper it waited for, has just ended.
#[cfg(windows)]
fn note_management_exchange_ended() {
    *LAST_MANAGEMENT_EXCHANGE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::time::Instant::now());
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn management_exchange_with_timeout(
    request: management_protocol::ManagementRequest,
    timeout: std::time::Duration,
) -> Result<management_protocol::ManagementResponse, ServiceError> {
    use std::time::{Duration, Instant};

    const POLL_DELAY: Duration = Duration::from_millis(10);
    #[cfg(feature = "lab-client-diagnostics")]
    let _diagnostic_scope = lab_client_notes::begin();
    let wire = management_protocol::encode_request(&request)
        .map_err(|_| ServiceError::InvalidArguments)?;
    wait_for_management_rearm();
    let start = Instant::now();
    let deadline = start + timeout;
    let connected = PairingClient::connect_management(start, deadline);
    if connected.is_err() {
        note_management_exchange_ended();
    }
    let mut client = connected.map_err(|error| management_client_error_at("connect", error))?;
    let exchange = (|| {
        client
            .begin_write(&wire)
            .map_err(|error| management_client_error_at("begin_write", error))?;
        #[cfg(feature = "lab-client-diagnostics")]
        lab_client_notes::success(lab_client_notes::Stage::ExchangeBeginWrite);
        loop {
            match client
                .poll()
                .map_err(|error| management_client_error_at("poll_write", error))?
            {
                PairingClientProgress::Pending => std::thread::sleep(POLL_DELAY),
                PairingClientProgress::Written => break,
                _ => return Err(ServiceError::ManagementRefused),
            }
        }
        client
            .begin_read()
            .map_err(|error| management_client_error_at("begin_read", error))?;
        #[cfg(feature = "lab-client-diagnostics")]
        lab_client_notes::success(lab_client_notes::Stage::ExchangeBeginRead);
        loop {
            match client
                .poll()
                .map_err(|error| management_client_error_at("poll_read", error))?
            {
                PairingClientProgress::Pending => std::thread::sleep(POLL_DELAY),
                PairingClientProgress::Read(bytes) => {
                    let response = management_protocol::decode_response(&bytes);
                    #[cfg(feature = "lab-client-diagnostics")]
                    lab_client_notes::client(
                        lab_client_notes::Stage::ExchangeDecode,
                        &response
                            .as_ref()
                            .map(|_| ())
                            .map_err(|_| PairingClientError::InvalidMessage),
                        true,
                    );
                    return response.map_err(|_| ServiceError::ManagementRefused);
                }
                _ => return Err(ServiceError::ManagementRefused),
            }
        }
    })();

    client.cancel();
    let cleanup = loop {
        match client.drain() {
            Ok(true) => break Ok(()),
            Ok(false) => std::thread::sleep(POLL_DELAY),
            Err(error) => break Err(management_client_error_at("cleanup", error)),
        }
    };
    note_management_exchange_ended();
    #[cfg(feature = "lab-client-diagnostics")]
    if cleanup.is_ok() {
        lab_client_notes::success(lab_client_notes::Stage::ExchangeCleanup);
    }
    match (exchange, cleanup) {
        (Ok(response), Ok(())) => Ok(response),
        (Err(error), Ok(())) => Err(error),
        (_, Err(error)) => Err(error),
    }
}

#[cfg(not(all(windows, target_pointer_width = "64")))]
fn management_exchange(
    _request: management_protocol::ManagementRequest,
) -> Result<management_protocol::ManagementResponse, ServiceError> {
    Err(ServiceError::UnsupportedPlatform)
}

pub fn remove_device(device: approval_protocol::DeviceId) -> Result<(), ServiceError> {
    #[cfg(windows)]
    {
        native::remove_device(device)
    }
    #[cfg(not(windows))]
    {
        let _ = device;
        Err(ServiceError::UnsupportedPlatform)
    }
}

pub fn configure_relay(endpoint: std::net::SocketAddr) -> Result<(), ServiceError> {
    #[cfg(windows)]
    {
        native::configure_relay(endpoint)
    }
    #[cfg(not(windows))]
    {
        let _ = endpoint;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Explicit administrator choice of the packaged background relay.
pub fn configure_embedded_relay() -> Result<(), ServiceError> {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        native::configure_relay_mode(None)
    }
    #[cfg(not(all(windows, target_pointer_width = "64")))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Explicit elevated CLI diagnostic only. Accepted means queued, not observed,
/// stored, authenticated, approved or applied. No UI intent exposes this call.
pub fn request_probe_once() -> Result<ProbeRequestAccepted, ServiceError> {
    #[cfg(windows)]
    {
        native::request_probe_once()
    }
    #[cfg(not(windows))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Read-only presentation preflight for the fixed, protected control helper.
/// Absence is not a trust success; a later action always validates again while
/// retaining its own path pins. This function never requests Windows elevation.
pub fn is_control_helper_available() -> Result<bool, ServiceError> {
    #[cfg(windows)]
    {
        match ffi::validate_installation(false) {
            Ok(installation) => {
                native::verify_ui_helper_target(installation.executable())?;
                Ok(true)
            }
            Err(ServiceError::WindowsCall {
                operation: ServiceOperation::OpenProtectedPath,
                code: 2 | 3 | 0x8007_0002 | 0x8007_0003,
            }) => Ok(false),
            Err(error) => Err(error),
        }
    }
    #[cfg(not(windows))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// User-triggered Windows elevation for the fixed installed helper. Run on a
/// background UI task: Windows owns the consent prompt; after consent the helper
/// process wait is bounded. Launch is never equated with operation completion.
/// This function is never invoked automatically by `status` or CLI mutations.
pub fn request_elevated_control_from_ui(
    intent: ServiceControlIntent,
) -> Result<ControlOutcome, ServiceError> {
    #[cfg(windows)]
    {
        // The elevated helper made its own management connection, if any,
        // before it exited; the app's next read waits for the listener too.
        let outcome = ffi::request_elevated_control(intent);
        note_management_exchange_ended();
        outcome
    }
    #[cfg(not(windows))]
    {
        let _ = intent;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Explicit administrator choice of how this PC learns an external address
/// (`external auto|forward <port>|fixed <ip:port>`). Elevated installed helper only.
pub fn configure_external_access(
    access: direct_network::ExternalAccess,
) -> Result<(), ServiceError> {
    #[cfg(windows)]
    {
        native::configure_external_access(access)
    }
    #[cfg(not(windows))]
    {
        let _ = access;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Explicit administrator choice for prompts parked on the taskbar
/// (`parked deny|keep`). Elevated installed helper only.
pub fn configure_parked_prompt_handling(
    handling: ParkedPromptHandling,
) -> Result<(), ServiceError> {
    #[cfg(windows)]
    {
        native::configure_parked_prompt_handling(handling)
    }
    #[cfg(not(windows))]
    {
        let _ = handling;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Explicit elevated registration from the fixed protected installation only.
pub fn install() -> Result<ServiceSnapshot, ServiceError> {
    mutation(Command::Install)
}

pub fn start() -> Result<ServiceSnapshot, ServiceError> {
    mutation(Command::Start)
}

pub fn stop() -> Result<ServiceSnapshot, ServiceError> {
    mutation(Command::Stop)
}

pub fn restart() -> Result<ServiceSnapshot, ServiceError> {
    mutation(Command::Restart)
}

/// Deletes only the validated service registration, never installation files.
pub fn uninstall() -> Result<ServiceSnapshot, ServiceError> {
    mutation(Command::Uninstall)
}

fn mutation(command: Command) -> Result<ServiceSnapshot, ServiceError> {
    #[cfg(windows)]
    {
        native::mutate(command)
    }
    #[cfg(not(windows))]
    {
        let _ = command;
        Err(ServiceError::UnsupportedPlatform)
    }
}

/// Join the real SCM dispatcher. This is not an interactive daemon fallback.
pub fn dispatch_service() -> Result<(), ServiceError> {
    #[cfg(windows)]
    {
        entry::dispatch()
    }
    #[cfg(not(windows))]
    {
        Err(ServiceError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod management_rearm_tests {
    use super::{MANAGEMENT_REARM_GAP, management_rearm_wait};
    use std::time::{Duration, Instant};

    #[test]
    fn the_first_exchange_does_not_wait() {
        assert_eq!(management_rearm_wait(None, Instant::now()), Duration::ZERO);
    }

    #[test]
    fn an_exchange_right_after_another_waits_out_the_rest_of_the_gap() {
        let ended = Instant::now();
        let now = ended + Duration::from_millis(100);
        assert_eq!(
            management_rearm_wait(Some(ended), now),
            MANAGEMENT_REARM_GAP - Duration::from_millis(100)
        );
    }

    #[test]
    fn an_exchange_after_the_gap_does_not_wait() {
        let ended = Instant::now();
        assert_eq!(
            management_rearm_wait(Some(ended), ended + MANAGEMENT_REARM_GAP),
            Duration::ZERO
        );
        assert_eq!(
            management_rearm_wait(Some(ended), ended + Duration::from_secs(5)),
            Duration::ZERO
        );
    }
}
