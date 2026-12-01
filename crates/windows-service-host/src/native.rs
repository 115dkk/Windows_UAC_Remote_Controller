// SPDX-License-Identifier: GPL-2.0-or-later
//! Safe SCM orchestration. FFI and protected-path proofs stay in private modules.
#![forbid(unsafe_code)]

use std::{
    ffi::{OsStr, OsString},
    path::Path,
    thread,
    time::{Duration, Instant},
};
use windows::Win32::Foundation::{
    ERROR_BUSY, ERROR_NO_MORE_FILES, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
};
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceConfig,
        ServiceControlAccept, ServiceErrorControl, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceSidType, ServiceStartType,
        ServiceState as NativeState, ServiceStatus, ServiceType, UserEventCode,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::{
    Command, SERVICE_DISPLAY_NAME, SERVICE_NAME, ServiceError, ServiceOperation, ServiceSnapshot,
    ServiceState,
    contract::{POLL_INTERVAL, incomplete, remaining_budget},
    ffi, policy,
};

pub(crate) fn scm_error(
    operation: ServiceOperation,
    error: windows_service::Error,
) -> ServiceError {
    match error {
        windows_service::Error::Winapi(error) => match error.raw_os_error() {
            Some(code) => ServiceError::WindowsCall {
                operation,
                code: code as u32,
            },
            None => ServiceError::UnsupportedResult(operation),
        },
        _ => ServiceError::UnsupportedResult(operation),
    }
}

fn is_code(error: &windows_service::Error, expected: u32) -> bool {
    matches!(error, windows_service::Error::Winapi(error)
        if error.raw_os_error().is_some_and(|value| value as u32 == expected))
}

fn manager(create: bool) -> Result<ServiceManager, ServiceError> {
    let access = if create {
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE
    } else {
        ServiceManagerAccess::CONNECT
    };
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| scm_error(ServiceOperation::OpenManager, e))
}

fn open(manager: &ServiceManager, access: ServiceAccess) -> Result<Option<Service>, ServiceError> {
    match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => Ok(Some(service)),
        Err(error) if is_code(&error, ERROR_SERVICE_DOES_NOT_EXIST.0) => Ok(None),
        Err(error) => Err(scm_error(ServiceOperation::OpenService, error)),
    }
}

fn status(service: &Service) -> Result<ServiceStatus, ServiceError> {
    service
        .query_status()
        .map_err(|e| scm_error(ServiceOperation::QueryStatus, e))
}

fn snapshot(status: ServiceStatus) -> ServiceSnapshot {
    let raw_running = status.current_state == NativeState::Running;
    let initialized = initialization_complete(&status);
    let state = match status.current_state {
        NativeState::Stopped => ServiceState::Stopped,
        NativeState::StartPending => ServiceState::StartPending,
        NativeState::StopPending => ServiceState::StopPending,
        NativeState::Running if !initialized => ServiceState::StartPending,
        NativeState::Running => ServiceState::Running,
        NativeState::ContinuePending => ServiceState::ContinuePending,
        NativeState::PausePending => ServiceState::PausePending,
        NativeState::Paused => ServiceState::Paused,
    };
    let mut snapshot = ServiceSnapshot::installed(state, status.process_id);
    // Product lifecycle is pending while raw SCM Running accepts no readiness
    // controls. A nonzero PID is valid here ONLY because the raw state is Running;
    // do not widen the shared constructor's filter for raw StartPending/Stopped.
    if raw_running && !initialized {
        snapshot.process_id = status.process_id.filter(|pid| *pid != 0);
    }
    snapshot
}

fn initialization_complete(status: &ServiceStatus) -> bool {
    status.current_state == NativeState::Running
        && status
            .controls_accepted
            .contains(ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN)
}

/// Closed diagnostic reason naming which fixed registration term disagreed.
/// It carries no path, account, display name, SID or descriptor content, is
/// never an authorization input, and never changes the refusal it accompanies.
/// Callers that do not diagnose keep passing the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RegistrationRejection {
    #[default]
    None,
    Open,
    NotInstalled,
    ConfigQuery,
    BinaryEncoding,
    BinaryPath,
    ServiceType,
    Account,
    DisplayName,
    Dependencies,
    LoadOrderGroup,
    ErrorControl,
    StartType,
    Security,
    SidTypeQuery,
    SidType,
}

fn verify_config(
    service: &Service,
    executable: &Path,
    allow_disabled: bool,
) -> Result<ServiceConfig, ServiceError> {
    verify_config_reported(
        service,
        executable,
        allow_disabled,
        &mut RegistrationRejection::None,
    )
}

/// Same admission as before: every term below must hold, and any single
/// disagreement is the one existing `ConfigurationConflict`. The terms are
/// evaluated one at a time only so that a refusal can name itself.
fn verify_config_reported(
    service: &Service,
    executable: &Path,
    allow_disabled: bool,
    reason: &mut RegistrationRejection,
) -> Result<ServiceConfig, ServiceError> {
    let config = service.query_config().map_err(|e| {
        *reason = RegistrationRejection::ConfigQuery;
        scm_error(ServiceOperation::QueryConfiguration, e)
    })?;
    let refuse = |reason: &mut RegistrationRejection, value| {
        *reason = value;
        ServiceError::ConfigurationConflict
    };
    let binary = config
        .executable_path
        .to_str()
        .ok_or_else(|| refuse(reason, RegistrationRejection::BinaryEncoding))?;
    let expected = executable.to_str().ok_or_else(|| {
        *reason = RegistrationRejection::BinaryPath;
        ServiceError::UnsafePath
    })?;
    if !policy::command_matches(binary, expected) {
        return Err(refuse(reason, RegistrationRejection::BinaryPath));
    }
    if config.service_type != ServiceType::OWN_PROCESS {
        return Err(refuse(reason, RegistrationRejection::ServiceType));
    }
    if config.account_name.as_deref() != Some(OsStr::new("LocalSystem")) {
        return Err(refuse(reason, RegistrationRejection::Account));
    }
    if config.display_name != OsStr::new(SERVICE_DISPLAY_NAME) {
        return Err(refuse(reason, RegistrationRejection::DisplayName));
    }
    if !config.dependencies.is_empty() {
        return Err(refuse(reason, RegistrationRejection::Dependencies));
    }
    if config.load_order_group.is_some() {
        return Err(refuse(reason, RegistrationRejection::LoadOrderGroup));
    }
    if config.error_control != ServiceErrorControl::Normal {
        return Err(refuse(reason, RegistrationRejection::ErrorControl));
    }
    if !(config.start_type == ServiceStartType::AutoStart
        || (allow_disabled && config.start_type == ServiceStartType::Disabled))
    {
        return Err(refuse(reason, RegistrationRejection::StartType));
    }
    Ok(config)
}

pub(crate) fn verify_ui_helper_target(executable: &Path) -> Result<(), ServiceError> {
    if let Some(service) = open(&manager(false)?, ServiceAccess::QUERY_CONFIG)? {
        verify_config(&service, executable, true)?;
    }
    Ok(())
}

/// A dormant supervisor must be this exact running SCM process, not merely an
/// elevated or SYSTEM process. No service configuration is changed here.
#[cfg(target_pointer_width = "64")]
pub(crate) fn running_service_for_probe(executable: &Path) -> Result<Service, ServiceError> {
    let service = registered_service_for_probe(executable)?;
    let observed = status(&service)?;
    if observed.current_state != NativeState::Running
        || observed.process_id != Some(std::process::id())
    {
        return Err(ServiceError::ConfigurationConflict);
    }
    Ok(service)
}

/// Registration proof only, NOT permission to touch a process or open keys.
/// The owning startup path separately awaits SCM's observed Running/self PID;
/// every ordinary probe caller still uses the strict function above.
#[cfg(target_pointer_width = "64")]
pub(crate) fn registered_service_for_probe(executable: &Path) -> Result<Service, ServiceError> {
    registered_service_for_probe_reported(executable, &mut RegistrationRejection::None)
}

/// Identical admission to the function above. The out parameter exists only so
/// that the owning startup path can report which fixed term refused it; no
/// caller may treat it as permission, and it never alters the returned error.
#[cfg(target_pointer_width = "64")]
pub(crate) fn registered_service_for_probe_reported(
    executable: &Path,
    reason: &mut RegistrationRejection,
) -> Result<Service, ServiceError> {
    let service = open(
        &manager(false)?,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::READ_CONTROL,
    )
    .inspect_err(|_| {
        *reason = RegistrationRejection::Open;
    })?
    .ok_or_else(|| {
        *reason = RegistrationRejection::NotInstalled;
        ServiceError::NotInstalled
    })?;
    verify_config_reported(&service, executable, false, reason)?;
    ffi::verify_service_security(&service).inspect_err(|_| {
        *reason = RegistrationRejection::Security;
    })?;
    if service.get_config_service_sid_info().map_err(|error| {
        *reason = RegistrationRejection::SidTypeQuery;
        scm_error(ServiceOperation::QueryConfiguration, error)
    })? != ServiceSidType::Unrestricted
    {
        *reason = RegistrationRejection::SidType;
        return Err(ServiceError::ConfigurationConflict);
    }
    Ok(service)
}

/// A CLIENT retains/query-checks the fixed service, never substitutes its own
/// PID. Medium callers already have these two query rights; no READ_CONTROL or
/// control/mutation right is added. The client separately authenticates its real
/// pipe's SYSTEM owner/DACL and retained server process before protocol I/O.
#[cfg(target_pointer_width = "64")]
pub(crate) fn pairing_service_for_client(
    executable: &Path,
) -> Result<(Service, u32), ServiceError> {
    let service = open(
        &manager(false)?,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?
    .ok_or(ServiceError::NotInstalled)?;
    let pid = pairing_client_service_pid(&service, executable)?;
    Ok((service, pid))
}

#[cfg(target_pointer_width = "64")]
fn pairing_client_service_pid(service: &Service, executable: &Path) -> Result<u32, ServiceError> {
    verify_config(service, executable, false)?;
    if service
        .get_config_service_sid_info()
        .map_err(|error| scm_error(ServiceOperation::QueryConfiguration, error))?
        != ServiceSidType::Unrestricted
    {
        return Err(ServiceError::ConfigurationConflict);
    }
    let observed = status(service)?;
    if !initialization_complete(&observed) {
        return Err(ServiceError::UnexpectedState);
    }
    observed
        .process_id
        .filter(|pid| *pid != 0)
        .ok_or(ServiceError::UnexpectedState)
}

#[cfg(target_pointer_width = "64")]
pub(crate) fn recheck_pairing_service_for_client(
    original: &Service,
    executable: &Path,
    expected_pid: u32,
) -> Result<(), ServiceError> {
    if expected_pid == 0 || pairing_client_service_pid(original, executable)? != expected_pid {
        return Err(ServiceError::ConfigurationConflict);
    }
    let (_current, pid) = pairing_service_for_client(executable)?;
    if pid != expected_pid {
        return Err(ServiceError::ConfigurationConflict);
    }
    Ok(())
}

pub(crate) fn query_status() -> Result<ServiceSnapshot, ServiceError> {
    let manager = manager(false)?;
    let Some(service) = open(
        &manager,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?
    else {
        return Ok(ServiceSnapshot::absent());
    };
    // Read-only users need only the two explicitly allowed SCM query rights.
    // A name collision is an error, never this product's fabricated status.
    verify_config(&service, &ffi::expected_executable()?, true)?;
    Ok(snapshot(status(&service)?))
}

pub(crate) fn configure_relay(endpoint: std::net::SocketAddr) -> Result<(), ServiceError> {
    configure_relay_mode(Some(endpoint))
}

pub(crate) fn configure_relay_mode(
    endpoint: Option<std::net::SocketAddr>,
) -> Result<(), ServiceError> {
    ffi::require_elevated()?;
    let _installation = ffi::validate_installation(true)?;
    let status = query_status()?;
    if status.state == Some(ServiceState::Running) {
        return crate::management_mutation(endpoint.map_or(
            crate::management_protocol::ManagementRequest::UseEmbeddedRelay,
            |address| crate::management_protocol::ManagementRequest::SetRelay { address },
        ));
    }
    if status.state != Some(ServiceState::Stopped)
        && status.installation != crate::InstallationState::NotInstalled
    {
        return Err(ServiceError::UnexpectedState);
    }
    let mut directory = ffi::TrustDirectory::open_for_elevated_configuration()?;
    directory.write_relay_configuration(endpoint)
}

pub(crate) fn configure_relay_for_running_service(
    endpoint: Option<std::net::SocketAddr>,
) -> Result<(), ServiceError> {
    windows_identity::verify_service_context().map_err(ServiceError::from_identity)?;
    let mut directory = ffi::TrustDirectory::open_for_elevated_configuration()?;
    directory.write_relay_configuration(endpoint)
}

/// Same elevation, installation and service-state rules as `relay`. A running
/// service persists and applies the choice itself on its one worker thread:
/// a CLI-side staging file would be an unknown entry to that service's own
/// directory checks. A stopped or absent service's configuration is written here.
pub(crate) fn configure_external_access(
    access: direct_network::ExternalAccess,
) -> Result<(), ServiceError> {
    let access = access
        .validated()
        .map_err(|_| ServiceError::InvalidArguments)?;
    ffi::require_elevated()?;
    let _installation = ffi::validate_installation(true)?;
    let status = query_status()?;
    if status.state == Some(ServiceState::Running) {
        return crate::management_mutation(
            crate::management_protocol::ManagementRequest::SetExternalAccess { access },
        );
    }
    if status.state != Some(ServiceState::Stopped)
        && status.installation != crate::InstallationState::NotInstalled
    {
        return Err(ServiceError::UnexpectedState);
    }
    let mut directory = ffi::TrustDirectory::open_for_elevated_configuration()?;
    directory.write_external_access(crate::external_access::ExternalAccessSetting {
        access,
        forward_origin: None,
    })
}

pub(crate) fn configure_external_access_for_running_service(
    setting: crate::external_access::ExternalAccessSetting,
) -> Result<(), ServiceError> {
    windows_identity::verify_service_context().map_err(ServiceError::from_identity)?;
    let mut directory = ffi::TrustDirectory::open_for_elevated_configuration()?;
    directory.write_external_access(setting)
}

/// Same elevation, installation and service-state rules as `external`. This
/// setting lives in the fixed 64-bit HKLM view rather than the trust directory.
pub(crate) fn configure_parked_prompt_handling(
    handling: crate::ParkedPromptHandling,
) -> Result<(), ServiceError> {
    ffi::require_elevated()?;
    let _installation = ffi::validate_installation(true)?;
    let status = query_status()?;
    if status.state == Some(ServiceState::Running) {
        return crate::management_mutation(
            crate::management_protocol::ManagementRequest::SetParkedPrompts { handling },
        );
    }
    if status.state != Some(ServiceState::Stopped)
        && status.installation != crate::InstallationState::NotInstalled
    {
        return Err(ServiceError::UnexpectedState);
    }
    ffi::write_parked_prompt_handling(handling)?;
    if ffi::read_parked_prompt_handling()? != handling {
        return Err(ServiceError::UnexpectedState);
    }
    Ok(())
}

pub(crate) fn configure_parked_prompt_handling_for_running_service(
    handling: crate::ParkedPromptHandling,
) -> Result<(), ServiceError> {
    windows_identity::verify_service_context().map_err(ServiceError::from_identity)?;
    ffi::write_parked_prompt_handling(handling)?;
    if ffi::read_parked_prompt_handling()? != handling {
        return Err(ServiceError::UnexpectedState);
    }
    crate::runtime::notify_parked_prompt_handling_changed(handling);
    Ok(())
}

pub(crate) fn remove_device(device: approval_protocol::DeviceId) -> Result<(), ServiceError> {
    ffi::require_elevated()?;
    let _installation = ffi::validate_installation(true)?;
    let status = query_status()?;
    if status.state != Some(ServiceState::Running) {
        return Err(ServiceError::ManagementRefused);
    }
    crate::management_mutation(
        crate::management_protocol::ManagementRequest::RemoveDevice { device },
    )
}

pub(crate) fn request_probe_once() -> Result<crate::ProbeRequestAccepted, ServiceError> {
    ffi::require_elevated()?;
    // Only the fixed installed helper may issue this CLI diagnostic. A caller
    // cannot redirect the service or promote a workspace/download executable.
    let installation = ffi::validate_installation(true)?;
    let service = open(
        &manager(false)?,
        ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::READ_CONTROL
            | ServiceAccess::USER_DEFINED_CONTROL,
    )?
    .ok_or(ServiceError::NotInstalled)?;
    verify_config(&service, installation.executable(), false)?;
    ffi::verify_service_security(&service)?;
    if service
        .get_config_service_sid_info()
        .map_err(|e| scm_error(ServiceOperation::QueryConfiguration, e))?
        != ServiceSidType::Unrestricted
    {
        return Err(ServiceError::ConfigurationConflict);
    }
    let before = status(&service)?;
    let pid = before
        .process_id
        .filter(|pid| *pid != 0 && before.current_state == NativeState::Running)
        .ok_or(ServiceError::UnexpectedState)?;
    let code = UserEventCode::from_raw(crate::PROBE_CONTROL_CODE)
        .map_err(|_| ServiceError::InvalidArguments)?;
    match service.notify(code) {
        Ok(_) => (),
        Err(error) if is_code(&error, ERROR_BUSY.0) => return Err(ServiceError::ProbeBusy),
        Err(error) if is_code(&error, ERROR_NO_MORE_FILES.0) => {
            return Err(ServiceError::ProbeSlotsFull);
        }
        Err(error) if is_code(&error, ERROR_SERVICE_CANNOT_ACCEPT_CTRL.0) => {
            return Err(ServiceError::ProbeUnavailable);
        }
        Err(error) => return Err(scm_error(ServiceOperation::RequestProbe, error)),
    }
    let after = status(&service)?;
    if after.current_state != NativeState::Running || after.process_id != Some(pid) {
        return Err(ServiceError::UnexpectedState);
    }
    Ok(crate::ProbeRequestAccepted::new(pid))
}

/// Startup admission check only: Running may still advertise no accepted controls.
/// The callback is enabled only after the worker's full Ready event; every actual
/// probe independently verifies the running registration and its own service PID.
pub(crate) fn probe_control_registration_ready(executable: &Path) -> Result<(), ServiceError> {
    let service = open(
        &manager(false)?,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::READ_CONTROL,
    )?
    .ok_or(ServiceError::NotInstalled)?;
    verify_config(&service, executable, false)?;
    ffi::verify_service_security(&service)?;
    if service
        .get_config_service_sid_info()
        .map_err(|e| scm_error(ServiceOperation::QueryConfiguration, e))?
        != ServiceSidType::Unrestricted
    {
        return Err(ServiceError::ConfigurationConflict);
    }
    Ok(())
}

/// Two bounded automatic restarts, then Windows stops trying until the next
/// boot or the next hour-scale quiet period. Without this an automatic start
/// that fails once for a transient host condition leaves the service stopped
/// until a person turns it back on, which is the observed reboot outage.
///
/// This grants no admission: every restart re-runs the whole fail-closed
/// startup sequence, including installation, registration, identity and ACL
/// verification. It also adds no reboot action and no command line.
///
/// Windows refuses restart actions with access denied unless the handle
/// carries SERVICE_START as well as SERVICE_CHANGE_CONFIG; see `INSTALL_ACCESS`.
fn configure_recovery(service: &Service) -> Result<(), ServiceError> {
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(RECOVERY_RESET_PERIOD),
            // Both stay unchanged: this contract has no reboot or command
            // action, so it has nothing to write there. The actions and the
            // reset period are replaced wholesale, and a registration this
            // product did not create is already refused before reaching here.
            reboot_msg: None,
            command: None,
            actions: Some(
                RECOVERY_DELAYS
                    .iter()
                    .map(|delay| ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay: *delay,
                    })
                    .collect(),
            ),
        })
        .map_err(|e| scm_error(ServiceOperation::HardenService, e))?;
    // A refused startup reports SERVICE_STOPPED with a service-specific code,
    // which Windows does not classify as a crash. Without this flag the
    // actions above would never apply to exactly the failure they exist for.
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| scm_error(ServiceOperation::HardenService, e))
}

const RECOVERY_RESET_PERIOD: Duration = Duration::from_secs(86_400);
const RECOVERY_DELAYS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];

/// One handle serves creation, hardening and recovery. SERVICE_START is here
/// only because `configure_recovery` cannot set restart actions without it;
/// install never starts the service, and it takes no stop or delete right.
const INSTALL_ACCESS: ServiceAccess = ServiceAccess::QUERY_STATUS
    .union(ServiceAccess::QUERY_CONFIG)
    .union(ServiceAccess::READ_CONTROL)
    .union(ServiceAccess::CHANGE_CONFIG)
    .union(ServiceAccess::WRITE_DAC)
    .union(ServiceAccess::START);

fn service_info(executable: &Path, start_type: ServiceStartType) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable.to_path_buf(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    }
}

pub(crate) fn mutate(command: Command) -> Result<ServiceSnapshot, ServiceError> {
    // Every explicit mutation, including an idempotent no-op, is gated by the
    // OS token. SCM access remains the final independent permission check.
    ffi::require_elevated()?;
    if command == Command::Install {
        return install();
    }
    let _maintenance = if command == Command::Uninstall {
        Some(ffi::acquire_maintenance()?)
    } else {
        None
    };
    let access = match command {
        Command::Start => ServiceAccess::START,
        Command::Stop => ServiceAccess::STOP,
        Command::Restart => ServiceAccess::START | ServiceAccess::STOP,
        Command::Uninstall => ServiceAccess::STOP | ServiceAccess::DELETE,
        _ => return Err(ServiceError::InvalidArguments),
    } | ServiceAccess::QUERY_STATUS
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::READ_CONTROL;
    let manager = manager(false)?;
    let Some(service) = open(&manager, access)? else {
        return if matches!(command, Command::Stop | Command::Uninstall) {
            Ok(ServiceSnapshot::absent())
        } else {
            Err(ServiceError::NotInstalled)
        };
    };
    let installation = ffi::validate_installation(false)?;
    verify_config(&service, installation.executable(), true)?;
    ffi::verify_service_security(&service)?;
    let sid = service
        .get_config_service_sid_info()
        .map_err(|e| scm_error(ServiceOperation::QueryConfiguration, e))?;
    if sid != ServiceSidType::Unrestricted {
        return Err(ServiceError::ConfigurationConflict);
    }
    let began = Instant::now();
    match command {
        Command::Start => start(&service, began)?,
        Command::Stop => stop(&service, began)?,
        Command::Restart => {
            stop(&service, began)?;
            start(&service, began)?;
        }
        Command::Uninstall => {
            stop(&service, began)?;
            ffi::remove_embedded_relay_firewall()?;
            service
                .delete()
                .map_err(|e| scm_error(ServiceOperation::DeleteService, e))?;
            // Windows deletion cannot complete while our service handle is open.
            drop(service);
            wait_absent(&manager, began)?;
            return Ok(ServiceSnapshot::absent());
        }
        _ => return Err(ServiceError::InvalidArguments),
    }
    Ok(snapshot(status(&service)?))
}

pub(crate) fn service_running_for_repair(executable: &Path) -> Result<bool, ServiceError> {
    let manager = manager(false)?;
    let Some(service) = open(
        &manager,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::READ_CONTROL,
    )?
    else {
        return Ok(false);
    };
    verify_repair_service(&service, executable)?;
    Ok(matches!(
        status(&service)?.current_state,
        NativeState::Running | NativeState::StartPending
    ))
}

pub(crate) fn stop_for_repair(executable: &Path) -> Result<(), ServiceError> {
    let manager = manager(false)?;
    let Some(service) = open(
        &manager,
        ServiceAccess::STOP
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::READ_CONTROL,
    )?
    else {
        return Ok(());
    };
    verify_repair_service(&service, executable)?;
    stop(&service, Instant::now())
}

pub(crate) fn start_for_repair(executable: &Path) -> Result<ServiceSnapshot, ServiceError> {
    let manager = manager(false)?;
    let service = open(
        &manager,
        ServiceAccess::START
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::READ_CONTROL,
    )?
    .ok_or(ServiceError::NotInstalled)?;
    verify_repair_service(&service, executable)?;
    start(&service, Instant::now())?;
    Ok(snapshot(status(&service)?))
}

fn verify_repair_service(service: &Service, executable: &Path) -> Result<(), ServiceError> {
    verify_config(service, executable, true)?;
    ffi::verify_service_security(service)?;
    if service
        .get_config_service_sid_info()
        .map_err(|error| scm_error(ServiceOperation::QueryConfiguration, error))?
        != ServiceSidType::Unrestricted
    {
        return Err(ServiceError::ConfigurationConflict);
    }
    Ok(())
}

fn install() -> Result<ServiceSnapshot, ServiceError> {
    let installation = ffi::validate_installation(true)?;
    let maintenance = ffi::acquire_maintenance()?;
    configure_installed_service(&maintenance, &installation)
}

/// Applies the fixed service registration while the caller retains the one
/// installation-local maintenance lock and a validated installation proof.
pub(crate) fn configure_installed_service(
    _maintenance: &ffi::MaintenanceGuard,
    installation: &impl ffi::ValidatedServiceInstallation,
) -> Result<ServiceSnapshot, ServiceError> {
    let executable = installation.service_executable();
    let expected = ffi::expected_executable()?;
    if !executable
        .to_str()
        .zip(expected.to_str())
        .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
    {
        return Err(ServiceError::UntrustedInstallation);
    }
    let manager = manager(true)?;
    let access = INSTALL_ACCESS;
    let service = match open(&manager, access)? {
        Some(service) => {
            let config = verify_config(&service, executable, true)?;
            // Existing own configurations may be repaired only after proving
            // that no unprivileged principal can mutate this service object.
            ffi::verify_service_security(&service)?;
            if status(&service)?.current_state != NativeState::Stopped {
                if config.start_type == ServiceStartType::AutoStart {
                    let sid = service
                        .get_config_service_sid_info()
                        .map_err(|e| scm_error(ServiceOperation::QueryConfiguration, e))?;
                    if sid != ServiceSidType::Unrestricted {
                        return Err(ServiceError::ConfigurationConflict);
                    }
                    // A registration installed before the recovery contract
                    // existed still needs it. This repairs the already verified
                    // running service without stopping or reconfiguring it.
                    configure_recovery(&service)?;
                    return Ok(snapshot(status(&service)?));
                }
                return Err(ServiceError::UnexpectedState);
            }
            // Disable a verified stopped registration before provisioning repair;
            // failure must never leave an incompletely prepared auto-start host.
            service
                .change_config(&service_info(executable, ServiceStartType::Disabled))
                .map_err(|e| scm_error(ServiceOperation::HardenService, e))?;
            service
        }
        None => manager
            .create_service(
                &service_info(executable, ServiceStartType::Disabled),
                access,
            )
            .map_err(|e| scm_error(ServiceOperation::CreateService, e))?,
    };
    let prepare = || -> Result<(), ServiceError> {
        ffi::harden_service(&service)?;
        service
            .set_config_service_sid_info(ServiceSidType::Unrestricted)
            .map_err(|e| scm_error(ServiceOperation::HardenService, e))?;
        configure_recovery(&service)?;
        ffi::provision_activity_directory()?;
        ffi::provision_trust_directory()?;
        ffi::provision_embedded_relay_firewall_for(executable)?;
        ffi::TrustDirectory::open_for_elevated_configuration()?
            .authorize_missing_registry_bootstrap()?;
        Ok(())
    };
    prepare().map_err(incomplete)?;
    service
        .change_config(&service_info(executable, ServiceStartType::AutoStart))
        .map_err(|e| incomplete(scm_error(ServiceOperation::HardenService, e)))?;
    Ok(snapshot(status(&service)?))
}

fn delay(began: Instant) -> Result<(), ServiceError> {
    let remaining = remaining_budget(began.elapsed())?;
    thread::sleep(POLL_INTERVAL.min(remaining));
    Ok(())
}

fn wait_for(service: &Service, target: NativeState, began: Instant) -> Result<(), ServiceError> {
    loop {
        remaining_budget(began.elapsed())?;
        let current = status(service)?;
        remaining_budget(began.elapsed())?;
        if reached_target(&current, target)? {
            return Ok(());
        }
        delay(began)?;
    }
}

fn reached_target(current: &ServiceStatus, target: NativeState) -> Result<bool, ServiceError> {
    if target == NativeState::Running && current.current_state == NativeState::Stopped {
        return Err(ServiceError::ServiceStopped);
    }
    // This mask indicates local bootstrap completion, not authenticated transport
    // or remote readiness. CLI/NSIS Start must wait through early Running.
    Ok(current.current_state == target
        && (target != NativeState::Running || initialization_complete(current)))
}

fn start(service: &Service, began: Instant) -> Result<(), ServiceError> {
    match status(service)?.current_state {
        NativeState::Running | NativeState::StartPending => {
            return wait_for(service, NativeState::Running, began);
        }
        NativeState::StopPending => wait_for(service, NativeState::Stopped, began)?,
        NativeState::Stopped => (),
        _ => return Err(ServiceError::UnexpectedState),
    }
    remaining_budget(began.elapsed())?;
    match service.start::<&str>(&[]) {
        Ok(()) => (),
        Err(error) if is_code(&error, ERROR_SERVICE_ALREADY_RUNNING.0) => (),
        Err(error) => return Err(scm_error(ServiceOperation::StartService, error)),
    }
    wait_for(service, NativeState::Running, began)
}

fn stop(service: &Service, began: Instant) -> Result<(), ServiceError> {
    loop {
        remaining_budget(began.elapsed())?;
        let current = status(service)?;
        remaining_budget(began.elapsed())?;
        match current.current_state {
            NativeState::Stopped => return Ok(()),
            NativeState::StopPending => return wait_for(service, NativeState::Stopped, began),
            NativeState::StartPending => delay(began)?,
            NativeState::Running if !reached_target(&current, NativeState::Running)? => {
                // Early Running still refuses STOP. Retain the bounded startup
                // wait for Stop/Restart/Uninstall, without resetting its budget.
                delay(began)?;
            }
            NativeState::Running | NativeState::Paused => break,
            _ => return Err(ServiceError::UnexpectedState),
        }
    }
    remaining_budget(began.elapsed())?;
    match service.stop() {
        Ok(_) => (),
        Err(error) if is_code(&error, ERROR_SERVICE_NOT_ACTIVE.0) => (),
        Err(error) => return Err(scm_error(ServiceOperation::StopService, error)),
    }
    wait_for(service, NativeState::Stopped, began)
}

fn wait_absent(manager: &ServiceManager, began: Instant) -> Result<(), ServiceError> {
    loop {
        remaining_budget(began.elapsed())?;
        match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Err(error) if is_code(&error, ERROR_SERVICE_DOES_NOT_EXIST.0) => return Ok(()),
            Err(error) if is_code(&error, ERROR_SERVICE_MARKED_FOR_DELETE.0) => (),
            Err(error) => return Err(scm_error(ServiceOperation::OpenService, error)),
            Ok(service) => drop(service),
        }
        delay(began)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows_service::service::ServiceExitCode;

    fn observed(state: NativeState, controls: ServiceControlAccept) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: Some(42),
        }
    }

    #[test]
    fn start_requires_both_controls_not_merely_scm_running() {
        for controls in [
            ServiceControlAccept::empty(),
            ServiceControlAccept::STOP,
            ServiceControlAccept::SHUTDOWN,
        ] {
            assert_eq!(
                reached_target(
                    &observed(NativeState::Running, controls),
                    NativeState::Running
                ),
                Ok(false)
            );
        }
        assert_eq!(
            reached_target(
                &observed(
                    NativeState::Running,
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                ),
                NativeState::Running,
            ),
            Ok(true)
        );
    }

    #[test]
    fn stopped_during_start_is_failure_and_stop_completion_is_unchanged() {
        let stopped = observed(NativeState::Stopped, ServiceControlAccept::empty());
        assert_eq!(
            reached_target(&stopped, NativeState::Running),
            Err(ServiceError::ServiceStopped)
        );
        assert_eq!(reached_target(&stopped, NativeState::Stopped), Ok(true));
        assert_eq!(
            reached_target(
                &observed(NativeState::StartPending, ServiceControlAccept::empty()),
                NativeState::Running,
            ),
            Ok(false)
        );
    }

    fn assert_compile_time_capabilities(snapshot: &ServiceSnapshot) {
        // Capabilities describe the queried binary, never the observed SCM state.
        assert_eq!(
            snapshot.capabilities,
            crate::RuntimeCapabilities::IMPLEMENTED
        );
        assert!(!snapshot.capabilities.credential_entry);
    }

    #[test]
    fn public_running_projection_uses_the_same_readiness_bits_as_start() {
        for pid in [Some(42), Some(0), None] {
            for (controls, expected) in [
                (ServiceControlAccept::empty(), ServiceState::StartPending),
                (ServiceControlAccept::STOP, ServiceState::StartPending),
                (ServiceControlAccept::SHUTDOWN, ServiceState::StartPending),
                (
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    ServiceState::Running,
                ),
            ] {
                let mut status = observed(NativeState::Running, controls);
                status.process_id = pid;
                assert_eq!(
                    reached_target(&status, NativeState::Running),
                    Ok(expected == ServiceState::Running)
                );
                let public = snapshot(status);
                assert_eq!(public.state, Some(expected));
                assert_eq!(public.process_id, pid.filter(|value| *value != 0));
                assert_compile_time_capabilities(&public);
            }
        }
    }

    #[test]
    fn nonrunning_raw_states_never_inherit_the_running_pid_exception() {
        for (raw, expected) in [
            (NativeState::StartPending, ServiceState::StartPending),
            (NativeState::Stopped, ServiceState::Stopped),
            (NativeState::StopPending, ServiceState::StopPending),
            (NativeState::ContinuePending, ServiceState::ContinuePending),
            (NativeState::PausePending, ServiceState::PausePending),
            (NativeState::Paused, ServiceState::Paused),
        ] {
            let status = observed(
                raw,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            );
            assert!(!initialization_complete(&status));
            let public = snapshot(status);
            assert_eq!(public.state, Some(expected));
            assert_eq!(public.process_id, None);
            assert_compile_time_capabilities(&public);
        }
        // Only the native adapter has raw Running provenance for the exception.
        // The shared constructor must not retain guessed StartPending PIDs.
        assert_eq!(
            ServiceSnapshot::installed(ServiceState::StartPending, Some(42)).process_id,
            None
        );
        assert_eq!(
            ServiceSnapshot::installed(ServiceState::Stopped, Some(42)).process_id,
            None
        );
    }

    #[test]
    fn recovery_is_bounded_and_never_reboots_or_runs_a_command() {
        assert_eq!(RECOVERY_RESET_PERIOD, Duration::from_secs(86_400));
        assert_eq!(
            RECOVERY_DELAYS,
            [Duration::from_secs(5), Duration::from_secs(30)]
        );
        // Two attempts is a bounded recovery from a transient boot condition,
        // not a restart loop that could hide a real refusal.
        assert_eq!(RECOVERY_DELAYS.len(), 2);
        assert!(
            RECOVERY_DELAYS
                .iter()
                .all(|delay| *delay >= Duration::from_secs(1) && *delay <= RECOVERY_RESET_PERIOD)
        );
        assert!(RECOVERY_DELAYS.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn the_install_handle_can_set_restart_recovery() {
        // Without SERVICE_START, ChangeServiceConfig2 refuses the restart
        // actions with access denied, and the Windows UAC lab install failed
        // exactly that way.
        assert!(INSTALL_ACCESS.contains(ServiceAccess::START | ServiceAccess::CHANGE_CONFIG));
        assert!(INSTALL_ACCESS.contains(ServiceAccess::WRITE_DAC | ServiceAccess::READ_CONTROL));
        assert!(!INSTALL_ACCESS.intersects(ServiceAccess::STOP | ServiceAccess::DELETE));
    }

    #[test]
    fn a_registration_refusal_names_exactly_one_fixed_term() {
        // The reported term is a closed diagnostic label with no path, account
        // or descriptor content, and the default never claims a refusal.
        assert_eq!(
            RegistrationRejection::default(),
            RegistrationRejection::None
        );
        let terms = [
            RegistrationRejection::Open,
            RegistrationRejection::NotInstalled,
            RegistrationRejection::ConfigQuery,
            RegistrationRejection::BinaryEncoding,
            RegistrationRejection::BinaryPath,
            RegistrationRejection::ServiceType,
            RegistrationRejection::Account,
            RegistrationRejection::DisplayName,
            RegistrationRejection::Dependencies,
            RegistrationRejection::LoadOrderGroup,
            RegistrationRejection::ErrorControl,
            RegistrationRejection::StartType,
            RegistrationRejection::Security,
            RegistrationRejection::SidTypeQuery,
            RegistrationRejection::SidType,
        ];
        for (index, term) in terms.iter().enumerate() {
            assert_ne!(*term, RegistrationRejection::None);
            for other in &terms[index + 1..] {
                assert_ne!(term, other);
            }
            assert!(!format!("{term:?}").is_empty());
        }
    }
}
