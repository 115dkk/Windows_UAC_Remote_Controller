// SPDX-License-Identifier: GPL-2.0-or-later
#![forbid(unsafe_code)]

use std::{
    io::{self, Write},
    process::ExitCode,
};
use windows_service_host::{Command, ServiceError};

fn run() -> Result<(), ServiceError> {
    let command = Command::parse(std::env::args_os().skip(1))?;
    if command == Command::Help {
        writeln!(
            io::stdout().lock(),
            "uac-service [status|relay-status|service|install|repair|start|stop|restart|uninstall|probe-once|help]\n\
             uac-service remove <32자리 소문자 휴대폰 식별자>\n\
             uac-service relay <숫자 IP:포트>\n\
             uac-service external auto|forward <공유기 외부 포트>|fixed <공인 IP:포트>\n\
             uac-service parked deny|keep\n\
             uac-service pair <64자리 소문자 공개 식별자>\n\
             uac-service pair-renderer <64자리 공개 식별자> <64자리 표시 식별자>\n\
             기본 동작은 상태 확인입니다. 설치·복구·시작·중지·재시작·제거는 관리자 권한이 필요합니다.\n\
             서비스 실행 상태는 휴대폰 연결이나 Windows 승인 기능의 동작을 뜻하지 않습니다."
        )
        .map_err(|_| ServiceError::OutputUnavailable)?;
        return Ok(());
    }
    if command == Command::Service {
        return windows_service_host::dispatch_service();
    }
    if let Command::Pair(id) = command {
        // Captured/canonicalized once above. The helper path does not recapture
        // argv, retry, echo the identifier or produce an enrollment receipt.
        return windows_service_host::run_pair_helper(id);
    }
    if let Command::PairRenderer(invocation) = command {
        return windows_service_host::run_pair_renderer(invocation);
    }
    if command == Command::PairInspector {
        return windows_service_host::run_pair_inspector();
    }
    if command == Command::UsbBootstrap {
        return windows_service_host::run_usb_bootstrap();
    }
    if command == Command::Repair {
        #[cfg(windows)]
        {
            #[derive(serde::Serialize)]
            struct RepairReport {
                schema: u8,
                restored: Vec<&'static str>,
                service: &'static str,
            }
            let outcome = windows_service_host::repair()?;
            let report = RepairReport {
                schema: 1,
                restored: outcome.restored().collect(),
                service: "running",
            };
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &report)
                .map_err(|_| ServiceError::OutputUnavailable)?;
            return writeln!(output).map_err(|_| ServiceError::OutputUnavailable);
        }
        #[cfg(not(windows))]
        return Err(ServiceError::UnsupportedPlatform);
    }
    if command == Command::ProbeOnce {
        let accepted = windows_service_host::request_probe_once()?;
        let mut output = io::stdout().lock();
        serde_json::to_writer(&mut output, &accepted)
            .map_err(|_| ServiceError::OutputUnavailable)?;
        return writeln!(output).map_err(|_| ServiceError::OutputUnavailable);
    }
    if command == Command::RelayStatus {
        // Same fixed authenticated management Query as the desktop adapter.
        // Publish listener facts only; no device IDs, keys, endpoints or arguments.
        let windows_service_host::management_protocol::ManagementResponse::Snapshot {
            relay,
            embedded_relay,
            relay_listening,
            devices,
            ..
        } = windows_service_host::management_query()?
        else {
            return Err(ServiceError::ManagementRefused);
        };
        #[derive(serde::Serialize)]
        struct RelayStatus {
            embedded_relay: bool,
            relay_listening: bool,
            relay_configured: bool,
            device_count: usize,
        }
        let view = RelayStatus {
            embedded_relay,
            relay_listening,
            relay_configured: relay.is_some(),
            device_count: devices.len(),
        };
        let mut output = io::stdout().lock();
        serde_json::to_writer(&mut output, &view).map_err(|_| ServiceError::OutputUnavailable)?;
        return writeln!(output).map_err(|_| ServiceError::OutputUnavailable);
    }
    let snapshot = match command {
        Command::Status => windows_service_host::query_status(),
        Command::Install => windows_service_host::install(),
        Command::Start => windows_service_host::start(),
        Command::Stop => windows_service_host::stop(),
        Command::Restart => windows_service_host::restart(),
        Command::Uninstall => windows_service_host::uninstall(),
        Command::Relay(endpoint) => {
            windows_service_host::configure_relay(endpoint)?;
            windows_service_host::query_status()
        }
        Command::EmbeddedRelay => {
            windows_service_host::configure_embedded_relay()?;
            windows_service_host::query_status()
        }
        Command::ExternalAccess(access) => {
            windows_service_host::configure_external_access(access)?;
            windows_service_host::query_status()
        }
        Command::ParkedPrompts(handling) => {
            windows_service_host::configure_parked_prompt_handling(handling)?;
            windows_service_host::query_status()
        }
        Command::RemoveDevice(device) => {
            windows_service_host::remove_device(device)?;
            windows_service_host::query_status()
        }
        Command::Service
        | Command::RelayStatus
        | Command::Repair
        | Command::Help
        | Command::ProbeOnce
        | Command::Pair(_)
        | Command::PairInspector
        | Command::UsbBootstrap
        | Command::PairRenderer(_) => {
            return Err(ServiceError::InvalidArguments);
        }
    }?;
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &snapshot).map_err(|_| ServiceError::OutputUnavailable)?;
    writeln!(output).map_err(|_| ServiceError::OutputUnavailable)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The fixed error schema deliberately cannot retain input or paths.
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::from(error.exit_code())
        }
    }
}
