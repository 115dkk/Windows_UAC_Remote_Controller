// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed machine-wide parked-prompt preference. This setting stays in HKLM and
//! never enters the trust directory: an older service rejects that whole
//! directory when it encounters a filename it does not know.

use crate::{ParkedPromptHandling, ServiceError, ServiceOperation};
use windows::{
    Win32::{
        Foundation::{
            ERROR_DATATYPE_MISMATCH, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_MORE_DATA,
            ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, ERROR_UNSUPPORTED_TYPE, WIN32_ERROR,
        },
        System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
            REG_OPTION_NON_VOLATILE, RRF_RT_REG_DWORD, RegCloseKey, RegCreateKeyExW, RegGetValueW,
            RegOpenKeyExW, RegSetValueExW,
        },
    },
    core::{PCWSTR, w},
};

const KEY: PCWSTR = w!("SOFTWARE\\dkk115\\UacRemoteController\\Service");
const VALUE: PCWSTR = w!("ParkedPromptHandling");
const DENY_AFTER_DEADLINE: u32 = 1;
const KEEP_WAITING: u32 = 2;

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owned success output from RegOpenKeyExW or RegCreateKeyExW,
        // closed exactly once after every synchronous registry operation ends.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn decode(value: u32) -> Option<ParkedPromptHandling> {
    match value {
        DENY_AFTER_DEADLINE => Some(ParkedPromptHandling::DenyAfterDeadline),
        KEEP_WAITING => Some(ParkedPromptHandling::KeepWaiting),
        _ => None,
    }
}

fn encode(handling: ParkedPromptHandling) -> u32 {
    match handling {
        ParkedPromptHandling::DenyAfterDeadline => DENY_AFTER_DEADLINE,
        ParkedPromptHandling::KeepWaiting => KEEP_WAITING,
    }
}

fn absent_or_invalid(status: WIN32_ERROR) -> bool {
    matches!(
        status,
        ERROR_FILE_NOT_FOUND
            | ERROR_PATH_NOT_FOUND
            | ERROR_DATATYPE_MISMATCH
            | ERROR_UNSUPPORTED_TYPE
            | ERROR_MORE_DATA
    )
}

fn read_opened(key: HKEY) -> Result<Option<ParkedPromptHandling>, WIN32_ERROR> {
    let mut value = 0_u32;
    let mut value_type = REG_DWORD;
    let mut bytes = std::mem::size_of::<u32>() as u32;
    // SAFETY: `key` remains owned by the caller, both names are fixed, the type
    // filter accepts only REG_DWORD, and the exact four-byte stack output stays
    // exclusively borrowed for this synchronous call.
    let status = unsafe {
        RegGetValueW(
            key,
            PCWSTR::null(),
            VALUE,
            RRF_RT_REG_DWORD,
            Some(&raw mut value_type),
            Some((&raw mut value).cast()),
            Some(&raw mut bytes),
        )
    };
    if absent_or_invalid(status) {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    if value_type != REG_DWORD || bytes as usize != std::mem::size_of::<u32>() {
        return Ok(None);
    }
    Ok(decode(value))
}

/// Missing keys/values, non-DWORD values and unknown numbers all select the
/// safe default. The 64-bit registry view is explicit on every architecture.
pub(crate) fn read_parked_prompt_handling() -> Result<ParkedPromptHandling, ServiceError> {
    let mut handle = HKEY::default();
    // SAFETY: fixed HKLM child, read-only value access, explicit 64-bit view and
    // initialized exclusive output. Failure leaves no owned handle to close.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            KEY,
            None,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &raw mut handle,
        )
    };
    if absent_or_invalid(status) {
        return Ok(ParkedPromptHandling::default());
    }
    if status != ERROR_SUCCESS {
        return Err(ServiceError::WindowsCall {
            operation: ServiceOperation::ReadParkedSetting,
            code: status.0,
        });
    }
    let key = Key(handle);
    read_opened(key.0)
        .map(|value| value.unwrap_or_default())
        .map_err(|status| ServiceError::WindowsCall {
            operation: ServiceOperation::ReadParkedSetting,
            code: status.0,
        })
}

/// Writes one fixed DWORD and verifies the stored type and value through the
/// same opened 64-bit key before reporting success.
pub(crate) fn write_parked_prompt_handling(
    handling: ParkedPromptHandling,
) -> Result<(), ServiceError> {
    let mut handle = HKEY::default();
    // SAFETY: fixed HKLM child, narrow value rights, explicit 64-bit view and an
    // initialized output. The inherited machine-key ACL remains authoritative.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            KEY,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            None,
            &raw mut handle,
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(ServiceError::WindowsCall {
            operation: ServiceOperation::WriteParkedSetting,
            code: status.0,
        });
    }
    let key = Key(handle);
    let bytes = encode(handling).to_le_bytes();
    // SAFETY: owned opened key, fixed value name and exact complete DWORD bytes;
    // the stack allocation stays live through this synchronous copy.
    let status = unsafe { RegSetValueExW(key.0, VALUE, None, REG_DWORD, Some(&bytes)) };
    if status != ERROR_SUCCESS {
        return Err(ServiceError::WindowsCall {
            operation: ServiceOperation::WriteParkedSetting,
            code: status.0,
        });
    }
    match read_opened(key.0) {
        Ok(Some(stored)) if stored == handling => Ok(()),
        Ok(_) => Err(ServiceError::WindowsCall {
            operation: ServiceOperation::ReadParkedSetting,
            code: ERROR_INVALID_DATA.0,
        }),
        Err(status) => Err(ServiceError::WindowsCall {
            operation: ServiceOperation::ReadParkedSetting,
            code: status.0,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_numbers_are_closed_and_default_is_deny() {
        assert_eq!(decode(1), Some(ParkedPromptHandling::DenyAfterDeadline));
        assert_eq!(decode(2), Some(ParkedPromptHandling::KeepWaiting));
        for value in [0, 3, u32::MAX] {
            assert_eq!(decode(value), None);
        }
        assert_eq!(
            ParkedPromptHandling::default(),
            ParkedPromptHandling::DenyAfterDeadline
        );
    }
}
