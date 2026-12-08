// We include this to ensure the compiler actually downloads and links the Signal library,
// even if we aren't calling its specific cryptographic functions in this dummy test.
use core::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use zeroize::Zeroize;
use zkgroup::common::sho::Sho;
use zkgroup::common::simple_types::Timestamp;
use libsignal_core::{Aci, Pni, ServiceId};
use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};
use rand::rng;

/// `#[no_mangle]` is critical. It turns off Rust's name mangling so the compiled 
/// function retains the exact name "signal_shim_test_connection" in the exported DLL.
/// `extern "C"` forces the function to use the standard C calling convention.
#[no_mangle]
pub extern "C" fn signal_shim_test_connection() -> i32 {
    // A simple identifiable number to prove the .NET Interop successfully called this library
    42 
}

const STATUS_OK: i32 = 0;
const STATUS_INVALID_ARGUMENT: i32 = 1;
const STATUS_PANIC: i32 = 2;
const STATUS_VERIFICATION_FAILURE: i32 = 3;
const STATUS_DESERIALIZATION_FAILURE: i32 = 4;

const GROUP_MASTER_KEY_LEN: usize = 32;
const UUID_LEN: usize = 16;
const UUID_CIPHERTEXT_LEN: usize = 65;
const ED25519_PRIVATE_KEY_LEN: usize = 32;
const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const GROUP_SECRET_PARAMS_DERIVE_LABEL: &[u8] =
    b"Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey";
const SERVER_GROUP_ID_DERIVE_LABEL: &[u8] =
    b"Signal_ZKGroup_20200424_GroupMasterKey_ServerGroupId_Derive";

type GroupMasterKey = zkgroup::groups::GroupMasterKey;
type GroupSecretParams = zkgroup::groups::GroupSecretParams;
type GroupPublicParams = zkgroup::groups::GroupPublicParams;

type ServerSecretParams = zkgroup::ServerSecretParams;
type ServerPublicParams = zkgroup::ServerPublicParams;

type AuthCredentialWithPniZkcResponse = zkgroup::api::auth::AuthCredentialWithPniZkcResponse;
type AuthCredentialWithPniZkc = zkgroup::api::auth::AuthCredentialWithPniZkc;
type AuthCredentialWithPniZkcPresentation = zkgroup::api::auth::AuthCredentialWithPniZkcPresentation;

// Protocol types for sender key distribution
type SenderKeyRecord = libsignal_protocol::SenderKeyRecord;
type SenderKeyDistributionMessage = libsignal_protocol::SenderKeyDistributionMessage;
type SenderKeyMessage = libsignal_protocol::SenderKeyMessage;
type ProtocolAddress = libsignal_protocol::ProtocolAddress;

// VTable for SenderKeyStore callbacks from C#
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SenderKeyStoreVTable {
    // Returns 0 on success, 1 on not found, negative on error.
    // 'out_record' is a double-pointer where C# will write the serialized SenderKeyRecord.
    // 'out_len' is where C# will write the length of the serialized record.
    pub load_sender_key: extern "C" fn(
        sender_address: *const c_void,
        distribution_id_bytes: *const u8,
        distribution_id_len: usize,
        out_record: *mut *mut c_void,
        out_len: *mut usize,
    ) -> i32,

    // Returns 0 on success.
    // Passes the newly ratcheted/created record bytes back to C# to cache.
    pub store_sender_key: extern "C" fn(
        sender_address: *const c_void,
        distribution_id_bytes: *const u8,
        distribution_id_len: usize,
        record_bytes: *const u8,
        record_len: usize,
    ) -> i32,
}

// FFI wrapper for SenderKeyStore that calls back to C# via VTable
struct FfiSenderKeyStore {
    vtable: SenderKeyStoreVTable,
}

impl FfiSenderKeyStore {
    fn new(vtable: SenderKeyStoreVTable) -> Self {
        Self { vtable }
    }
}

// Implement the async SenderKeyStore trait for FfiSenderKeyStore
#[async_trait::async_trait(?Send)]
impl libsignal_protocol::SenderKeyStore for FfiSenderKeyStore {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: uuid::Uuid,
        record: &SenderKeyRecord,
    ) -> Result<(), libsignal_protocol::SignalProtocolError> {
        // Serialize the record
        let serialized = record.serialize()
            .map_err(|_| libsignal_protocol::SignalProtocolError::InvalidState("Failed to serialize record", "serialize error".to_string()))?;

        // Convert distribution_id to bytes
        let distribution_id_bytes = distribution_id.as_bytes();

        // Call the C# callback
        let result = (self.vtable.store_sender_key)(
            sender as *const ProtocolAddress as *const c_void,
            distribution_id_bytes.as_ptr(),
            distribution_id_bytes.len(),
            serialized.as_ptr(),
            serialized.len(),
        );

        if result == 0 {
            Ok(())
        } else {
            Err(libsignal_protocol::SignalProtocolError::InvalidState("C# store callback failed", "callback error".to_string()))
        }
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: uuid::Uuid,
    ) -> Result<Option<SenderKeyRecord>, libsignal_protocol::SignalProtocolError> {
        // Convert distribution_id to bytes
        let distribution_id_bytes = distribution_id.as_bytes();

        // Call the C# callback to get the serialized record
        let mut record_ptr: *mut c_void = std::ptr::null_mut();
        let mut record_len: usize = 0;
        let result = (self.vtable.load_sender_key)(
            sender as *const ProtocolAddress as *const c_void,
            distribution_id_bytes.as_ptr(),
            distribution_id_bytes.len(),
            &mut record_ptr,
            &mut record_len,
        );

        if result == 1 {
            // Not found
            return Ok(None);
        }

        if result != 0 {
            return Err(libsignal_protocol::SignalProtocolError::InvalidState("C# load callback failed", "callback error".to_string()));
        }

        // Deserialize the record from the bytes returned by C#
        if record_ptr.is_null() || record_len == 0 {
            return Err(libsignal_protocol::SignalProtocolError::InvalidState("C# returned null record", "null record".to_string()));
        }

        let record_bytes = unsafe { std::slice::from_raw_parts(record_ptr as *const u8, record_len) };
        let record = SenderKeyRecord::deserialize(record_bytes)
            .map_err(|_| libsignal_protocol::SignalProtocolError::InvalidState("Failed to deserialize record", "deserialize error".to_string()))?;

        // Free the memory allocated by C#
        unsafe {
            let layout = std::alloc::Layout::from_size_align(record_len, 1).unwrap();
            std::alloc::dealloc(record_ptr as *mut u8, layout);
        }

        Ok(Some(record))
    }
}

// WARNING: This is only safe for flat, Copy types that do not own nested heap allocations.
// If upstream changes introduce fields like Vec/String (or any Drop-requiring ownership),
// wiping the raw bytes before drop would corrupt internal pointers and can cause leaks.
fn wipe_boxed_value<T: Copy>(ptr: *mut T) {
    if ptr.is_null() {
        return;
    }

    debug_assert!(
        !std::mem::needs_drop::<T>(),
        "wipe_boxed_value is only safe for Copy types that do not require Drop"
    );

    unsafe {
        let bytes = std::slice::from_raw_parts_mut(ptr.cast::<u8>(), std::mem::size_of::<T>());
        bytes.zeroize();
        drop(Box::from_raw(ptr));
    }
}

fn free_boxed_value<T>(ptr: *mut T) {
    if ptr.is_null() {
        return;
    }

    unsafe {
        drop(Box::from_raw(ptr));
    }
}

fn write_serialized_to_buffer<T: serde::Serialize>(value: &T, out_buffer: *mut u8, buffer_len: usize) -> i32 {
    if out_buffer.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let mut serialized = zkgroup::serialize(value);
    if buffer_len != serialized.len() {
        serialized.zeroize();
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        std::ptr::copy_nonoverlapping(serialized.as_ptr(), out_buffer, serialized.len());
    }

    serialized.zeroize();
    STATUS_OK
}

fn get_serialized_len<T: serde::Serialize>(value: &T, out_len: *mut usize) -> i32 {
    if out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let mut serialized = zkgroup::serialize(value);
    let len = serialized.len();
    serialized.zeroize();

    unsafe {
        *out_len = len;
    }

    STATUS_OK
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_get_group_id(
    secret_params: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if secret_params.is_null() || out_buffer.is_null() || buffer_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let params = unsafe { &*secret_params.cast::<GroupSecretParams>() };
        let group_id = params.get_group_identifier();
        unsafe {
            std::ptr::copy_nonoverlapping(group_id.as_ptr(), out_buffer, GROUP_MASTER_KEY_LEN);
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_get_server_group_id(
    secret_params: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if secret_params.is_null() || out_buffer.is_null() || buffer_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let params = unsafe { &*secret_params.cast::<GroupSecretParams>() };
        let master_key = params.get_master_key();
        let mut master_key_bytes = zkgroup::serialize(&master_key);
        if master_key_bytes.len() != GROUP_MASTER_KEY_LEN {
            master_key_bytes.zeroize();
            return STATUS_PANIC;
        }

        let mut sho = Sho::new(SERVER_GROUP_ID_DERIVE_LABEL, &master_key_bytes);
        let server_group_id: [u8; GROUP_MASTER_KEY_LEN] = sho.squeeze_as_array();

        unsafe {
            std::ptr::copy_nonoverlapping(server_group_id.as_ptr(), out_buffer, GROUP_MASTER_KEY_LEN);
        }

        master_key_bytes.zeroize();
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_get_public_params(
    secret_params: *const c_void,
    out_public_params: *mut *mut c_void,
) -> i32 {
    if out_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_public_params = std::ptr::null_mut();
    }

    if secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let params = unsafe { &*secret_params.cast::<GroupSecretParams>() };
        let public_params = params.get_public_params();
        let boxed = Box::new(public_params);
        unsafe {
            *out_public_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_public_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_public_params_free(public_params: *mut c_void) {
    wipe_boxed_value(public_params.cast::<GroupPublicParams>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_public_params_get_serialized_len(
    public_params: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pp = unsafe { &*public_params.cast::<GroupPublicParams>() };
        get_serialized_len(pp, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_public_params_serialize(
    public_params: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pp = unsafe { &*public_params.cast::<GroupPublicParams>() };
        write_serialized_to_buffer(pp, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_public_params_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_public_params: *mut *mut c_void,
) -> i32 {
    if out_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_public_params = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let pp: GroupPublicParams = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(pp);
        unsafe {
            *out_public_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_public_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_secret_params_generate(
    randomness32: *const u8,
    randomness_len: usize,
    out_server_secret_params: *mut *mut c_void,
) -> i32 {
    if out_server_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_server_secret_params = std::ptr::null_mut();
    }

    if randomness32.is_null() || randomness_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let randomness = unsafe {
            let slice = std::slice::from_raw_parts(randomness32, randomness_len);
            let Ok(arr) = <[u8; GROUP_MASTER_KEY_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };

        let params = ServerSecretParams::generate(randomness);
        let boxed = Box::new(params);
        unsafe {
            *out_server_secret_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_server_secret_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_secret_params_free(server_secret_params: *mut c_void) {
    free_boxed_value(server_secret_params.cast::<ServerSecretParams>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_secret_params_get_serialized_len(
    server_secret_params: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if server_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sp = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        get_serialized_len(sp, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_secret_params_serialize(
    server_secret_params: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if server_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sp = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        write_serialized_to_buffer(sp, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_secret_params_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_server_secret_params: *mut *mut c_void,
) -> i32 {
    if out_server_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_server_secret_params = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let sp: ServerSecretParams = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(sp);
        unsafe {
            *out_server_secret_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_server_secret_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_public_params_free(server_public_params: *mut c_void) {
    free_boxed_value(server_public_params.cast::<ServerPublicParams>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_secret_params_get_public_params(
    server_secret_params: *const c_void,
    out_server_public_params: *mut *mut c_void,
) -> i32 {
    if out_server_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_server_public_params = std::ptr::null_mut();
    }

    if server_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let params = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        let public_params = params.get_public_params();
        let boxed = Box::new(public_params);
        unsafe {
            *out_server_public_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_server_public_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_public_params_get_serialized_len(
    server_public_params: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if server_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sp = unsafe { &*server_public_params.cast::<ServerPublicParams>() };
        get_serialized_len(sp, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_public_params_serialize(
    server_public_params: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if server_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sp = unsafe { &*server_public_params.cast::<ServerPublicParams>() };
        write_serialized_to_buffer(sp, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_server_public_params_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_server_public_params: *mut *mut c_void,
) -> i32 {
    if out_server_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_server_public_params = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let sp: ServerPublicParams = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(sp);
        unsafe {
            *out_server_public_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_server_public_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_response_free(response: *mut c_void) {
    free_boxed_value(response.cast::<AuthCredentialWithPniZkcResponse>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_free(credential: *mut c_void) {
    free_boxed_value(credential.cast::<AuthCredentialWithPniZkc>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_presentation_free(presentation: *mut c_void) {
    free_boxed_value(presentation.cast::<AuthCredentialWithPniZkcPresentation>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_issue_credential(
    aci_bytes: *const u8,
    aci_len: usize,
    pni_bytes: *const u8,
    pni_len: usize,
    redemption_time_epoch_seconds: u64,
    server_secret_params: *const c_void,
    randomness32: *const u8,
    randomness_len: usize,
    out_response: *mut *mut c_void,
) -> i32 {
    if out_response.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_response = std::ptr::null_mut();
    }

    if aci_bytes.is_null() || pni_bytes.is_null() || aci_len != UUID_LEN || pni_len != UUID_LEN {
        return STATUS_INVALID_ARGUMENT;
    }
    if server_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    if randomness32.is_null() || randomness_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let aci_arr = unsafe {
            let slice = std::slice::from_raw_parts(aci_bytes, aci_len);
            let Ok(arr) = <[u8; UUID_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };
        let pni_arr = unsafe {
            let slice = std::slice::from_raw_parts(pni_bytes, pni_len);
            let Ok(arr) = <[u8; UUID_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };
        let randomness = unsafe {
            let slice = std::slice::from_raw_parts(randomness32, randomness_len);
            let Ok(arr) = <[u8; GROUP_MASTER_KEY_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };

        let aci = Aci::from_uuid_bytes(aci_arr);
        let pni = Pni::from_uuid_bytes(pni_arr);
        let redemption_time = Timestamp::from_epoch_seconds(redemption_time_epoch_seconds);

        let params = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        let response = AuthCredentialWithPniZkcResponse::issue_credential(aci, pni, redemption_time, params, randomness);
        let boxed = Box::new(response);
        unsafe {
            *out_response = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_response = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_response_receive(
    response: *const c_void,
    aci_bytes: *const u8,
    aci_len: usize,
    pni_bytes: *const u8,
    pni_len: usize,
    redemption_time_epoch_seconds: u64,
    server_public_params: *const c_void,
    out_credential: *mut *mut c_void,
) -> i32 {
    if out_credential.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_credential = std::ptr::null_mut();
    }

    if response.is_null() || server_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    if aci_bytes.is_null() || pni_bytes.is_null() || aci_len != UUID_LEN || pni_len != UUID_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let aci_arr = unsafe {
            let slice = std::slice::from_raw_parts(aci_bytes, aci_len);
            let Ok(arr) = <[u8; UUID_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };
        let pni_arr = unsafe {
            let slice = std::slice::from_raw_parts(pni_bytes, pni_len);
            let Ok(arr) = <[u8; UUID_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };

        let aci = Aci::from_uuid_bytes(aci_arr);
        let pni = Pni::from_uuid_bytes(pni_arr);
        let redemption_time = Timestamp::from_epoch_seconds(redemption_time_epoch_seconds);

        let response_ref = unsafe { &*response.cast::<AuthCredentialWithPniZkcResponse>() };
        let public_params = unsafe { &*server_public_params.cast::<ServerPublicParams>() };

        let credential = match response_ref.clone().receive(aci, pni, redemption_time, public_params) {
            Ok(v) => v,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        let boxed = Box::new(credential);
        unsafe {
            *out_credential = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_credential = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_present(
    credential: *const c_void,
    server_public_params: *const c_void,
    group_secret_params: *const c_void,
    randomness32: *const u8,
    randomness_len: usize,
    out_presentation: *mut *mut c_void,
) -> i32 {
    if out_presentation.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_presentation = std::ptr::null_mut();
    }

    if credential.is_null() || server_public_params.is_null() || group_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    if randomness32.is_null() || randomness_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let randomness = unsafe {
            let slice = std::slice::from_raw_parts(randomness32, randomness_len);
            let Ok(arr) = <[u8; GROUP_MASTER_KEY_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };

        let credential_ref = unsafe { &*credential.cast::<AuthCredentialWithPniZkc>() };
        let public_params = unsafe { &*server_public_params.cast::<ServerPublicParams>() };
        let group_secret = unsafe { &*group_secret_params.cast::<GroupSecretParams>() };

        let presentation = credential_ref.present(public_params, group_secret, randomness);
        let boxed = Box::new(presentation);
        unsafe {
            *out_presentation = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_presentation = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_presentation_verify(
    presentation: *const c_void,
    server_secret_params: *const c_void,
    group_public_params: *const c_void,
    redemption_time_epoch_seconds: u64,
) -> i32 {
    if presentation.is_null() || server_secret_params.is_null() || group_public_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pres = unsafe { &*presentation.cast::<AuthCredentialWithPniZkcPresentation>() };
        let server = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        let group_public = unsafe { &*group_public_params.cast::<GroupPublicParams>() };
        let redemption_time = Timestamp::from_epoch_seconds(redemption_time_epoch_seconds);

        match pres.verify(server, group_public, redemption_time) {
            Ok(_) => STATUS_OK,
            Err(_) => STATUS_VERIFICATION_FAILURE,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_presentation_serialize_len(
    presentation: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pres = unsafe { &*presentation.cast::<AuthCredentialWithPniZkcPresentation>() };
        get_serialized_len(pres, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_presentation_serialize(
    presentation: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if presentation.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pres = unsafe { &*presentation.cast::<AuthCredentialWithPniZkcPresentation>() };
        write_serialized_to_buffer(pres, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_presentation_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_presentation: *mut *mut c_void,
) -> i32 {
    if out_presentation.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_presentation = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let pres: AuthCredentialWithPniZkcPresentation = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(pres);
        unsafe {
            *out_presentation = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_response_serialize_len(
    response: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if response.is_null() || out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let resp = unsafe { &*response.cast::<AuthCredentialWithPniZkcResponse>() };
        get_serialized_len(resp, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_response_serialize(
    response: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if response.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let resp = unsafe { &*response.cast::<AuthCredentialWithPniZkcResponse>() };
        write_serialized_to_buffer(resp, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_response_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_response: *mut *mut c_void,
) -> i32 {
    if out_response.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_response = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let resp: AuthCredentialWithPniZkcResponse = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(resp);
        unsafe {
            *out_response = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_response = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_serialize_len(
    credential: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if credential.is_null() || out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let cred = unsafe { &*credential.cast::<AuthCredentialWithPniZkc>() };
        get_serialized_len(cred, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_serialize(
    credential: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if credential.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let cred = unsafe { &*credential.cast::<AuthCredentialWithPniZkc>() };
        write_serialized_to_buffer(cred, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_credential: *mut *mut c_void,
) -> i32 {
    if out_credential.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_credential = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let cred: AuthCredentialWithPniZkc = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(cred);
        unsafe {
            *out_credential = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_credential = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_auth_credential_with_pni_presentation_get_aci_ciphertext(
    presentation: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if presentation.is_null() || out_buffer.is_null() || buffer_len != UUID_CIPHERTEXT_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pres = unsafe { &*presentation.cast::<AuthCredentialWithPniZkcPresentation>() };
        let ct = pres.aci_ciphertext();
        write_serialized_to_buffer(&ct, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_encrypt_aci(
    secret_params: *const c_void,
    aci_bytes: *const u8,
    aci_len: usize,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if secret_params.is_null()
        || aci_bytes.is_null()
        || aci_len != UUID_LEN
        || out_buffer.is_null()
        || buffer_len != UUID_CIPHERTEXT_LEN
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sp = unsafe { &*secret_params.cast::<GroupSecretParams>() };
        let aci_arr = unsafe {
            let slice = std::slice::from_raw_parts(aci_bytes, aci_len);
            let Ok(arr) = <[u8; UUID_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };
        let ct = sp.encrypt_service_id(ServiceId::Aci(Aci::from_uuid_bytes(aci_arr)));
        write_serialized_to_buffer(&ct, out_buffer, buffer_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_decrypt_aci(
    secret_params: *const c_void,
    ciphertext_bytes: *const u8,
    ciphertext_len: usize,
    out_aci_bytes: *mut u8,
    out_aci_len: usize,
) -> i32 {
    if secret_params.is_null()
        || ciphertext_bytes.is_null()
        || ciphertext_len != UUID_CIPHERTEXT_LEN
        || out_aci_bytes.is_null()
        || out_aci_len != UUID_LEN
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sp = unsafe { &*secret_params.cast::<GroupSecretParams>() };
        let slice = unsafe { std::slice::from_raw_parts(ciphertext_bytes, ciphertext_len) };
        let ct: zkgroup::groups::UuidCiphertext = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let service_id = match sp.decrypt_service_id(ct) {
            Ok(id) => id,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };
        let aci_bytes = match service_id {
            ServiceId::Aci(_) => service_id.raw_uuid().into_bytes(),
            _ => return STATUS_VERIFICATION_FAILURE,
        };
        let dst = unsafe { std::slice::from_raw_parts_mut(out_aci_bytes, out_aci_len) };
        dst.copy_from_slice(&aci_bytes);
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_get_blob_key(
    secret_params: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if secret_params.is_null() || out_buffer.is_null() || buffer_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let params = unsafe { &*secret_params.cast::<GroupSecretParams>() };

        let master_key = params.get_master_key();
        let mut master_key_bytes = zkgroup::serialize(&master_key);
        if master_key_bytes.len() != GROUP_MASTER_KEY_LEN {
            master_key_bytes.zeroize();
            return STATUS_PANIC;
        }

        let mut sho = Sho::new(GROUP_SECRET_PARAMS_DERIVE_LABEL, &master_key_bytes);
        let _group_id: [u8; GROUP_MASTER_KEY_LEN] = sho.squeeze_as_array();
        let mut blob_key: [u8; GROUP_MASTER_KEY_LEN] = sho.squeeze_as_array();

        unsafe {
            std::ptr::copy_nonoverlapping(blob_key.as_ptr(), out_buffer, GROUP_MASTER_KEY_LEN);
        }

        blob_key.zeroize();
        master_key_bytes.zeroize();

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[cfg(test)]
#[no_mangle]
pub extern "C" fn signal_zkgroup__test_only_panic(out_ptr: *mut *mut c_void) -> i32 {
    if out_ptr.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_ptr = std::ptr::null_mut();
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        panic!("intentional panic for test");
    }));

    match result {
        Ok(_) => STATUS_OK,
        Err(_) => {
            unsafe {
                *out_ptr = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_master_key_free(master_key: *mut c_void) {
    wipe_boxed_value(master_key.cast::<GroupMasterKey>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_free(secret_params: *mut c_void) {
    wipe_boxed_value(secret_params.cast::<GroupSecretParams>());
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_generate(
    randomness32: *const u8,
    randomness_len: usize,
    out_secret_params: *mut *mut c_void,
) -> i32 {
    if out_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_secret_params = std::ptr::null_mut();
    }

    if randomness32.is_null() || randomness_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let randomness = unsafe {
            let slice = std::slice::from_raw_parts(randomness32, randomness_len);
            let Ok(arr) = <[u8; GROUP_MASTER_KEY_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };

        let params = GroupSecretParams::generate(randomness);
        let boxed = Box::new(params);
        unsafe {
            *out_secret_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_secret_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_get_master_key(
    secret_params: *const c_void,
    out_master_key: *mut *mut c_void,
) -> i32 {
    if out_master_key.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_master_key = std::ptr::null_mut();
    }

    if secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let params = unsafe { &*secret_params.cast::<GroupSecretParams>() };
        let master_key = params.get_master_key();
        let boxed = Box::new(master_key);
        unsafe {
            *out_master_key = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_master_key = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_secret_params_derive_from_master_key(
    master_key: *const c_void,
    out_secret_params: *mut *mut c_void,
) -> i32 {
    if out_secret_params.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_secret_params = std::ptr::null_mut();
    }

    if master_key.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let mk = unsafe { &*master_key.cast::<GroupMasterKey>() };
        let params = GroupSecretParams::derive_from_master_key(*mk);
        let boxed = Box::new(params);
        unsafe {
            *out_secret_params = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_secret_params = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_master_key_serialize(
    master_key: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if master_key.is_null() || out_buffer.is_null() || buffer_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let mk = unsafe { &*master_key.cast::<GroupMasterKey>() };
        let mut serialized = zkgroup::serialize(mk);
        if serialized.len() != GROUP_MASTER_KEY_LEN {
            serialized.zeroize();
            return STATUS_PANIC;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(serialized.as_ptr(), out_buffer, GROUP_MASTER_KEY_LEN);
        }
        serialized.zeroize();
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_master_key_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_master_key: *mut *mut c_void,
) -> i32 {
    if out_master_key.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_master_key = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len != GROUP_MASTER_KEY_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let mk: GroupMasterKey = match zkgroup::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(mk);
        unsafe {
            *out_master_key = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_master_key = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

// SenderKeyRecord functions
// Note: signal_protocol_sender_key_record_new is intentionally removed.
// Creating an empty SenderKeyRecord requires access to private libsignal APIs.
// Use GroupSessionBuilder (signal_protocol_sender_key_distribution_message_create)
// to create valid SenderKeyRecords instead.

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_record_free(record: *mut c_void) {
    free_boxed_value(record.cast::<SenderKeyRecord>());
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_record_serialize_len(
    record: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if record.is_null() || out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let rec = unsafe { &*record.cast::<SenderKeyRecord>() };
        let serialized = rec.serialize();
        let serialized_bytes = match serialized {
            Ok(v) => v,
            Err(_) => return STATUS_PANIC,
        };
        unsafe {
            *out_len = serialized_bytes.len();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_record_serialize(
    record: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if record.is_null() || out_buffer.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let rec = unsafe { &*record.cast::<SenderKeyRecord>() };
        let serialized = rec.serialize();
        let serialized_bytes = match serialized {
            Ok(v) => v,
            Err(_) => return STATUS_PANIC,
        };
        if buffer_len < serialized_bytes.len() {
            return STATUS_INVALID_ARGUMENT;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(serialized_bytes.as_ptr(), out_buffer, serialized_bytes.len());
        }

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_record_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_record: *mut *mut c_void,
) -> i32 {
    if out_record.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_record = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let rec: SenderKeyRecord = match SenderKeyRecord::deserialize(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(rec);
        unsafe {
            *out_record = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_record = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

// SenderAddress functions
#[no_mangle]
pub extern "C" fn signal_protocol_sender_address_new(
    uuid_bytes: *const u8,
    uuid_len: usize,
    device_id: u32,
    out_address: *mut *mut c_void,
) -> i32 {
    if out_address.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_address = std::ptr::null_mut();
    }

    if uuid_bytes.is_null() || uuid_len != UUID_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let uuid_arr = unsafe {
            let slice = std::slice::from_raw_parts(uuid_bytes, uuid_len);
            let Ok(arr) = <[u8; UUID_LEN]>::try_from(slice) else {
                return STATUS_INVALID_ARGUMENT;
            };
            arr
        };

        let _aci = Aci::from_uuid_bytes(uuid_arr);
        let name = uuid::Uuid::from_bytes(uuid_arr).to_string();
        let device_id_obj = match libsignal_core::DeviceId::new(device_id as u8) {
            Ok(d) => d,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let address = ProtocolAddress::new(name, device_id_obj);
        let boxed = Box::new(address);
        unsafe {
            *out_address = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_address_name(
    address: *const c_void,
    out_uuid_bytes: *mut u8,
    out_uuid_len: usize,
) -> i32 {
    if address.is_null() || out_uuid_bytes.is_null() || out_uuid_len < UUID_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let addr = unsafe { &*(address as *const ProtocolAddress) };
        let name_str = addr.name();
        
        match uuid::Uuid::parse_str(name_str) {
            Ok(u) => {
                unsafe {
                    std::ptr::copy_nonoverlapping(u.as_bytes().as_ptr(), out_uuid_bytes, UUID_LEN);
                }
                STATUS_OK
            },
            Err(_) => STATUS_INVALID_ARGUMENT,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_address_device_id(
    address: *const c_void,
    out_device_id: *mut u32,
) -> i32 {
    if address.is_null() || out_device_id.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let addr = unsafe { &*(address as *const ProtocolAddress) };
        unsafe {
            *out_device_id = addr.device_id().into();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_address_free(address: *mut c_void) {
    free_boxed_value(address.cast::<ProtocolAddress>());
}

// SenderKeyDistributionMessage functions
#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_distribution_message_free(message: *mut c_void) {
    free_boxed_value(message.cast::<SenderKeyDistributionMessage>());
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_distribution_message_serialize_len(
    message: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if message.is_null() || out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let msg = unsafe { &*message.cast::<SenderKeyDistributionMessage>() };
        let serialized = msg.serialized();
        unsafe {
            *out_len = serialized.len();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_distribution_message_serialize(
    message: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if message.is_null() || out_buffer.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let msg = unsafe { &*message.cast::<SenderKeyDistributionMessage>() };
        let serialized = msg.serialized();
        if buffer_len < serialized.len() {
            return STATUS_INVALID_ARGUMENT;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(serialized.as_ptr(), out_buffer, serialized.len());
        }

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_distribution_message_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_message: *mut *mut c_void,
) -> i32 {
    if out_message.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_message = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let msg: SenderKeyDistributionMessage = match SenderKeyDistributionMessage::try_from(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(msg);
        unsafe {
            *out_message = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_message = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn signal_protocol_sender_key_distribution_message_create(
    vtable: *const SenderKeyStoreVTable,
    sender_address: *const c_void,
    distribution_id_bytes: *const u8,
    distribution_id_len: usize,
    out_message: *mut *mut c_void,
) -> i32 {
    if out_message.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    *out_message = std::ptr::null_mut();

    if vtable.is_null() || sender_address.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    if distribution_id_bytes.is_null() || distribution_id_len != UUID_LEN {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        use futures::executor::block_on;
        use rand::rngs::ThreadRng;

        // Create the FFI store wrapper
        let mut store = FfiSenderKeyStore::new(*vtable);

        // Get the ProtocolAddress
        let address = &*(sender_address as *const ProtocolAddress);

        // Parse the distribution_id UUID
        let distribution_id_bytes_slice = std::slice::from_raw_parts(distribution_id_bytes, distribution_id_len);
        let distribution_id = uuid::Uuid::from_bytes(
            distribution_id_bytes_slice.try_into().unwrap()
        );

        // Create a CSPRng for key generation
        let mut csprng = ThreadRng::default();

        // Block on the async call to create the distribution message
        match block_on(libsignal_protocol::create_sender_key_distribution_message(
            address,
            distribution_id,
            &mut store,
            &mut csprng,
        )) {
            Ok(msg) => {
                *out_message = Box::into_raw(Box::new(msg)) as *mut c_void;
                STATUS_OK
            },
            Err(_) => STATUS_VERIFICATION_FAILURE,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            *out_message = std::ptr::null_mut();
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn signal_protocol_sender_key_distribution_message_process(
    vtable: *const SenderKeyStoreVTable,
    sender_address: *const c_void,
    message: *const c_void,
) -> i32 {
    if vtable.is_null() || sender_address.is_null() || message.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        use futures::executor::block_on;

        // Create the FFI store wrapper
        let mut store = FfiSenderKeyStore::new(*vtable);

        // Get the ProtocolAddress and message
        let address = &*(sender_address as *const ProtocolAddress);
        let msg = &*(message as *const SenderKeyDistributionMessage);

        // Block on the async call to process the distribution message
        match block_on(libsignal_protocol::process_sender_key_distribution_message(
            address,
            msg,
            &mut store,
        )) {
            Ok(()) => STATUS_OK,
            Err(_) => STATUS_VERIFICATION_FAILURE,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

// SenderKeyMessage functions
#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_message_free(message: *mut c_void) {
    free_boxed_value(message.cast::<SenderKeyMessage>());
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_message_serialize_len(
    message: *const c_void,
    out_len: *mut usize,
) -> i32 {
    if message.is_null() || out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let msg = unsafe { &*message.cast::<SenderKeyMessage>() };
        let serialized = msg.serialized();
        unsafe {
            *out_len = serialized.len();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_message_serialize(
    message: *const c_void,
    out_buffer: *mut u8,
    buffer_len: usize,
) -> i32 {
    if message.is_null() || out_buffer.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let msg = unsafe { &*message.cast::<SenderKeyMessage>() };
        let serialized = msg.serialized();
        if buffer_len < serialized.len() {
            return STATUS_INVALID_ARGUMENT;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(serialized.as_ptr(), out_buffer, serialized.len());
        }

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_message_deserialize(
    bytes: *const u8,
    bytes_len: usize,
    out_message: *mut *mut c_void,
) -> i32 {
    if out_message.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    unsafe {
        *out_message = std::ptr::null_mut();
    }

    if bytes.is_null() || bytes_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(bytes, bytes_len) };
        let msg: SenderKeyMessage = match SenderKeyMessage::try_from(slice) {
            Ok(v) => v,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let boxed = Box::new(msg);
        unsafe {
            *out_message = Box::into_raw(boxed).cast::<c_void>();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_message = std::ptr::null_mut();
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_sender_key_message_get_key_id(
    message: *const c_void,
    out_key_id: *mut u32,
) -> i32 {
    if message.is_null() || out_key_id.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let msg = unsafe { &*message.cast::<SenderKeyMessage>() };
        // SenderKeyMessage has chain_id and iteration, not key_id
        // We'll return chain_id as a proxy for key_id
        let key_id = msg.chain_id();
        unsafe {
            *out_key_id = key_id;
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

// GroupCipher functions
#[no_mangle]
pub unsafe extern "C" fn signal_protocol_group_cipher_encrypt(
    vtable: *const SenderKeyStoreVTable,
    sender_address: *const c_void,
    distribution_id_bytes: *const u8,
    distribution_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out_message: *mut *mut c_void,
) -> i32 {
    if out_message.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    *out_message = std::ptr::null_mut();

    if vtable.is_null() || sender_address.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    if distribution_id_bytes.is_null() || distribution_id_len != UUID_LEN {
        return STATUS_INVALID_ARGUMENT;
    }
    if plaintext.is_null() || plaintext_len == 0 {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        use futures::executor::block_on;
        use rand::rngs::ThreadRng;

        // Create the FFI store wrapper
        let mut store = FfiSenderKeyStore::new(*vtable);

        // Get the ProtocolAddress
        let address = &*(sender_address as *const ProtocolAddress);

        // Parse the distribution_id UUID
        let distribution_id_bytes_slice = std::slice::from_raw_parts(distribution_id_bytes, distribution_id_len);
        let distribution_id = uuid::Uuid::from_bytes(
            distribution_id_bytes_slice.try_into().unwrap()
        );

        // Get the plaintext
        let plaintext_slice = std::slice::from_raw_parts(plaintext, plaintext_len);

        // Create a CSPRng for key generation
        let mut csprng = ThreadRng::default();

        // Block on the async call to encrypt
        match block_on(libsignal_protocol::group_encrypt(
            &mut store,
            address,
            distribution_id,
            plaintext_slice,
            &mut csprng,
        )) {
            Ok(msg) => {
                *out_message = Box::into_raw(Box::new(msg)) as *mut c_void;
                STATUS_OK
            },
            Err(_) => STATUS_VERIFICATION_FAILURE,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            *out_message = std::ptr::null_mut();
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn signal_protocol_group_cipher_decrypt(
    vtable: *const SenderKeyStoreVTable,
    sender_address: *const c_void,
    message: *const c_void,
    out_plaintext: *mut *mut u8,
    out_plaintext_len: *mut usize,
) -> i32 {
    if out_plaintext.is_null() || out_plaintext_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    *out_plaintext = std::ptr::null_mut();
    *out_plaintext_len = 0;

    if vtable.is_null() || sender_address.is_null() || message.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        use futures::executor::block_on;

        // Create the FFI store wrapper
        let mut store = FfiSenderKeyStore::new(*vtable);

        // Get the ProtocolAddress and message
        let address = &*(sender_address as *const ProtocolAddress);
        let msg = &*(message as *const SenderKeyMessage);

        // Serialize the message to get bytes for group_decrypt
        let msg_bytes = msg.serialized();

        // Block on the async call to decrypt
        match block_on(libsignal_protocol::group_decrypt(
            &msg_bytes,
            &mut store,
            address,
        )) {
            Ok(plaintext) => {
                // Allocate memory for the plaintext and copy it
                let layout = std::alloc::Layout::from_size_align(plaintext.len(), 1).unwrap();
                let plaintext_ptr = std::alloc::alloc(layout) as *mut u8;
                if plaintext_ptr.is_null() {
                    return STATUS_PANIC;
                }
                std::ptr::copy_nonoverlapping(plaintext.as_ptr(), plaintext_ptr, plaintext.len());
                *out_plaintext = plaintext_ptr;
                *out_plaintext_len = plaintext.len();
                STATUS_OK
            },
            Err(_) => STATUS_VERIFICATION_FAILURE,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            *out_plaintext = std::ptr::null_mut();
            *out_plaintext_len = 0;
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_protocol_group_cipher_free_plaintext(plaintext: *mut u8, len: usize) {
    if !plaintext.is_null() && len > 0 {
        unsafe {
            let layout = std::alloc::Layout::from_size_align(len, 1).unwrap();
            std::alloc::dealloc(plaintext, layout);
        }
    }
}

// Ed25519 cryptographic functions for Sealed Sender protocol

#[no_mangle]
pub extern "C" fn signal_crypto_ed25519_generate_key_pair(
    out_private_key: *mut u8,
    out_public_key: *mut u8,
) -> i32 {
    if out_private_key.is_null() || out_public_key.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut csprng = rng();
        let key_pair = KeyPair::generate(&mut csprng);

        let private_key_bytes = key_pair.private_key.serialize();
        let public_key_bytes = key_pair.public_key.public_key_bytes();

        if private_key_bytes.len() != ED25519_PRIVATE_KEY_LEN || public_key_bytes.len() != ED25519_PUBLIC_KEY_LEN {
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(private_key_bytes.as_ptr(), out_private_key, ED25519_PRIVATE_KEY_LEN);
            std::ptr::copy_nonoverlapping(public_key_bytes.as_ptr(), out_public_key, ED25519_PUBLIC_KEY_LEN);
        }

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_crypto_ed25519_sign(
    private_key_bytes: *const u8,
    message_bytes: *const u8,
    message_len: usize,
    out_signature: *mut u8,
) -> i32 {
    if private_key_bytes.is_null() || message_bytes.is_null() || out_signature.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let private_key_slice = unsafe { std::slice::from_raw_parts(private_key_bytes, ED25519_PRIVATE_KEY_LEN) };
        let message_slice = unsafe { std::slice::from_raw_parts(message_bytes, message_len) };

        let private_key = match PrivateKey::deserialize(private_key_slice) {
            Ok(key) => key,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let mut csprng = rng();
        let signature = match private_key.calculate_signature(message_slice, &mut csprng) {
            Ok(sig) => sig,
            Err(_) => return STATUS_PANIC,
        };

        if signature.len() != ED25519_SIGNATURE_LEN {
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(signature.as_ptr(), out_signature, ED25519_SIGNATURE_LEN);
        }

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_crypto_ed25519_verify(
    public_key_bytes: *const u8,
    message_bytes: *const u8,
    message_len: usize,
    signature_bytes: *const u8,
) -> i32 {
    if public_key_bytes.is_null() || message_bytes.is_null() || signature_bytes.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let public_key_slice = unsafe { std::slice::from_raw_parts(public_key_bytes, ED25519_PUBLIC_KEY_LEN) };
        let message_slice = unsafe { std::slice::from_raw_parts(message_bytes, message_len) };
        let signature_slice = unsafe { std::slice::from_raw_parts(signature_bytes, ED25519_SIGNATURE_LEN) };

        let public_key = match PublicKey::from_djb_public_key_bytes(public_key_slice) {
            Ok(key) => key,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        if public_key.verify_signature(message_slice, signature_slice) {
            STATUS_OK
        } else {
            STATUS_VERIFICATION_FAILURE
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

const X25519_KEY_LEN: usize = 32;
const KYBER1024_SECRET_KEY_LEN: usize = 3169;
const KYBER1024_PUBLIC_KEY_LEN: usize = 1569;
const KYBER1024_CIPHERTEXT_LEN: usize = 1569;
const KYBER1024_SHARED_SECRET_LEN: usize = 32;

#[no_mangle]
pub extern "C" fn signal_crypto_x25519_generate_key_pair(
    out_private_key: *mut u8,
    out_public_key: *mut u8,
) -> i32 {
    if out_private_key.is_null() || out_public_key.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut csprng = rng();
        let key_pair = KeyPair::generate(&mut csprng);
        let private_key_bytes = key_pair.private_key.serialize();
        let public_key_bytes = key_pair.public_key.public_key_bytes();

        if private_key_bytes.len() != X25519_KEY_LEN || public_key_bytes.len() != X25519_KEY_LEN {
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(private_key_bytes.as_ptr(), out_private_key, X25519_KEY_LEN);
            std::ptr::copy_nonoverlapping(public_key_bytes.as_ptr(), out_public_key, X25519_KEY_LEN);
        }

        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_crypto_x25519_calculate_agreement(
    private_key_bytes: *const u8,
    public_key_bytes: *const u8,
    out_shared_secret: *mut u8,
) -> i32 {
    if private_key_bytes.is_null() || public_key_bytes.is_null() || out_shared_secret.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let priv_slice = unsafe { std::slice::from_raw_parts(private_key_bytes, X25519_KEY_LEN) };
        let pub_slice = unsafe { std::slice::from_raw_parts(public_key_bytes, X25519_KEY_LEN) };

        let private_key = match PrivateKey::deserialize(priv_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let public_key = match PublicKey::from_djb_public_key_bytes(pub_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let mut shared = match private_key.calculate_agreement(&public_key) {
            Ok(s) => s,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        if shared.len() != X25519_KEY_LEN {
            shared.zeroize();
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(shared.as_ptr(), out_shared_secret, X25519_KEY_LEN);
        }
        shared.zeroize();
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_crypto_kyber1024_generate_key_pair(
    out_secret_key: *mut u8,
    secret_key_len: usize,
    out_public_key: *mut u8,
    public_key_len: usize,
) -> i32 {
    if out_secret_key.is_null()
        || out_public_key.is_null()
        || secret_key_len != KYBER1024_SECRET_KEY_LEN
        || public_key_len != KYBER1024_PUBLIC_KEY_LEN
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut csprng = rng();
        let kp = libsignal_protocol::kem::KeyPair::generate(
            libsignal_protocol::kem::KeyType::Kyber1024,
            &mut csprng,
        );
        let mut sk = kp.secret_key.serialize();
        let pk = kp.public_key.serialize();

        if sk.len() != KYBER1024_SECRET_KEY_LEN || pk.len() != KYBER1024_PUBLIC_KEY_LEN {
            sk.zeroize();
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(sk.as_ptr(), out_secret_key, KYBER1024_SECRET_KEY_LEN);
            std::ptr::copy_nonoverlapping(pk.as_ptr(), out_public_key, KYBER1024_PUBLIC_KEY_LEN);
        }
        sk.zeroize();
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_crypto_kyber1024_encapsulate(
    public_key_bytes: *const u8,
    public_key_len: usize,
    out_ciphertext: *mut u8,
    ciphertext_len: usize,
    out_shared_secret: *mut u8,
    shared_secret_len: usize,
) -> i32 {
    if public_key_bytes.is_null()
        || out_ciphertext.is_null()
        || out_shared_secret.is_null()
        || public_key_len != KYBER1024_PUBLIC_KEY_LEN
        || ciphertext_len != KYBER1024_CIPHERTEXT_LEN
        || shared_secret_len != KYBER1024_SHARED_SECRET_LEN
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let pk_slice = unsafe { std::slice::from_raw_parts(public_key_bytes, public_key_len) };
        let pk = match libsignal_protocol::kem::PublicKey::deserialize(pk_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let mut csprng = rng();
        let (mut ss, ct) = match pk.encapsulate(&mut csprng) {
            Ok(pair) => pair,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        if ct.len() != KYBER1024_CIPHERTEXT_LEN || ss.len() != KYBER1024_SHARED_SECRET_LEN {
            ss.zeroize();
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(ct.as_ptr(), out_ciphertext, KYBER1024_CIPHERTEXT_LEN);
            std::ptr::copy_nonoverlapping(ss.as_ptr(), out_shared_secret, KYBER1024_SHARED_SECRET_LEN);
        }
        ss.zeroize();
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_crypto_kyber1024_decapsulate(
    secret_key_bytes: *const u8,
    secret_key_len: usize,
    ciphertext_bytes: *const u8,
    ciphertext_len: usize,
    out_shared_secret: *mut u8,
    shared_secret_len: usize,
) -> i32 {
    if secret_key_bytes.is_null()
        || ciphertext_bytes.is_null()
        || out_shared_secret.is_null()
        || secret_key_len != KYBER1024_SECRET_KEY_LEN
        || ciphertext_len != KYBER1024_CIPHERTEXT_LEN
        || shared_secret_len != KYBER1024_SHARED_SECRET_LEN
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sk_slice = unsafe { std::slice::from_raw_parts(secret_key_bytes, secret_key_len) };
        let ct_slice = unsafe { std::slice::from_raw_parts(ciphertext_bytes, ciphertext_len) };
        let sk = match libsignal_protocol::kem::SecretKey::deserialize(sk_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let ct_boxed = ct_slice.to_vec().into_boxed_slice();
        let mut ss = match sk.decapsulate(&ct_boxed) {
            Ok(s) => s,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        if ss.len() != KYBER1024_SHARED_SECRET_LEN {
            ss.zeroize();
            return STATUS_PANIC;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(ss.as_ptr(), out_shared_secret, KYBER1024_SHARED_SECRET_LEN);
        }
        ss.zeroize();
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

// =============================================================================
// GroupSendEndorsement (Signal Groups V2 / Multi-Recipient Message Authorization)
// =============================================================================

fn write_owned_bytes_out(
    bytes: Vec<u8>,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed) as *mut u8;
    unsafe {
        *out_ptr = ptr;
        *out_len = len;
    }
    STATUS_OK
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
        let mut boxed = Box::from_raw(slice_ptr);
        boxed.zeroize();
        drop(boxed);
    }));
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsement_default_expiration(
    current_time_epoch_seconds: u64,
    out_expiration_epoch_seconds: *mut u64,
) -> i32 {
    if out_expiration_epoch_seconds.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let expiration = zkgroup::groups::GroupSendEndorsementsResponse::default_expiration(
            Timestamp::from_epoch_seconds(current_time_epoch_seconds),
        );
        unsafe {
            *out_expiration_epoch_seconds = expiration.epoch_seconds();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsements_issue(
    server_secret_params: *const c_void,
    member_uuid_ciphertexts_concat: *const u8,
    member_count: usize,
    expiration_epoch_seconds: u64,
    randomness32: *const u8,
    randomness_len: usize,
    out_response_bytes: *mut *mut u8,
    out_response_len: *mut usize,
) -> i32 {
    if !out_response_bytes.is_null() {
        unsafe { *out_response_bytes = std::ptr::null_mut(); }
    }
    if !out_response_len.is_null() {
        unsafe { *out_response_len = 0; }
    }

    if server_secret_params.is_null()
        || member_uuid_ciphertexts_concat.is_null()
        || member_count == 0
        || randomness32.is_null()
        || randomness_len != GROUP_MASTER_KEY_LEN
        || out_response_bytes.is_null()
        || out_response_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let server_params = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        let total_ct_len = match member_count.checked_mul(UUID_CIPHERTEXT_LEN) {
            Some(v) => v,
            None => return STATUS_INVALID_ARGUMENT,
        };
        let ct_concat = unsafe { std::slice::from_raw_parts(member_uuid_ciphertexts_concat, total_ct_len) };
        let mut ciphertexts = Vec::with_capacity(member_count);
        for chunk in ct_concat.chunks_exact(UUID_CIPHERTEXT_LEN) {
            match zkgroup::deserialize::<zkgroup::groups::UuidCiphertext>(chunk) {
                Ok(ct) => ciphertexts.push(ct),
                Err(_) => return STATUS_DESERIALIZATION_FAILURE,
            }
        }

        let mut rand_arr = [0u8; 32];
        let rand_slice = unsafe { std::slice::from_raw_parts(randomness32, 32) };
        rand_arr.copy_from_slice(rand_slice);

        let key_pair = zkgroup::groups::GroupSendDerivedKeyPair::for_expiration(
            Timestamp::from_epoch_seconds(expiration_epoch_seconds),
            server_params,
        );
        let response = zkgroup::groups::GroupSendEndorsementsResponse::issue(
            ciphertexts,
            &key_pair,
            rand_arr,
        );
        rand_arr.zeroize();

        let serialized = zkgroup::serialize(&response);
        write_owned_bytes_out(serialized, out_response_bytes, out_response_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_response_bytes = std::ptr::null_mut();
                *out_response_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsements_response_get_expiration(
    response_bytes: *const u8,
    response_len: usize,
    out_expiration_epoch_seconds: *mut u64,
) -> i32 {
    if response_bytes.is_null() || response_len == 0 || out_expiration_epoch_seconds.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(response_bytes, response_len) };
        let response = match zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsementsResponse>(slice) {
            Ok(r) => r,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        unsafe {
            *out_expiration_epoch_seconds = response.expiration().epoch_seconds();
        }
        STATUS_OK
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsements_receive(
    response_bytes: *const u8,
    response_len: usize,
    member_acis_concat16: *const u8,
    member_count: usize,
    now_epoch_seconds: u64,
    group_secret_params: *const c_void,
    server_public_params: *const c_void,
    out_endorsements_concat: *mut *mut u8,
    out_total_len: *mut usize,
    out_endorsement_len: *mut usize,
) -> i32 {
    if !out_endorsements_concat.is_null() {
        unsafe { *out_endorsements_concat = std::ptr::null_mut(); }
    }
    if !out_total_len.is_null() {
        unsafe { *out_total_len = 0; }
    }
    if !out_endorsement_len.is_null() {
        unsafe { *out_endorsement_len = 0; }
    }

    if response_bytes.is_null()
        || response_len == 0
        || member_acis_concat16.is_null()
        || member_count == 0
        || group_secret_params.is_null()
        || server_public_params.is_null()
        || out_endorsements_concat.is_null()
        || out_total_len.is_null()
        || out_endorsement_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(response_bytes, response_len) };
        let response = match zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsementsResponse>(slice) {
            Ok(r) => r,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let total_aci_len = match member_count.checked_mul(UUID_LEN) {
            Some(v) => v,
            None => return STATUS_INVALID_ARGUMENT,
        };
        let aci_concat = unsafe { std::slice::from_raw_parts(member_acis_concat16, total_aci_len) };
        let mut service_ids = Vec::with_capacity(member_count);
        for chunk in aci_concat.chunks_exact(UUID_LEN) {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(chunk);
            service_ids.push(ServiceId::Aci(Aci::from_uuid_bytes(arr)));
        }

        let group_params = unsafe { &*group_secret_params.cast::<GroupSecretParams>() };
        let server_pub = unsafe { &*server_public_params.cast::<ServerPublicParams>() };

        let received = match response.receive_with_service_ids_single_threaded(
            service_ids,
            Timestamp::from_epoch_seconds(now_epoch_seconds),
            group_params,
            server_pub,
        ) {
            Ok(r) => r,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        if received.len() != member_count {
            return STATUS_VERIFICATION_FAILURE;
        }

        let mut concat = Vec::new();
        let mut single_len: usize = 0;
        for item in received {
            let bytes = zkgroup::serialize(&item.compressed);
            if single_len == 0 {
                single_len = bytes.len();
            } else if bytes.len() != single_len {
                return STATUS_PANIC;
            }
            concat.extend_from_slice(&bytes);
        }

        unsafe {
            *out_endorsement_len = single_len;
        }
        write_owned_bytes_out(concat, out_endorsements_concat, out_total_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_endorsements_concat = std::ptr::null_mut();
                *out_total_len = 0;
                *out_endorsement_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsement_combine(
    endorsements_concat: *const u8,
    endorsement_len: usize,
    count: usize,
    out_combined_bytes: *mut *mut u8,
    out_combined_len: *mut usize,
) -> i32 {
    if !out_combined_bytes.is_null() {
        unsafe { *out_combined_bytes = std::ptr::null_mut(); }
    }
    if !out_combined_len.is_null() {
        unsafe { *out_combined_len = 0; }
    }

    if endorsements_concat.is_null()
        || endorsement_len == 0
        || count == 0
        || out_combined_bytes.is_null()
        || out_combined_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let total_len = match endorsement_len.checked_mul(count) {
            Some(v) => v,
            None => return STATUS_INVALID_ARGUMENT,
        };
        let concat = unsafe { std::slice::from_raw_parts(endorsements_concat, total_len) };
        let mut parsed = Vec::with_capacity(count);
        for chunk in concat.chunks_exact(endorsement_len) {
            match zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsement>(chunk) {
                Ok(e) => parsed.push(e),
                Err(_) => return STATUS_DESERIALIZATION_FAILURE,
            }
        }

        let combined = zkgroup::groups::GroupSendEndorsement::combine(parsed);
        let serialized = zkgroup::serialize(&combined);
        write_owned_bytes_out(serialized, out_combined_bytes, out_combined_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_combined_bytes = std::ptr::null_mut();
                *out_combined_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsement_remove(
    combined_bytes: *const u8,
    combined_len: usize,
    to_remove_bytes: *const u8,
    to_remove_len: usize,
    out_result_bytes: *mut *mut u8,
    out_result_len: *mut usize,
) -> i32 {
    if !out_result_bytes.is_null() {
        unsafe { *out_result_bytes = std::ptr::null_mut(); }
    }
    if !out_result_len.is_null() {
        unsafe { *out_result_len = 0; }
    }

    if combined_bytes.is_null()
        || combined_len == 0
        || to_remove_bytes.is_null()
        || to_remove_len == 0
        || out_result_bytes.is_null()
        || out_result_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let combined_slice = unsafe { std::slice::from_raw_parts(combined_bytes, combined_len) };
        let remove_slice = unsafe { std::slice::from_raw_parts(to_remove_bytes, to_remove_len) };

        let combined = match zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsement>(combined_slice) {
            Ok(e) => e,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let to_remove = match zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsement>(remove_slice) {
            Ok(e) => e,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let updated = combined.remove(&to_remove);
        let serialized = zkgroup::serialize(&updated);
        write_owned_bytes_out(serialized, out_result_bytes, out_result_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_result_bytes = std::ptr::null_mut();
                *out_result_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_endorsement_to_full_token(
    endorsement_bytes: *const u8,
    endorsement_len: usize,
    group_secret_params: *const c_void,
    expiration_epoch_seconds: u64,
    out_token_bytes: *mut *mut u8,
    out_token_len: *mut usize,
) -> i32 {
    if !out_token_bytes.is_null() {
        unsafe { *out_token_bytes = std::ptr::null_mut(); }
    }
    if !out_token_len.is_null() {
        unsafe { *out_token_len = 0; }
    }

    if endorsement_bytes.is_null()
        || endorsement_len == 0
        || group_secret_params.is_null()
        || out_token_bytes.is_null()
        || out_token_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(endorsement_bytes, endorsement_len) };
        let endorsement = match zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsement>(slice) {
            Ok(e) => e,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let group_params = unsafe { &*group_secret_params.cast::<GroupSecretParams>() };
        let full_token = endorsement
            .to_token(group_params)
            .into_full_token(Timestamp::from_epoch_seconds(expiration_epoch_seconds));
        let serialized = zkgroup::serialize(&full_token);
        write_owned_bytes_out(serialized, out_token_bytes, out_token_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_token_bytes = std::ptr::null_mut();
                *out_token_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_zkgroup_group_send_full_token_verify(
    full_token_bytes: *const u8,
    full_token_len: usize,
    recipient_acis_concat16: *const u8,
    recipient_count: usize,
    now_epoch_seconds: u64,
    server_secret_params: *const c_void,
) -> i32 {
    if full_token_bytes.is_null()
        || full_token_len == 0
        || recipient_acis_concat16.is_null()
        || recipient_count == 0
        || server_secret_params.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(full_token_bytes, full_token_len) };
        let full_token = match zkgroup::deserialize::<zkgroup::groups::GroupSendFullToken>(slice) {
            Ok(t) => t,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let total_aci_len = match recipient_count.checked_mul(UUID_LEN) {
            Some(v) => v,
            None => return STATUS_INVALID_ARGUMENT,
        };
        let aci_concat = unsafe { std::slice::from_raw_parts(recipient_acis_concat16, total_aci_len) };
        let mut service_ids = Vec::with_capacity(recipient_count);
        for chunk in aci_concat.chunks_exact(UUID_LEN) {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(chunk);
            service_ids.push(ServiceId::Aci(Aci::from_uuid_bytes(arr)));
        }

        let server_params = unsafe { &*server_secret_params.cast::<ServerSecretParams>() };
        let key_pair = zkgroup::groups::GroupSendDerivedKeyPair::for_expiration(
            full_token.expiration(),
            server_params,
        );

        match full_token.verify(
            service_ids,
            Timestamp::from_epoch_seconds(now_epoch_seconds),
            &key_pair,
        ) {
            Ok(()) => STATUS_OK,
            Err(_) => STATUS_VERIFICATION_FAILURE,
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => STATUS_PANIC,
    }
}

// ---------------------------------------------------------------------------
// Sealed Sender v1 (0x11) & v2 Multi-Recipient (0x23) backed by libsignal-protocol
// ---------------------------------------------------------------------------

struct SealedSenderIdentityStore {
    identity_pair: libsignal_protocol::IdentityKeyPair,
    remote_identities: std::collections::HashMap<String, libsignal_protocol::IdentityKey>,
}

#[async_trait::async_trait(?Send)]
impl libsignal_protocol::IdentityKeyStore for SealedSenderIdentityStore {
    async fn get_identity_key_pair(
        &self,
    ) -> Result<libsignal_protocol::IdentityKeyPair, libsignal_protocol::SignalProtocolError> {
        Ok(self.identity_pair)
    }

    async fn get_local_registration_id(
        &self,
    ) -> Result<u32, libsignal_protocol::SignalProtocolError> {
        Ok(1)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &libsignal_protocol::IdentityKey,
    ) -> Result<libsignal_protocol::IdentityChange, libsignal_protocol::SignalProtocolError> {
        let prev = self
            .remote_identities
            .insert(address.name().to_owned(), *identity);
        Ok(match prev {
            Some(old) if old != *identity => libsignal_protocol::IdentityChange::ReplacedExisting,
            _ => libsignal_protocol::IdentityChange::NewOrUnchanged,
        })
    }

    async fn is_trusted_identity(
        &self,
        _address: &ProtocolAddress,
        _identity: &libsignal_protocol::IdentityKey,
        _direction: libsignal_protocol::Direction,
    ) -> Result<bool, libsignal_protocol::SignalProtocolError> {
        Ok(true)
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<libsignal_protocol::IdentityKey>, libsignal_protocol::SignalProtocolError>
    {
        Ok(self.remote_identities.get(address.name()).copied())
    }
}

fn build_session_record_with_remote_registration_id(
    reg_id: u32,
) -> Result<libsignal_protocol::SessionRecord, libsignal_protocol::SignalProtocolError> {
    // SessionStructure { uint32 remote_registration_id = 10; }
    let mut session_bytes = Vec::with_capacity(6);
    session_bytes.push((10u8 << 3) | 0u8);
    let mut v = reg_id;
    while v >= 0x80 {
        session_bytes.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    session_bytes.push(v as u8);

    // RecordStructure { SessionStructure current_session = 1; }
    let mut record_bytes = Vec::with_capacity(2 + session_bytes.len());
    record_bytes.push((1u8 << 3) | 2u8);
    record_bytes.push(session_bytes.len() as u8);
    record_bytes.extend_from_slice(&session_bytes);

    libsignal_protocol::SessionRecord::deserialize(&record_bytes)
}

#[no_mangle]
pub extern "C" fn signal_sealed_sender_create_server_certificate(
    key_id: u32,
    server_public_key_32: *const u8,
    trust_root_private_key_32: *const u8,
    out_bytes: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if !out_bytes.is_null() {
        unsafe { *out_bytes = std::ptr::null_mut(); }
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0; }
    }

    if server_public_key_32.is_null()
        || trust_root_private_key_32.is_null()
        || out_bytes.is_null()
        || out_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let server_pub_slice = unsafe { std::slice::from_raw_parts(server_public_key_32, 32) };
        let root_priv_slice = unsafe { std::slice::from_raw_parts(trust_root_private_key_32, 32) };

        let server_pub = match PublicKey::from_djb_public_key_bytes(server_pub_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let root_priv = match PrivateKey::deserialize(root_priv_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let mut csprng = rng();
        let cert = match libsignal_protocol::ServerCertificate::new(
            key_id,
            server_pub,
            &root_priv,
            &mut csprng,
        ) {
            Ok(c) => c,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let serialized = match cert.serialized() {
            Ok(s) => s.to_vec(),
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        write_owned_bytes_out(serialized, out_bytes, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_bytes = std::ptr::null_mut();
                *out_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_sealed_sender_create_sender_certificate(
    sender_aci_16: *const u8,
    sender_device_id: u32,
    sender_identity_key_32: *const u8,
    expires_at_unix_ms: u64,
    server_cert_bytes: *const u8,
    server_cert_len: usize,
    server_private_key_32: *const u8,
    out_bytes: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if !out_bytes.is_null() {
        unsafe { *out_bytes = std::ptr::null_mut(); }
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0; }
    }

    if sender_aci_16.is_null()
        || sender_identity_key_32.is_null()
        || server_cert_bytes.is_null()
        || server_cert_len == 0
        || server_private_key_32.is_null()
        || out_bytes.is_null()
        || out_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let aci_slice = unsafe { std::slice::from_raw_parts(sender_aci_16, UUID_LEN) };
        let mut aci_arr = [0u8; UUID_LEN];
        aci_arr.copy_from_slice(aci_slice);
        let sender_uuid = ServiceId::Aci(Aci::from_uuid_bytes(aci_arr)).service_id_string();

        let device_id_u8 = match u8::try_from(sender_device_id) {
            Ok(v) => v,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let device_id = match libsignal_protocol::DeviceId::new(device_id_u8) {
            Ok(d) => d,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let sender_ik_slice = unsafe { std::slice::from_raw_parts(sender_identity_key_32, 32) };
        let sender_ik = match PublicKey::from_djb_public_key_bytes(sender_ik_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let server_cert_slice =
            unsafe { std::slice::from_raw_parts(server_cert_bytes, server_cert_len) };
        let server_cert = match libsignal_protocol::ServerCertificate::deserialize(server_cert_slice)
        {
            Ok(c) => c,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let server_priv_slice = unsafe { std::slice::from_raw_parts(server_private_key_32, 32) };
        let server_priv = match PrivateKey::deserialize(server_priv_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let mut csprng = rng();
        let sender_cert = match libsignal_protocol::SenderCertificate::new(
            sender_uuid,
            None,
            sender_ik,
            device_id,
            libsignal_protocol::Timestamp::from_epoch_millis(expires_at_unix_ms),
            server_cert,
            &server_priv,
            &mut csprng,
        ) {
            Ok(c) => c,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let serialized = match sender_cert.serialized() {
            Ok(s) => s.to_vec(),
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        write_owned_bytes_out(serialized, out_bytes, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_bytes = std::ptr::null_mut();
                *out_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_sealed_sender_encrypt_v1(
    sender_private_key_32: *const u8,
    recipient_identity_key_32: *const u8,
    sender_cert_bytes: *const u8,
    sender_cert_len: usize,
    message_type: u8,
    content_hint: u32,
    inner_ciphertext: *const u8,
    inner_ciphertext_len: usize,
    group_id: *const u8,
    group_id_len: usize,
    out_bytes: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if !out_bytes.is_null() {
        unsafe { *out_bytes = std::ptr::null_mut(); }
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0; }
    }

    if sender_private_key_32.is_null()
        || recipient_identity_key_32.is_null()
        || sender_cert_bytes.is_null()
        || sender_cert_len == 0
        || (inner_ciphertext_len > 0 && inner_ciphertext.is_null())
        || (group_id_len > 0 && group_id.is_null())
        || out_bytes.is_null()
        || out_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sender_priv_slice = unsafe { std::slice::from_raw_parts(sender_private_key_32, 32) };
        let sender_priv = match PrivateKey::deserialize(sender_priv_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let sender_pub = match sender_priv.public_key() {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let identity_pair = libsignal_protocol::IdentityKeyPair::new(
            libsignal_protocol::IdentityKey::new(sender_pub),
            sender_priv,
        );

        let recip_ik_slice = unsafe { std::slice::from_raw_parts(recipient_identity_key_32, 32) };
        let recip_ik = match PublicKey::from_djb_public_key_bytes(recip_ik_slice) {
            Ok(k) => libsignal_protocol::IdentityKey::new(k),
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let sender_cert_slice =
            unsafe { std::slice::from_raw_parts(sender_cert_bytes, sender_cert_len) };
        let sender_cert = match libsignal_protocol::SenderCertificate::deserialize(sender_cert_slice)
        {
            Ok(c) => c,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let msg_type = match libsignal_protocol::CiphertextMessageType::try_from(message_type) {
            Ok(t) => t,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let hint = libsignal_protocol::ContentHint::from(content_hint);

        let ct_vec = if inner_ciphertext_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(inner_ciphertext, inner_ciphertext_len) }.to_vec()
        };
        let opt_group_id = if group_id_len == 0 {
            None
        } else {
            Some(unsafe { std::slice::from_raw_parts(group_id, group_id_len) }.to_vec())
        };

        let usmc = match libsignal_protocol::UnidentifiedSenderMessageContent::new(
            msg_type,
            sender_cert,
            ct_vec,
            hint,
            opt_group_id,
        ) {
            Ok(u) => u,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let dest_addr = ProtocolAddress::new(
            "recipient".to_owned(),
            libsignal_protocol::DeviceId::new(1).expect("valid device id"),
        );
        let mut remote_identities = std::collections::HashMap::new();
        remote_identities.insert("recipient".to_owned(), recip_ik);
        let store = SealedSenderIdentityStore {
            identity_pair,
            remote_identities,
        };

        let mut csprng = rng();
        let sealed = match futures::executor::block_on(
            libsignal_protocol::sealed_sender_encrypt_from_usmc(
                &dest_addr,
                &usmc,
                &store,
                &mut csprng,
            ),
        ) {
            Ok(b) => b,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        write_owned_bytes_out(sealed, out_bytes, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_bytes = std::ptr::null_mut();
                *out_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_sealed_sender_multi_recipient_encrypt(
    sender_private_key_32: *const u8,
    recipient_acis_concat16: *const u8,
    recipient_device_ids: *const u8,
    recipient_registration_ids: *const u16,
    recipient_identity_keys_concat32: *const u8,
    recipient_count: usize,
    excluded_acis_concat16: *const u8,
    excluded_count: usize,
    sender_cert_bytes: *const u8,
    sender_cert_len: usize,
    message_type: u8,
    content_hint: u32,
    inner_ciphertext: *const u8,
    inner_ciphertext_len: usize,
    group_id: *const u8,
    group_id_len: usize,
    out_bytes: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if !out_bytes.is_null() {
        unsafe { *out_bytes = std::ptr::null_mut(); }
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0; }
    }

    if sender_private_key_32.is_null()
        || (recipient_count > 0
            && (recipient_acis_concat16.is_null()
                || recipient_device_ids.is_null()
                || recipient_registration_ids.is_null()
                || recipient_identity_keys_concat32.is_null()))
        || (recipient_count == 0 && excluded_count == 0)
        || (excluded_count > 0 && excluded_acis_concat16.is_null())
        || sender_cert_bytes.is_null()
        || sender_cert_len == 0
        || (inner_ciphertext_len > 0 && inner_ciphertext.is_null())
        || (group_id_len > 0 && group_id.is_null())
        || out_bytes.is_null()
        || out_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let sender_priv_slice = unsafe { std::slice::from_raw_parts(sender_private_key_32, 32) };
        let sender_priv = match PrivateKey::deserialize(sender_priv_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let sender_pub = match sender_priv.public_key() {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let identity_pair = libsignal_protocol::IdentityKeyPair::new(
            libsignal_protocol::IdentityKey::new(sender_pub),
            sender_priv,
        );

        let sender_cert_slice =
            unsafe { std::slice::from_raw_parts(sender_cert_bytes, sender_cert_len) };
        let sender_cert = match libsignal_protocol::SenderCertificate::deserialize(sender_cert_slice)
        {
            Ok(c) => c,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let msg_type = match libsignal_protocol::CiphertextMessageType::try_from(message_type) {
            Ok(t) => t,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let hint = libsignal_protocol::ContentHint::from(content_hint);

        let ct_vec = if inner_ciphertext_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(inner_ciphertext, inner_ciphertext_len) }.to_vec()
        };
        let opt_group_id = if group_id_len == 0 {
            None
        } else {
            Some(unsafe { std::slice::from_raw_parts(group_id, group_id_len) }.to_vec())
        };

        let usmc = match libsignal_protocol::UnidentifiedSenderMessageContent::new(
            msg_type,
            sender_cert,
            ct_vec,
            hint,
            opt_group_id,
        ) {
            Ok(u) => u,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let mut addresses = Vec::with_capacity(recipient_count);
        let mut sessions = Vec::with_capacity(recipient_count);
        let mut remote_identities = std::collections::HashMap::with_capacity(recipient_count);

        if recipient_count > 0 {
            let aci_total = match recipient_count.checked_mul(UUID_LEN) {
                Some(v) => v,
                None => return STATUS_INVALID_ARGUMENT,
            };
            let ik_total = match recipient_count.checked_mul(32) {
                Some(v) => v,
                None => return STATUS_INVALID_ARGUMENT,
            };

            let acis = unsafe { std::slice::from_raw_parts(recipient_acis_concat16, aci_total) };
            let dev_ids = unsafe { std::slice::from_raw_parts(recipient_device_ids, recipient_count) };
            let reg_ids =
                unsafe { std::slice::from_raw_parts(recipient_registration_ids, recipient_count) };
            let iks =
                unsafe { std::slice::from_raw_parts(recipient_identity_keys_concat32, ik_total) };

            for i in 0..recipient_count {
                let mut aci_arr = [0u8; UUID_LEN];
                aci_arr.copy_from_slice(&acis[i * UUID_LEN..(i + 1) * UUID_LEN]);
                let name = ServiceId::Aci(Aci::from_uuid_bytes(aci_arr)).service_id_string();

                let dev_id = match libsignal_protocol::DeviceId::new(dev_ids[i]) {
                    Ok(d) => d,
                    Err(_) => return STATUS_INVALID_ARGUMENT,
                };
                let ik = match PublicKey::from_djb_public_key_bytes(&iks[i * 32..(i + 1) * 32]) {
                    Ok(k) => libsignal_protocol::IdentityKey::new(k),
                    Err(_) => return STATUS_INVALID_ARGUMENT,
                };
                let session =
                    match build_session_record_with_remote_registration_id(u32::from(reg_ids[i])) {
                        Ok(s) => s,
                        Err(_) => return STATUS_INVALID_ARGUMENT,
                    };

                remote_identities.insert(name.clone(), ik);
                addresses.push(ProtocolAddress::new(name, dev_id));
                sessions.push(session);
            }
        }

        let mut excluded = Vec::with_capacity(excluded_count);
        if excluded_count > 0 {
            let excl_total = match excluded_count.checked_mul(UUID_LEN) {
                Some(v) => v,
                None => return STATUS_INVALID_ARGUMENT,
            };
            let excl_acis =
                unsafe { std::slice::from_raw_parts(excluded_acis_concat16, excl_total) };
            for chunk in excl_acis.chunks_exact(UUID_LEN) {
                let mut arr = [0u8; UUID_LEN];
                arr.copy_from_slice(chunk);
                excluded.push(ServiceId::Aci(Aci::from_uuid_bytes(arr)));
            }
        }

        let addr_refs: Vec<&ProtocolAddress> = addresses.iter().collect();
        let sess_refs: Vec<&libsignal_protocol::SessionRecord> = sessions.iter().collect();
        let store = SealedSenderIdentityStore {
            identity_pair,
            remote_identities,
        };

        let mut csprng = rng();
        let mrm = match futures::executor::block_on(
            libsignal_protocol::sealed_sender_multi_recipient_encrypt(
                &addr_refs,
                &sess_refs,
                excluded,
                &usmc,
                &store,
                &mut csprng,
            ),
        ) {
            Ok(b) => b,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        write_owned_bytes_out(mrm, out_bytes, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_bytes = std::ptr::null_mut();
                *out_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_sealed_sender_parse_and_slice_mrm(
    mrm_bytes: *const u8,
    mrm_len: usize,
    out_bytes: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if !out_bytes.is_null() {
        unsafe { *out_bytes = std::ptr::null_mut(); }
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0; }
    }

    if mrm_bytes.is_null() || mrm_len == 0 || out_bytes.is_null() || out_len.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = unsafe { std::slice::from_raw_parts(mrm_bytes, mrm_len) };
        let parsed = match libsignal_protocol::SealedSenderV2SentMessage::parse(slice) {
            Ok(p) => p,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let mut buf = Vec::new();
        buf.extend_from_slice(&(parsed.recipients.len() as u32).to_be_bytes());

        for (service_id, recipient) in &parsed.recipients {
            let aci_bytes = service_id.raw_uuid().into_bytes();
            buf.extend_from_slice(&aci_bytes);
            buf.extend_from_slice(&(recipient.devices.len() as u32).to_be_bytes());
            for (dev_id, reg_id) in &recipient.devices {
                buf.push(u8::from(*dev_id));
                buf.extend_from_slice(&reg_id.to_be_bytes());
            }

            if recipient.devices.is_empty() {
                buf.extend_from_slice(&0u32.to_be_bytes());
            } else {
                let parts = parsed.received_message_parts_for_recipient(recipient);
                let total_len: usize = parts.as_ref().iter().map(|p| p.len()).sum();
                buf.extend_from_slice(&(total_len as u32).to_be_bytes());
                for part in parts.as_ref() {
                    buf.extend_from_slice(part);
                }
            }
        }

        write_owned_bytes_out(buf, out_bytes, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_bytes = std::ptr::null_mut();
                *out_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[no_mangle]
pub extern "C" fn signal_sealed_sender_decrypt(
    recipient_private_key_32: *const u8,
    trust_root_public_key_32: *const u8,
    validation_time_unix_ms: u64,
    sealed_bytes: *const u8,
    sealed_len: usize,
    out_bytes: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if !out_bytes.is_null() {
        unsafe { *out_bytes = std::ptr::null_mut(); }
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0; }
    }

    if recipient_private_key_32.is_null()
        || trust_root_public_key_32.is_null()
        || sealed_bytes.is_null()
        || sealed_len == 0
        || out_bytes.is_null()
        || out_len.is_null()
    {
        return STATUS_INVALID_ARGUMENT;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let recip_priv_slice = unsafe { std::slice::from_raw_parts(recipient_private_key_32, 32) };
        let recip_priv = match PrivateKey::deserialize(recip_priv_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let recip_pub = match recip_priv.public_key() {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };
        let identity_pair = libsignal_protocol::IdentityKeyPair::new(
            libsignal_protocol::IdentityKey::new(recip_pub),
            recip_priv,
        );

        let trust_root_slice = unsafe { std::slice::from_raw_parts(trust_root_public_key_32, 32) };
        let trust_root = match PublicKey::from_djb_public_key_bytes(trust_root_slice) {
            Ok(k) => k,
            Err(_) => return STATUS_INVALID_ARGUMENT,
        };

        let store = SealedSenderIdentityStore {
            identity_pair,
            remote_identities: std::collections::HashMap::new(),
        };

        let sealed_slice = unsafe { std::slice::from_raw_parts(sealed_bytes, sealed_len) };
        let usmc = match futures::executor::block_on(
            libsignal_protocol::sealed_sender_decrypt_to_usmc(sealed_slice, &store),
        ) {
            Ok(u) => u,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };

        let sender = match usmc.sender() {
            Ok(s) => s,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let valid = match sender.validate(
            &trust_root,
            libsignal_protocol::Timestamp::from_epoch_millis(validation_time_unix_ms),
        ) {
            Ok(v) => v,
            Err(_) => return STATUS_VERIFICATION_FAILURE,
        };
        if !valid {
            return STATUS_VERIFICATION_FAILURE;
        }

        let sender_uuid_str = match sender.sender_uuid() {
            Ok(s) => s,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let sender_aci = match uuid::Uuid::parse_str(sender_uuid_str) {
            Ok(u) => u.into_bytes(),
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let sender_device_id = match sender.sender_device_id() {
            Ok(d) => u8::from(d),
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let sender_ik_key = match sender.key() {
            Ok(k) => k,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let sender_ik_bytes = sender_ik_key.public_key_bytes();
        if sender_ik_bytes.len() != 32 {
            return STATUS_DESERIALIZATION_FAILURE;
        }
        let expires_ms = match sender.expiration() {
            Ok(t) => t.epoch_millis(),
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let msg_type = match usmc.msg_type() {
            Ok(t) => t as u8,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let content_hint = match usmc.content_hint() {
            Ok(h) => h.to_u32(),
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let group_id = match usmc.group_id() {
            Ok(Some(g)) => g,
            Ok(None) => &[],
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };
        let contents = match usmc.contents() {
            Ok(c) => c,
            Err(_) => return STATUS_DESERIALIZATION_FAILURE,
        };

        let mut buf = Vec::with_capacity(70 + group_id.len() + contents.len());
        buf.extend_from_slice(&sender_aci);
        buf.push(sender_device_id);
        buf.extend_from_slice(sender_ik_bytes);
        buf.extend_from_slice(&expires_ms.to_be_bytes());
        buf.push(msg_type);
        buf.extend_from_slice(&content_hint.to_be_bytes());
        buf.extend_from_slice(&(group_id.len() as u32).to_be_bytes());
        buf.extend_from_slice(group_id);
        buf.extend_from_slice(&(contents.len() as u32).to_be_bytes());
        buf.extend_from_slice(contents);

        write_owned_bytes_out(buf, out_bytes, out_len)
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                *out_bytes = std::ptr::null_mut();
                *out_len = 0;
            }
            STATUS_PANIC
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_secret_params_given_valid_randomness_returns_non_null_handle() {
        // Arrange
        let randomness = [7u8; GROUP_MASTER_KEY_LEN];
        let mut out: *mut c_void = std::ptr::null_mut();

        // Act
        let status = signal_zkgroup_group_secret_params_generate(
            randomness.as_ptr(),
            randomness.len(),
            &mut out,
        );

        // Assert
        assert_eq!(status, STATUS_OK);
        assert!(!out.is_null());

        signal_zkgroup_group_secret_params_free(out);
    }

    #[test]
    fn get_master_key_given_valid_secret_params_returns_non_null_master_key_handle() {
        // Arrange
        let randomness = [1u8; GROUP_MASTER_KEY_LEN];
        let mut secret_params: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            signal_zkgroup_group_secret_params_generate(
                randomness.as_ptr(),
                randomness.len(),
                &mut secret_params,
            ),
            STATUS_OK
        );
        let mut master_key: *mut c_void = std::ptr::null_mut();

        // Act
        let status = signal_zkgroup_group_secret_params_get_master_key(secret_params, &mut master_key);

        // Assert
        assert_eq!(status, STATUS_OK);
        assert!(!master_key.is_null());

        signal_zkgroup_group_master_key_free(master_key);
        signal_zkgroup_group_secret_params_free(secret_params);
    }

    #[test]
    fn serialize_deserialize_master_key_round_trip_stable() {
        // Arrange
        let randomness = [2u8; GROUP_MASTER_KEY_LEN];
        let mut secret_params: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            signal_zkgroup_group_secret_params_generate(
                randomness.as_ptr(),
                randomness.len(),
                &mut secret_params,
            ),
            STATUS_OK
        );
        let mut master_key: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            signal_zkgroup_group_secret_params_get_master_key(secret_params, &mut master_key),
            STATUS_OK
        );

        let mut buf_a = [0u8; GROUP_MASTER_KEY_LEN];

        // Act
        assert_eq!(
            signal_zkgroup_group_master_key_serialize(master_key, buf_a.as_mut_ptr(), buf_a.len()),
            STATUS_OK
        );

        let mut master_key_b: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            signal_zkgroup_group_master_key_deserialize(buf_a.as_ptr(), buf_a.len(), &mut master_key_b),
            STATUS_OK
        );

        let mut buf_b = [0u8; GROUP_MASTER_KEY_LEN];
        assert_eq!(
            signal_zkgroup_group_master_key_serialize(master_key_b, buf_b.as_mut_ptr(), buf_b.len()),
            STATUS_OK
        );

        // Assert
        assert_eq!(buf_a, buf_b);

        signal_zkgroup_group_master_key_free(master_key_b);
        signal_zkgroup_group_master_key_free(master_key);
        signal_zkgroup_group_secret_params_free(secret_params);
    }

    #[test]
    fn serialize_master_key_given_wrong_buffer_len_returns_invalid_argument() {
        // Arrange
        let randomness = [3u8; GROUP_MASTER_KEY_LEN];
        let mut secret_params: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            signal_zkgroup_group_secret_params_generate(
                randomness.as_ptr(),
                randomness.len(),
                &mut secret_params,
            ),
            STATUS_OK
        );
        let mut master_key: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            signal_zkgroup_group_secret_params_get_master_key(secret_params, &mut master_key),
            STATUS_OK
        );

        let mut buf = [0u8; GROUP_MASTER_KEY_LEN - 1];

        // Act
        let status = signal_zkgroup_group_master_key_serialize(master_key, buf.as_mut_ptr(), buf.len());

        // Assert
        assert_eq!(status, STATUS_INVALID_ARGUMENT);

        signal_zkgroup_group_master_key_free(master_key);
        signal_zkgroup_group_secret_params_free(secret_params);
    }

    #[test]
    fn deserialize_master_key_given_wrong_length_returns_invalid_argument_and_null_out() {
        // Arrange
        let buf = [0u8; GROUP_MASTER_KEY_LEN - 1];
        let mut out: *mut c_void = 0x1usize as *mut c_void;

        // Act
        let status = signal_zkgroup_group_master_key_deserialize(buf.as_ptr(), buf.len(), &mut out);

        // Assert
        assert_eq!(status, STATUS_INVALID_ARGUMENT);
        assert!(out.is_null());
    }

    #[test]
    fn free_functions_accept_null_no_crash() {
        // Arrange
        let p: *mut c_void = std::ptr::null_mut();

        // Act + Assert
        signal_zkgroup_group_master_key_free(p);
        signal_zkgroup_group_secret_params_free(p);
    }

    #[test]
    fn panic_is_caught_returns_status2_and_null_out_pointers() {
        // Arrange
        let mut out: *mut c_void = 0x1usize as *mut c_void;

        // Act
        let status = super::signal_zkgroup__test_only_panic(&mut out);

        // Assert
        assert_eq!(status, STATUS_PANIC);
        assert!(out.is_null());
    }
}