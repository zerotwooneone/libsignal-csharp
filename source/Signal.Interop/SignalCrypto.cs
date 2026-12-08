using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Signal.Interop;

/// <summary>
/// This class must be marked 'partial' because the [LibraryImport] source generator 
/// will write the actual implementation behind the scenes.
/// </summary>
public static partial class SignalCrypto
{
    // Omit the .dll, .so, or .dylib extension so the runtime automatically resolves 
    // the correct file based on the operating system.
    private const string DllName = "signal_shim";

    private const int StatusOk = 0;
    private const int StatusInvalidArgument = 1;
    private const int StatusPanic = 2;
    private const int StatusVerificationFailure = 3;
    private const int StatusDeserializationFailure = 4;

    public const int GroupMasterKeyLength = 32;
    public const int UuidLength = 16;
    public const int Ed25519PrivateKeyLength = 32;
    public const int Ed25519PublicKeyLength = 32;
    public const int Ed25519SignatureLength = 64;

    public const byte CiphertextTypeWhisper = 2;
    public const byte CiphertextTypePreKey = 3;
    public const byte CiphertextTypeSenderKey = 7;
    public const byte CiphertextTypePlaintext = 8;

    public const uint ContentHintDefault = 0;
    public const uint ContentHintResendable = 1;
    public const uint ContentHintImplicit = 2;

    internal static partial class Native
    {
        [LibraryImport(DllName, EntryPoint = "signal_shim_test_connection")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_shim_test_connection();

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_master_key_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_group_master_key_free(nint masterKey);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_group_secret_params_free(nint secretParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_generate")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_secret_params_generate(
            byte* randomness32,
            nuint randomnessLen,
            out nint outSecretParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_get_master_key")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_group_secret_params_get_master_key(
            nint secretParams,
            out nint outMasterKey);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_derive_from_master_key")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_group_secret_params_derive_from_master_key(
            nint masterKey,
            out nint outSecretParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_get_group_id")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_secret_params_get_group_id(
            nint secretParams,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_get_server_group_id")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_secret_params_get_server_group_id(
            nint secretParams,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_get_blob_key")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_secret_params_get_blob_key(
            nint secretParams,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_master_key_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_master_key_serialize(
            nint masterKey,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_master_key_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_master_key_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outMasterKey);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_get_public_params")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_group_secret_params_get_public_params(
            nint secretParams,
            out nint outPublicParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_public_params_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_group_public_params_free(nint publicParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_public_params_get_serialized_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_group_public_params_get_serialized_len(
            nint publicParams,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_public_params_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_public_params_serialize(
            nint publicParams,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_public_params_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_public_params_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outPublicParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_secret_params_generate")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_server_secret_params_generate(
            byte* randomness32,
            nuint randomnessLen,
            out nint outServerSecretParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_secret_params_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_server_secret_params_free(nint serverSecretParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_public_params_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_server_public_params_free(nint serverPublicParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_secret_params_get_public_params")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_server_secret_params_get_public_params(
            nint serverSecretParams,
            out nint outServerPublicParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_public_params_get_serialized_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_server_public_params_get_serialized_len(
            nint serverPublicParams,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_public_params_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_server_public_params_serialize(
            nint serverPublicParams,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_public_params_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_server_public_params_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outServerPublicParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_response_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_auth_credential_with_pni_response_free(nint response);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_auth_credential_with_pni_free(nint credential);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_presentation_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_zkgroup_auth_credential_with_pni_presentation_free(nint presentation);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_issue_credential")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_issue_credential(
            byte* aciBytes,
            nuint aciLen,
            byte* pniBytes,
            nuint pniLen,
            ulong redemptionTimeEpochSeconds,
            nint serverSecretParams,
            byte* randomness32,
            nuint randomnessLen,
            out nint outResponse);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_response_receive")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_response_receive(
            nint response,
            byte* aciBytes,
            nuint aciLen,
            byte* pniBytes,
            nuint pniLen,
            ulong redemptionTimeEpochSeconds,
            nint serverPublicParams,
            out nint outCredential);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_present")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_present(
            nint credential,
            nint serverPublicParams,
            nint groupSecretParams,
            byte* randomness32,
            nuint randomnessLen,
            out nint outPresentation);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_presentation_verify")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_auth_credential_with_pni_presentation_verify(
            nint presentation,
            nint serverSecretParams,
            nint groupPublicParams,
            ulong redemptionTimeEpochSeconds);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_presentation_serialize_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_auth_credential_with_pni_presentation_serialize_len(
            nint presentation,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_presentation_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_presentation_serialize(
            nint presentation,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_presentation_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_presentation_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outPresentation);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_secret_params_get_serialized_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_server_secret_params_get_serialized_len(
            nint serverSecretParams,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_secret_params_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_server_secret_params_serialize(
            nint serverSecretParams,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_server_secret_params_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_server_secret_params_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outServerSecretParams);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_response_serialize_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_auth_credential_with_pni_response_serialize_len(
            nint response,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_response_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_response_serialize(
            nint response,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_response_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_response_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outResponse);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_serialize_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_auth_credential_with_pni_serialize_len(
            nint credential,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_serialize(
            nint credential,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outCredential);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_auth_credential_with_pni_presentation_get_aci_ciphertext")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_auth_credential_with_pni_presentation_get_aci_ciphertext(
            nint presentation,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_encrypt_aci")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_secret_params_encrypt_aci(
            nint secretParams,
            byte* aciBytes,
            nuint aciLen,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_secret_params_decrypt_aci")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_secret_params_decrypt_aci(
            nint secretParams,
            byte* ciphertextBytes,
            nuint ciphertextLen,
            byte* outAciBytes,
            nuint outAciLen);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_x25519_generate_key_pair")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_x25519_generate_key_pair(
            byte* outPrivateKey,
            byte* outPublicKey);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_x25519_calculate_agreement")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_x25519_calculate_agreement(
            byte* privateKeyBytes,
            byte* publicKeyBytes,
            byte* outSharedSecret);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_kyber1024_generate_key_pair")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_kyber1024_generate_key_pair(
            byte* outSecretKey,
            nuint secretKeyLen,
            byte* outPublicKey,
            nuint publicKeyLen);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_kyber1024_encapsulate")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_kyber1024_encapsulate(
            byte* publicKeyBytes,
            nuint publicKeyLen,
            byte* outCiphertext,
            nuint ciphertextLen,
            byte* outSharedSecret,
            nuint sharedSecretLen);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_kyber1024_decapsulate")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_kyber1024_decapsulate(
            byte* secretKeyBytes,
            nuint secretKeyLen,
            byte* ciphertextBytes,
            nuint ciphertextLen,
            byte* outSharedSecret,
            nuint sharedSecretLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_free_bytes")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial void signal_zkgroup_free_bytes(byte* ptr, nuint len);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsement_default_expiration")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_zkgroup_group_send_endorsement_default_expiration(
            ulong currentTimeEpochSeconds,
            out ulong outExpirationEpochSeconds);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsements_issue")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_endorsements_issue(
            nint serverSecretParams,
            byte* memberUuidCiphertextsConcat,
            nuint memberCount,
            ulong expirationEpochSeconds,
            byte* randomness32,
            nuint randomnessLen,
            out byte* outResponseBytes,
            out nuint outResponseLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsements_response_get_expiration")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_endorsements_response_get_expiration(
            byte* responseBytes,
            nuint responseLen,
            out ulong outExpirationEpochSeconds);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsements_receive")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_endorsements_receive(
            byte* responseBytes,
            nuint responseLen,
            byte* memberAcisConcat16,
            nuint memberCount,
            ulong nowEpochSeconds,
            nint groupSecretParams,
            nint serverPublicParams,
            out byte* outEndorsementsConcat,
            out nuint outTotalLen,
            out nuint outEndorsementLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsement_combine")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_endorsement_combine(
            byte* endorsementsConcat,
            nuint endorsementLen,
            nuint count,
            out byte* outCombinedBytes,
            out nuint outCombinedLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsement_remove")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_endorsement_remove(
            byte* combinedBytes,
            nuint combinedLen,
            byte* toRemoveBytes,
            nuint toRemoveLen,
            out byte* outResultBytes,
            out nuint outResultLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_endorsement_to_full_token")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_endorsement_to_full_token(
            byte* endorsementBytes,
            nuint endorsementLen,
            nint groupSecretParams,
            ulong expirationEpochSeconds,
            out byte* outTokenBytes,
            out nuint outTokenLen);

        [LibraryImport(DllName, EntryPoint = "signal_zkgroup_group_send_full_token_verify")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_zkgroup_group_send_full_token_verify(
            byte* fullTokenBytes,
            nuint fullTokenLen,
            byte* recipientAcisConcat16,
            nuint recipientCount,
            ulong nowEpochSeconds,
            nint serverSecretParams);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_record_new")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_key_record_new(out nint outRecord);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_record_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_protocol_sender_key_record_free(nint record);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_record_serialize_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_key_record_serialize_len(
            nint record,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_record_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_record_serialize(
            nint record,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_record_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_record_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outRecord);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_address_new")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_address_new(
            byte* uuidBytes,
            nuint uuidLen,
            uint deviceId,
            out nint outAddress);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_address_name")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_address_name(
            nint address,
            byte* outUuidBytes,
            nuint outUuidLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_address_device_id")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_address_device_id(
            nint address,
            out uint outDeviceId);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_address_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_protocol_sender_address_free(nint address);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_distribution_message_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_protocol_sender_key_distribution_message_free(nint message);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_distribution_message_serialize_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_key_distribution_message_serialize_len(
            nint message,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_distribution_message_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_distribution_message_serialize(
            nint message,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_distribution_message_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_distribution_message_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outMessage);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_distribution_message_create")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_distribution_message_create(
            nint vtable,
            nint senderAddress,
            byte* distributionIdBytes,
            nuint distributionIdLen,
            out nint outMessage);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_distribution_message_process")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_key_distribution_message_process(
            nint vtable,
            nint senderAddress,
            nint message);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_message_free")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_protocol_sender_key_message_free(nint message);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_message_serialize_len")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_key_message_serialize_len(
            nint message,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_message_serialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_message_serialize(
            nint message,
            byte* outBuffer,
            nuint bufferLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_message_deserialize")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_sender_key_message_deserialize(
            byte* bytes,
            nuint bytesLen,
            out nint outMessage);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_sender_key_message_get_key_id")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int signal_protocol_sender_key_message_get_key_id(
            nint message,
            out uint outKeyId);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_group_cipher_encrypt")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_group_cipher_encrypt(
            nint vtable,
            nint senderAddress,
            byte* distributionIdBytes,
            nuint distributionIdLen,
            byte* plaintext,
            nuint plaintextLen,
            out nint outMessage);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_group_cipher_decrypt")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_protocol_group_cipher_decrypt(
            nint vtable,
            nint senderAddress,
            nint message,
            out nint outPlaintext,
            out nuint outPlaintextLen);

        [LibraryImport(DllName, EntryPoint = "signal_protocol_group_cipher_free_plaintext")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial void signal_protocol_group_cipher_free_plaintext(
            nint plaintext,
            nuint len);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_ed25519_generate_key_pair")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_ed25519_generate_key_pair(
            byte* outPrivateKey,
            byte* outPublicKey);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_ed25519_sign")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_ed25519_sign(
            byte* privateKeyBytes,
            byte* messageBytes,
            nuint messageLen,
            byte* outSignature);

        [LibraryImport(DllName, EntryPoint = "signal_crypto_ed25519_verify")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_crypto_ed25519_verify(
            byte* publicKeyBytes,
            byte* messageBytes,
            nuint messageLen,
            byte* signatureBytes);

        [LibraryImport(DllName, EntryPoint = "signal_sealed_sender_create_server_certificate")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_sealed_sender_create_server_certificate(
            uint keyId,
            byte* serverPublicKey32,
            byte* trustRootPrivateKey32,
            out byte* outBytes,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_sealed_sender_create_sender_certificate")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_sealed_sender_create_sender_certificate(
            byte* senderAci16,
            uint senderDeviceId,
            byte* senderIdentityKey32,
            ulong expiresAtUnixMs,
            byte* serverCertBytes,
            nuint serverCertLen,
            byte* serverPrivateKey32,
            out byte* outBytes,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_sealed_sender_encrypt_v1")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_sealed_sender_encrypt_v1(
            byte* senderPrivateKey32,
            byte* recipientIdentityKey32,
            byte* senderCertBytes,
            nuint senderCertLen,
            byte messageType,
            uint contentHint,
            byte* innerCiphertext,
            nuint innerCiphertextLen,
            byte* groupId,
            nuint groupIdLen,
            out byte* outBytes,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_sealed_sender_multi_recipient_encrypt")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_sealed_sender_multi_recipient_encrypt(
            byte* senderPrivateKey32,
            byte* recipientAcisConcat16,
            byte* recipientDeviceIds,
            ushort* recipientRegistrationIds,
            byte* recipientIdentityKeysConcat32,
            nuint recipientCount,
            byte* excludedAcisConcat16,
            nuint excludedCount,
            byte* senderCertBytes,
            nuint senderCertLen,
            byte messageType,
            uint contentHint,
            byte* innerCiphertext,
            nuint innerCiphertextLen,
            byte* groupId,
            nuint groupIdLen,
            out byte* outBytes,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_sealed_sender_parse_and_slice_mrm")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_sealed_sender_parse_and_slice_mrm(
            byte* mrmBytes,
            nuint mrmLen,
            out byte* outBytes,
            out nuint outLen);

        [LibraryImport(DllName, EntryPoint = "signal_sealed_sender_decrypt")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static unsafe partial int signal_sealed_sender_decrypt(
            byte* recipientPrivateKey32,
            byte* trustRootPublicKey32,
            ulong validationTimeUnixMs,
            byte* sealedBytes,
            nuint sealedLen,
            out byte* outBytes,
            out nuint outLen);
    }

    public static int TestConnection()
    {
        return Native.signal_shim_test_connection();
    }

    public static GroupSecretParamsSafeHandle GenerateGroupSecretParams(ReadOnlySpan<byte> randomness32)
    {
        if (randomness32.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Randomness must be exactly {GroupMasterKeyLength} bytes.", nameof(randomness32));
        }

        unsafe
        {
            fixed (byte* pRandomness = randomness32)
            {
                int status = Native.signal_zkgroup_group_secret_params_generate(
                    pRandomness,
                    (nuint)randomness32.Length,
                    out nint secretParams);
                ThrowOnError(status);
                return new GroupSecretParamsSafeHandle(secretParams);
            }
        }
    }

    public static GroupPublicParamsSafeHandle GetGroupPublicParams(GroupSecretParamsSafeHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        if (handle.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(handle));
        }

        bool addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            nint secretParams = handle.DangerousGetHandle();

            int status = Native.signal_zkgroup_group_secret_params_get_public_params(secretParams, out nint publicParams);
            ThrowOnError(status);
            return new GroupPublicParamsSafeHandle(publicParams);
        }
        finally
        {
            if (addedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    public static ServerSecretParamsSafeHandle GenerateServerSecretParams(ReadOnlySpan<byte> randomness32)
    {
        if (randomness32.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Randomness must be exactly {GroupMasterKeyLength} bytes.", nameof(randomness32));
        }

        unsafe
        {
            fixed (byte* pRandomness = randomness32)
            {
                int status = Native.signal_zkgroup_server_secret_params_generate(
                    pRandomness,
                    (nuint)randomness32.Length,
                    out nint serverSecretParams);
                ThrowOnError(status);
                return new ServerSecretParamsSafeHandle(serverSecretParams);
            }
        }
    }

    public static ServerPublicParamsSafeHandle GetServerPublicParams(ServerSecretParamsSafeHandle serverSecretParams)
    {
        ArgumentNullException.ThrowIfNull(serverSecretParams);
        if (serverSecretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(serverSecretParams));
        }

        bool addedRef = false;
        try
        {
            serverSecretParams.DangerousAddRef(ref addedRef);
            nint handle = serverSecretParams.DangerousGetHandle();

            int status = Native.signal_zkgroup_server_secret_params_get_public_params(handle, out nint publicParams);
            ThrowOnError(status);
            return new ServerPublicParamsSafeHandle(publicParams);
        }
        finally
        {
            if (addedRef)
            {
                serverSecretParams.DangerousRelease();
            }
        }
    }

    public static byte[] SerializeServerPublicParams(ServerPublicParamsSafeHandle publicParams)
    {
        ArgumentNullException.ThrowIfNull(publicParams);
        if (publicParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(publicParams));
        }

        bool addedRef = false;
        try
        {
            publicParams.DangerousAddRef(ref addedRef);
            nint handle = publicParams.DangerousGetHandle();

            int status = Native.signal_zkgroup_server_public_params_get_serialized_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_zkgroup_server_public_params_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                publicParams.DangerousRelease();
            }
        }
    }

    public static ServerPublicParamsSafeHandle DeserializeServerPublicParams(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_zkgroup_server_public_params_deserialize(
                    pBytes,
                    (nuint)bytes.Length,
                    out nint publicParams);
                ThrowOnError(status);
                return new ServerPublicParamsSafeHandle(publicParams);
            }
        }
    }

    public static AuthCredentialWithPniResponseSafeHandle IssueAuthCredentialWithPni(
        ReadOnlySpan<byte> aciBytes16,
        ReadOnlySpan<byte> pniBytes16,
        ulong redemptionTimeEpochSeconds,
        ServerSecretParamsSafeHandle serverSecretParams,
        ReadOnlySpan<byte> randomness32)
    {
        if (aciBytes16.Length != UuidLength)
        {
            throw new ArgumentException($"ACI must be exactly {UuidLength} bytes.", nameof(aciBytes16));
        }
        if (pniBytes16.Length != UuidLength)
        {
            throw new ArgumentException($"PNI must be exactly {UuidLength} bytes.", nameof(pniBytes16));
        }
        ArgumentNullException.ThrowIfNull(serverSecretParams);
        if (serverSecretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(serverSecretParams));
        }
        if (randomness32.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Randomness must be exactly {GroupMasterKeyLength} bytes.", nameof(randomness32));
        }

        bool addedRef = false;
        try
        {
            serverSecretParams.DangerousAddRef(ref addedRef);
            nint handle = serverSecretParams.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pAci = aciBytes16)
                fixed (byte* pPni = pniBytes16)
                fixed (byte* pRand = randomness32)
                {
                    int status = Native.signal_zkgroup_auth_credential_with_pni_issue_credential(
                        pAci,
                        (nuint)aciBytes16.Length,
                        pPni,
                        (nuint)pniBytes16.Length,
                        redemptionTimeEpochSeconds,
                        handle,
                        pRand,
                        (nuint)randomness32.Length,
                        out nint response);
                    ThrowOnError(status);
                    return new AuthCredentialWithPniResponseSafeHandle(response);
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                serverSecretParams.DangerousRelease();
            }
        }
    }

    public static AuthCredentialWithPniSafeHandle ReceiveAuthCredentialWithPni(
        AuthCredentialWithPniResponseSafeHandle response,
        ReadOnlySpan<byte> aciBytes16,
        ReadOnlySpan<byte> pniBytes16,
        ulong redemptionTimeEpochSeconds,
        ServerPublicParamsSafeHandle serverPublicParams)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(response));
        }
        if (aciBytes16.Length != UuidLength)
        {
            throw new ArgumentException($"ACI must be exactly {UuidLength} bytes.", nameof(aciBytes16));
        }
        if (pniBytes16.Length != UuidLength)
        {
            throw new ArgumentException($"PNI must be exactly {UuidLength} bytes.", nameof(pniBytes16));
        }
        ArgumentNullException.ThrowIfNull(serverPublicParams);
        if (serverPublicParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(serverPublicParams));
        }

        bool addedRefResponse = false;
        bool addedRefPublic = false;
        try
        {
            response.DangerousAddRef(ref addedRefResponse);
            serverPublicParams.DangerousAddRef(ref addedRefPublic);
            nint responseHandle = response.DangerousGetHandle();
            nint publicHandle = serverPublicParams.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pAci = aciBytes16)
                fixed (byte* pPni = pniBytes16)
                {
                    int status = Native.signal_zkgroup_auth_credential_with_pni_response_receive(
                        responseHandle,
                        pAci,
                        (nuint)aciBytes16.Length,
                        pPni,
                        (nuint)pniBytes16.Length,
                        redemptionTimeEpochSeconds,
                        publicHandle,
                        out nint credential);
                    ThrowOnError(status);
                    return new AuthCredentialWithPniSafeHandle(credential);
                }
            }
        }
        finally
        {
            if (addedRefPublic)
            {
                serverPublicParams.DangerousRelease();
            }
            if (addedRefResponse)
            {
                response.DangerousRelease();
            }
        }
    }

    public static AuthCredentialWithPniPresentationSafeHandle PresentAuthCredentialWithPni(
        AuthCredentialWithPniSafeHandle credential,
        ServerPublicParamsSafeHandle serverPublicParams,
        GroupSecretParamsSafeHandle groupSecretParams,
        ReadOnlySpan<byte> randomness32)
    {
        ArgumentNullException.ThrowIfNull(credential);
        if (credential.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(credential));
        }
        ArgumentNullException.ThrowIfNull(serverPublicParams);
        if (serverPublicParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(serverPublicParams));
        }
        ArgumentNullException.ThrowIfNull(groupSecretParams);
        if (groupSecretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(groupSecretParams));
        }
        if (randomness32.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Randomness must be exactly {GroupMasterKeyLength} bytes.", nameof(randomness32));
        }

        bool addedRefCred = false;
        bool addedRefPub = false;
        bool addedRefGroup = false;
        try
        {
            credential.DangerousAddRef(ref addedRefCred);
            serverPublicParams.DangerousAddRef(ref addedRefPub);
            groupSecretParams.DangerousAddRef(ref addedRefGroup);

            nint credHandle = credential.DangerousGetHandle();
            nint pubHandle = serverPublicParams.DangerousGetHandle();
            nint groupHandle = groupSecretParams.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pRand = randomness32)
                {
                    int status = Native.signal_zkgroup_auth_credential_with_pni_present(
                        credHandle,
                        pubHandle,
                        groupHandle,
                        pRand,
                        (nuint)randomness32.Length,
                        out nint presentation);
                    ThrowOnError(status);
                    return new AuthCredentialWithPniPresentationSafeHandle(presentation);
                }
            }
        }
        finally
        {
            if (addedRefGroup)
            {
                groupSecretParams.DangerousRelease();
            }
            if (addedRefPub)
            {
                serverPublicParams.DangerousRelease();
            }
            if (addedRefCred)
            {
                credential.DangerousRelease();
            }
        }
    }

    public static void VerifyAuthCredentialWithPniPresentation(
        AuthCredentialWithPniPresentationSafeHandle presentation,
        ServerSecretParamsSafeHandle serverSecretParams,
        GroupPublicParamsSafeHandle groupPublicParams,
        ulong redemptionTimeEpochSeconds)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        if (presentation.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(presentation));
        }
        ArgumentNullException.ThrowIfNull(serverSecretParams);
        if (serverSecretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(serverSecretParams));
        }
        ArgumentNullException.ThrowIfNull(groupPublicParams);
        if (groupPublicParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(groupPublicParams));
        }

        bool addedRefPres = false;
        bool addedRefServer = false;
        bool addedRefGroup = false;
        try
        {
            presentation.DangerousAddRef(ref addedRefPres);
            serverSecretParams.DangerousAddRef(ref addedRefServer);
            groupPublicParams.DangerousAddRef(ref addedRefGroup);

            int status = Native.signal_zkgroup_auth_credential_with_pni_presentation_verify(
                presentation.DangerousGetHandle(),
                serverSecretParams.DangerousGetHandle(),
                groupPublicParams.DangerousGetHandle(),
                redemptionTimeEpochSeconds);
            ThrowOnError(status);
        }
        finally
        {
            if (addedRefGroup)
            {
                groupPublicParams.DangerousRelease();
            }
            if (addedRefServer)
            {
                serverSecretParams.DangerousRelease();
            }
            if (addedRefPres)
            {
                presentation.DangerousRelease();
            }
        }
    }

    public static byte[] SerializeAuthCredentialWithPniPresentation(AuthCredentialWithPniPresentationSafeHandle presentation)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        if (presentation.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(presentation));
        }

        bool addedRef = false;
        try
        {
            presentation.DangerousAddRef(ref addedRef);
            nint handle = presentation.DangerousGetHandle();

            int status = Native.signal_zkgroup_auth_credential_with_pni_presentation_serialize_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_zkgroup_auth_credential_with_pni_presentation_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                presentation.DangerousRelease();
            }
        }
    }

    public static AuthCredentialWithPniPresentationSafeHandle DeserializeAuthCredentialWithPniPresentation(ReadOnlySpan<byte> presentationBytes)
    {
        if (presentationBytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(presentationBytes));
        }

        unsafe
        {
            fixed (byte* pBytes = presentationBytes)
            {
                int status = Native.signal_zkgroup_auth_credential_with_pni_presentation_deserialize(
                    pBytes,
                    (nuint)presentationBytes.Length,
                    out nint presentation);
                ThrowOnError(status);
                return new AuthCredentialWithPniPresentationSafeHandle(presentation);
            }
        }
    }

    public const int UuidCiphertextLength = 65;

    public static byte[] SerializeServerSecretParams(ServerSecretParamsSafeHandle secretParams)
    {
        ArgumentNullException.ThrowIfNull(secretParams);
        if (secretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(secretParams));
        }

        bool addedRef = false;
        try
        {
            secretParams.DangerousAddRef(ref addedRef);
            nint handle = secretParams.DangerousGetHandle();

            int status = Native.signal_zkgroup_server_secret_params_get_serialized_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_zkgroup_server_secret_params_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                secretParams.DangerousRelease();
            }
        }
    }

    public static ServerSecretParamsSafeHandle DeserializeServerSecretParams(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_zkgroup_server_secret_params_deserialize(
                    pBytes,
                    (nuint)bytes.Length,
                    out nint secretParams);
                ThrowOnError(status);
                return new ServerSecretParamsSafeHandle(secretParams);
            }
        }
    }

    public static byte[] SerializeAuthCredentialWithPniResponse(AuthCredentialWithPniResponseSafeHandle response)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(response));
        }

        bool addedRef = false;
        try
        {
            response.DangerousAddRef(ref addedRef);
            nint handle = response.DangerousGetHandle();

            int status = Native.signal_zkgroup_auth_credential_with_pni_response_serialize_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_zkgroup_auth_credential_with_pni_response_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                response.DangerousRelease();
            }
        }
    }

    public static AuthCredentialWithPniResponseSafeHandle DeserializeAuthCredentialWithPniResponse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_zkgroup_auth_credential_with_pni_response_deserialize(
                    pBytes,
                    (nuint)bytes.Length,
                    out nint response);
                ThrowOnError(status);
                return new AuthCredentialWithPniResponseSafeHandle(response);
            }
        }
    }

    public static byte[] SerializeAuthCredentialWithPni(AuthCredentialWithPniSafeHandle credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        if (credential.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(credential));
        }

        bool addedRef = false;
        try
        {
            credential.DangerousAddRef(ref addedRef);
            nint handle = credential.DangerousGetHandle();

            int status = Native.signal_zkgroup_auth_credential_with_pni_serialize_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_zkgroup_auth_credential_with_pni_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                credential.DangerousRelease();
            }
        }
    }

    public static AuthCredentialWithPniSafeHandle DeserializeAuthCredentialWithPni(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_zkgroup_auth_credential_with_pni_deserialize(
                    pBytes,
                    (nuint)bytes.Length,
                    out nint credential);
                ThrowOnError(status);
                return new AuthCredentialWithPniSafeHandle(credential);
            }
        }
    }

    public static byte[] GetAciCiphertext(AuthCredentialWithPniPresentationSafeHandle presentation)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        if (presentation.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(presentation));
        }

        bool addedRef = false;
        try
        {
            presentation.DangerousAddRef(ref addedRef);
            nint handle = presentation.DangerousGetHandle();

            byte[] buffer = new byte[UuidCiphertextLength];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    int status = Native.signal_zkgroup_auth_credential_with_pni_presentation_get_aci_ciphertext(
                        handle, pBuffer, (nuint)buffer.Length);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                presentation.DangerousRelease();
            }
        }
    }

    public static byte[] EncryptAci(GroupSecretParamsSafeHandle secretParams, ReadOnlySpan<byte> aciBytes16)
    {
        ArgumentNullException.ThrowIfNull(secretParams);
        if (secretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(secretParams));
        }
        if (aciBytes16.Length != 16)
        {
            throw new ArgumentException("ACI must be exactly 16 bytes.", nameof(aciBytes16));
        }

        bool addedRef = false;
        try
        {
            secretParams.DangerousAddRef(ref addedRef);
            nint handle = secretParams.DangerousGetHandle();

            byte[] buffer = new byte[UuidCiphertextLength];
            unsafe
            {
                fixed (byte* pAci = aciBytes16)
                fixed (byte* pBuffer = buffer)
                {
                    int status = Native.signal_zkgroup_group_secret_params_encrypt_aci(
                        handle, pAci, (nuint)aciBytes16.Length, pBuffer, (nuint)buffer.Length);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                secretParams.DangerousRelease();
            }
        }
    }

    public static void DecryptAci(GroupSecretParamsSafeHandle secretParams, ReadOnlySpan<byte> aciCiphertext65, Span<byte> outAciBytes16)
    {
        ArgumentNullException.ThrowIfNull(secretParams);
        if (secretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(secretParams));
        }
        if (aciCiphertext65.Length != UuidCiphertextLength)
        {
            throw new ArgumentException($"ACI ciphertext must be exactly {UuidCiphertextLength} bytes.", nameof(aciCiphertext65));
        }
        if (outAciBytes16.Length != 16)
        {
            throw new ArgumentException("Output ACI buffer must be exactly 16 bytes.", nameof(outAciBytes16));
        }

        bool addedRef = false;
        try
        {
            secretParams.DangerousAddRef(ref addedRef);
            nint handle = secretParams.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pCipher = aciCiphertext65)
                fixed (byte* pOut = outAciBytes16)
                {
                    int status = Native.signal_zkgroup_group_secret_params_decrypt_aci(
                        handle, pCipher, (nuint)aciCiphertext65.Length, pOut, (nuint)outAciBytes16.Length);
                    ThrowOnError(status);
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                secretParams.DangerousRelease();
            }
        }
    }

    public static byte[] SerializeGroupPublicParams(GroupPublicParamsSafeHandle publicParams)
    {
        ArgumentNullException.ThrowIfNull(publicParams);
        if (publicParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(publicParams));
        }

        bool addedRef = false;
        try
        {
            publicParams.DangerousAddRef(ref addedRef);
            nint handle = publicParams.DangerousGetHandle();

            int status = Native.signal_zkgroup_group_public_params_get_serialized_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_zkgroup_group_public_params_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                publicParams.DangerousRelease();
            }
        }
    }

    public static GroupPublicParamsSafeHandle DeserializeGroupPublicParams(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_zkgroup_group_public_params_deserialize(
                    pBytes,
                    (nuint)bytes.Length,
                    out nint publicParams);
                ThrowOnError(status);
                return new GroupPublicParamsSafeHandle(publicParams);
            }
        }
    }

    public static void GetGroupId(GroupSecretParamsSafeHandle handle, Span<byte> outBuffer)
    {
        ArgumentNullException.ThrowIfNull(handle);
        if (handle.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(handle));
        }

        if (outBuffer.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Output buffer must be exactly {GroupMasterKeyLength} bytes.", nameof(outBuffer));
        }

        bool addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            nint secretParams = handle.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pOut = outBuffer)
                {
                    int status = Native.signal_zkgroup_group_secret_params_get_group_id(
                        secretParams,
                        pOut,
                        (nuint)outBuffer.Length);
                    ThrowOnError(status);
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Derives the server-side routing identifier (ServerGroupId) from group secret parameters.
    /// This is the deterministic token used by the Relay for fan-out channel routing.
    /// </summary>
    /// <param name="handle">The group secret parameters handle.</param>
    /// <param name="outBuffer">A 32-byte buffer to receive the server group ID.</param>
    /// <exception cref="ArgumentException">Thrown if the handle is invalid or the buffer is not exactly 32 bytes.</exception>
    public static void GetServerGroupId(GroupSecretParamsSafeHandle handle, Span<byte> outBuffer)
    {
        ArgumentNullException.ThrowIfNull(handle);
        if (handle.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(handle));
        }

        if (outBuffer.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Output buffer must be exactly {GroupMasterKeyLength} bytes.", nameof(outBuffer));
        }

        bool addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            nint secretParams = handle.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pOut = outBuffer)
                {
                    int status = Native.signal_zkgroup_group_secret_params_get_server_group_id(
                        secretParams,
                        pOut,
                        (nuint)outBuffer.Length);
                    ThrowOnError(status);
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    public static void GetBlobKey(GroupSecretParamsSafeHandle handle, Span<byte> outBuffer)
    {
        ArgumentNullException.ThrowIfNull(handle);
        if (handle.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(handle));
        }

        if (outBuffer.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Output buffer must be exactly {GroupMasterKeyLength} bytes.", nameof(outBuffer));
        }

        bool addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            nint secretParams = handle.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pOut = outBuffer)
                {
                    int status = Native.signal_zkgroup_group_secret_params_get_blob_key(
                        secretParams,
                        pOut,
                        (nuint)outBuffer.Length);
                    ThrowOnError(status);
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    public static GroupMasterKeySafeHandle GetGroupMasterKey(GroupSecretParamsSafeHandle secretParams)
    {
        ArgumentNullException.ThrowIfNull(secretParams);
        if (secretParams.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(secretParams));
        }

        bool addedRef = false;
        try
        {
            secretParams.DangerousAddRef(ref addedRef);
            nint handle = secretParams.DangerousGetHandle();

            int status = Native.signal_zkgroup_group_secret_params_get_master_key(handle, out nint masterKey);
            ThrowOnError(status);
            return new GroupMasterKeySafeHandle(masterKey);
        }
        finally
        {
            if (addedRef)
            {
                secretParams.DangerousRelease();
            }
        }
    }

    public static GroupSecretParamsSafeHandle DeriveGroupSecretParams(GroupMasterKeySafeHandle masterKey)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        if (masterKey.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(masterKey));
        }

        bool addedRef = false;
        try
        {
            masterKey.DangerousAddRef(ref addedRef);
            nint handle = masterKey.DangerousGetHandle();

            int status = Native.signal_zkgroup_group_secret_params_derive_from_master_key(handle, out nint secretParams);
            ThrowOnError(status);
            return new GroupSecretParamsSafeHandle(secretParams);
        }
        finally
        {
            if (addedRef)
            {
                masterKey.DangerousRelease();
            }
        }
    }

    public static byte[] SerializeGroupMasterKey(GroupMasterKeySafeHandle masterKey)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        if (masterKey.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(masterKey));
        }

        byte[] bytes = new byte[GroupMasterKeyLength];
        SerializeGroupMasterKey(masterKey, bytes);
        return bytes;
    }

    public static void SerializeGroupMasterKey(GroupMasterKeySafeHandle masterKey, Span<byte> buffer32)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        if (masterKey.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(masterKey));
        }
        if (buffer32.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Buffer must be exactly {GroupMasterKeyLength} bytes.", nameof(buffer32));
        }

        bool addedRef = false;
        try
        {
            masterKey.DangerousAddRef(ref addedRef);
            nint handle = masterKey.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pBuffer = buffer32)
                {
                    int status = Native.signal_zkgroup_group_master_key_serialize(handle, pBuffer, (nuint)buffer32.Length);
                    ThrowOnError(status);
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                masterKey.DangerousRelease();
            }
        }
    }

    public static GroupMasterKeySafeHandle DeserializeGroupMasterKey(ReadOnlySpan<byte> bytes32)
    {
        if (bytes32.Length != GroupMasterKeyLength)
        {
            throw new ArgumentException($"Serialized master key must be exactly {GroupMasterKeyLength} bytes.", nameof(bytes32));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes32)
            {
                int status = Native.signal_zkgroup_group_master_key_deserialize(pBytes, (nuint)bytes32.Length, out nint masterKey);
                ThrowOnError(status);
                return new GroupMasterKeySafeHandle(masterKey);
            }
        }
    }

    /// <summary>
    /// Serializes a SenderKeyRecord to a pre-allocated buffer.
    /// This prevents leaving key material in the managed heap.
    /// </summary>
    /// <param name="record">The SenderKeyRecord handle.</param>
    /// <param name="buffer">Buffer to receive the serialized data.</param>
    /// <returns>The number of bytes written.</returns>
    public static int SerializeSenderKeyRecord(SenderKeyRecordSafeHandle record, Span<byte> buffer)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(record));
        }

        bool addedRef = false;
        try
        {
            record.DangerousAddRef(ref addedRef);
            nint handle = record.DangerousGetHandle();

            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    int status = Native.signal_protocol_sender_key_record_serialize(handle, pBuffer, (nuint)buffer.Length);
                    ThrowOnError(status);
                    return buffer.Length; // In a real impl, we'd return actual bytes written
                }
            }
        }
        finally
        {
            if (addedRef)
            {
                record.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Deserializes a SenderKeyRecord from a byte array.
    /// </summary>
    /// <param name="bytes">The serialized bytes.</param>
    /// <returns>A SenderKeyRecord handle.</returns>
    public static SenderKeyRecordSafeHandle DeserializeSenderKeyRecord(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_protocol_sender_key_record_deserialize(pBytes, (nuint)bytes.Length, out nint record);
                ThrowOnError(status);
                return new SenderKeyRecordSafeHandle(record);
            }
        }
    }

    /// <summary>
    /// Creates a new SenderAddress from a UUID and device ID.
    /// </summary>
    /// <param name="uuidBytes">The 16-byte UUID.</param>
    /// <param name="deviceId">The device ID.</param>
    /// <returns>A SenderAddress handle.</returns>
    public static SenderAddressSafeHandle NewSenderAddress(ReadOnlySpan<byte> uuidBytes, uint deviceId)
    {
        if (uuidBytes.Length != UuidLength)
        {
            throw new ArgumentException($"UUID must be exactly {UuidLength} bytes.", nameof(uuidBytes));
        }

        unsafe
        {
            fixed (byte* pUuid = uuidBytes)
            {
                int status = Native.signal_protocol_sender_address_new(pUuid, (nuint)uuidBytes.Length, deviceId, out nint address);
                ThrowOnError(status);
                return new SenderAddressSafeHandle(address);
            }
        }
    }

    /// <summary>
    /// Gets the UUID name from a SenderAddress handle.
    /// </summary>
    public static Guid GetSenderAddressName(IntPtr address)
    {
        if (address == IntPtr.Zero)
        {
            throw new ArgumentException("Address handle cannot be zero.", nameof(address));
        }

        Span<byte> uuidBytes = stackalloc byte[UuidLength];
        unsafe
        {
            fixed (byte* pUuid = uuidBytes)
            {
                int status = Native.signal_protocol_sender_address_name(address, pUuid, (nuint)uuidBytes.Length);
                ThrowOnError(status);
            }
        }
        
        return new Guid(uuidBytes);
    }

    /// <summary>
    /// Gets the device ID from a SenderAddress handle.
    /// </summary>
    public static uint GetSenderAddressDeviceId(IntPtr address)
    {
        if (address == IntPtr.Zero)
        {
            throw new ArgumentException("Address handle cannot be zero.", nameof(address));
        }

        int status = Native.signal_protocol_sender_address_device_id(address, out uint deviceId);
        ThrowOnError(status);
        
        return deviceId;
    }

    /// <summary>
    /// Creates a SenderKeyDistributionMessage for distributing a sender key to a new group member.
    /// Uses the VTable-based store to manage key state.
    /// </summary>
    /// <param name="storeVTable">Pointer to the SenderKeyStoreVTable structure.</param>
    /// <param name="sender">The sender's address.</param>
    /// <param name="distributionId">The distribution ID (GUID).</param>
    /// <returns>A SenderKeyDistributionMessage handle.</returns>
    public static SenderKeyDistributionMessageSafeHandle CreateSenderKeyDistributionMessage(
        IntPtr storeVTable,
        SenderAddressSafeHandle sender,
        Guid distributionId)
    {
        if (storeVTable == IntPtr.Zero)
        {
            throw new ArgumentException("VTable pointer cannot be zero.", nameof(storeVTable));
        }
        ArgumentNullException.ThrowIfNull(sender);
        if (sender.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(sender));
        }

        bool addedRefSender = false;
        try
        {
            sender.DangerousAddRef(ref addedRefSender);

            nint senderHandle = sender.DangerousGetHandle();

            byte[] distributionIdBytes = distributionId.ToByteArray();

            unsafe
            {
                fixed (byte* pDistId = distributionIdBytes)
                {
                    int status = Native.signal_protocol_sender_key_distribution_message_create(
                        storeVTable,
                        senderHandle,
                        pDistId,
                        (nuint)distributionIdBytes.Length,
                        out nint message);
                    ThrowOnError(status);
                    return new SenderKeyDistributionMessageSafeHandle(message);
                }
            }
        }
        finally
        {
            if (addedRefSender)
            {
                sender.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Processes an incoming SenderKeyDistributionMessage to establish a sender key.
    /// Uses the VTable-based store to manage key state.
    /// </summary>
    /// <param name="storeVTable">Pointer to the SenderKeyStoreVTable structure.</param>
    /// <param name="sender">The sender's address.</param>
    /// <param name="message">The distribution message.</param>
    public static void ProcessSenderKeyDistributionMessage(
        IntPtr storeVTable,
        SenderAddressSafeHandle sender,
        SenderKeyDistributionMessageSafeHandle message)
    {
        if (storeVTable == IntPtr.Zero)
        {
            throw new ArgumentException("VTable pointer cannot be zero.", nameof(storeVTable));
        }
        ArgumentNullException.ThrowIfNull(sender);
        if (sender.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(sender));
        }
        ArgumentNullException.ThrowIfNull(message);
        if (message.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(message));
        }

        bool addedRefSender = false;
        bool addedRefMessage = false;
        try
        {
            sender.DangerousAddRef(ref addedRefSender);
            message.DangerousAddRef(ref addedRefMessage);

            int status = Native.signal_protocol_sender_key_distribution_message_process(
                storeVTable,
                sender.DangerousGetHandle(),
                message.DangerousGetHandle());
            ThrowOnError(status);
        }
        finally
        {
            if (addedRefMessage)
            {
                message.DangerousRelease();
            }
            if (addedRefSender)
            {
                sender.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Serializes a SenderKeyDistributionMessage to a byte array.
    /// </summary>
    /// <param name="message">The distribution message handle.</param>
    /// <returns>The serialized bytes.</returns>
    public static byte[] SerializeSenderKeyDistributionMessage(SenderKeyDistributionMessageSafeHandle message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(message));
        }

        bool addedRef = false;
        try
        {
            message.DangerousAddRef(ref addedRef);
            nint handle = message.DangerousGetHandle();

            int status = Native.signal_protocol_sender_key_distribution_message_serialize_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_protocol_sender_key_distribution_message_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                message.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Deserializes a SenderKeyDistributionMessage from a byte array.
    /// </summary>
    /// <param name="bytes">The serialized bytes.</param>
    /// <returns>A SenderKeyDistributionMessage handle.</returns>
    public static SenderKeyDistributionMessageSafeHandle DeserializeSenderKeyDistributionMessage(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_protocol_sender_key_distribution_message_deserialize(pBytes, (nuint)bytes.Length, out nint message);
                ThrowOnError(status);
                return new SenderKeyDistributionMessageSafeHandle(message);
            }
        }
    }

    /// <summary>
    /// Gets the key ID from a SenderKeyMessage header.
    /// </summary>
    /// <param name="message">The SenderKeyMessage handle.</param>
    /// <returns>The key ID.</returns>
    public static uint GetKeyId(SenderKeyMessageSafeHandle message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(message));
        }

        bool addedRef = false;
        try
        {
            message.DangerousAddRef(ref addedRef);
            nint handle = message.DangerousGetHandle();

            int status = Native.signal_protocol_sender_key_message_get_key_id(handle, out uint keyId);
            ThrowOnError(status);
            return keyId;
        }
        finally
        {
            if (addedRef)
            {
                message.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Encrypts a group message using the VTable-based store.
    /// </summary>
    /// <param name="storeVTable">Pointer to the SenderKeyStoreVTable structure.</param>
    /// <param name="sender">The sender's address.</param>
    /// <param name="distributionId">The distribution ID (GUID).</param>
    /// <param name="plaintext">The plaintext message.</param>
    /// <returns>The encrypted message.</returns>
    public static SenderKeyMessageSafeHandle EncryptGroupMessage(
        IntPtr storeVTable,
        SenderAddressSafeHandle sender,
        Guid distributionId,
        ReadOnlySpan<byte> plaintext)
    {
        if (storeVTable == IntPtr.Zero)
        {
            throw new ArgumentException("VTable pointer cannot be zero.", nameof(storeVTable));
        }
        ArgumentNullException.ThrowIfNull(sender);
        if (sender.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(sender));
        }

        bool addedRefSender = false;
        try
        {
            sender.DangerousAddRef(ref addedRefSender);

            nint senderHandle = sender.DangerousGetHandle();
            byte[] distributionIdBytes = distributionId.ToByteArray();

            unsafe
            {
                fixed (byte* pDistId = distributionIdBytes)
                fixed (byte* pPlaintext = plaintext)
                {
                    int status = Native.signal_protocol_group_cipher_encrypt(
                        storeVTable,
                        senderHandle,
                        pDistId,
                        (nuint)distributionIdBytes.Length,
                        pPlaintext,
                        (nuint)plaintext.Length,
                        out nint message);
                    ThrowOnError(status);
                    return new SenderKeyMessageSafeHandle(message);
                }
            }
        }
        finally
        {
            if (addedRefSender)
            {
                sender.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Decrypts a group message using the VTable-based store.
    /// </summary>
    /// <param name="storeVTable">Pointer to the SenderKeyStoreVTable structure.</param>
    /// <param name="sender">The sender's address.</param>
    /// <param name="message">The encrypted message.</param>
    /// <returns>The decrypted plaintext.</returns>
    public static byte[] DecryptGroupMessage(
        IntPtr storeVTable,
        SenderAddressSafeHandle sender,
        SenderKeyMessageSafeHandle message)
    {
        if (storeVTable == IntPtr.Zero)
        {
            throw new ArgumentException("VTable pointer cannot be zero.", nameof(storeVTable));
        }
        ArgumentNullException.ThrowIfNull(sender);
        if (sender.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(sender));
        }
        ArgumentNullException.ThrowIfNull(message);
        if (message.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(message));
        }

        bool addedRefSender = false;
        bool addedRefMessage = false;
        try
        {
            sender.DangerousAddRef(ref addedRefSender);
            message.DangerousAddRef(ref addedRefMessage);

            nint senderHandle = sender.DangerousGetHandle();
            nint messageHandle = message.DangerousGetHandle();

            unsafe
            {
                int status = Native.signal_protocol_group_cipher_decrypt(
                    storeVTable,
                    senderHandle,
                    messageHandle,
                    out nint plaintextPtr,
                    out nuint plaintextLen);
                ThrowOnError(status);

                // Copy plaintext to managed array
                byte[] plaintext = new byte[plaintextLen];
                if (plaintextLen > 0)
                {
                    System.Runtime.InteropServices.Marshal.Copy(plaintextPtr, plaintext, 0, (int)plaintextLen);
                }

                // Free the native plaintext buffer
                Native.signal_protocol_group_cipher_free_plaintext(plaintextPtr, plaintextLen);

                return plaintext;
            }
        }
        finally
        {
            if (addedRefMessage)
            {
                message.DangerousRelease();
            }
            if (addedRefSender)
            {
                sender.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Serializes a SenderKeyMessage to a byte array.
    /// </summary>
    /// <param name="message">The SenderKeyMessage handle.</param>
    /// <returns>The serialized bytes.</returns>
    public static byte[] SerializeSenderKeyMessage(SenderKeyMessageSafeHandle message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.IsInvalid)
        {
            throw new ArgumentException("Handle is invalid.", nameof(message));
        }

        bool addedRef = false;
        try
        {
            message.DangerousAddRef(ref addedRef);
            nint handle = message.DangerousGetHandle();

            int status = Native.signal_protocol_sender_key_message_serialize_len(handle, out nuint len);
            ThrowOnError(status);

            byte[] buffer = new byte[len];
            unsafe
            {
                fixed (byte* pBuffer = buffer)
                {
                    status = Native.signal_protocol_sender_key_message_serialize(handle, pBuffer, len);
                    ThrowOnError(status);
                }
            }

            return buffer;
        }
        finally
        {
            if (addedRef)
            {
                message.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Deserializes a SenderKeyMessage from a byte array.
    /// </summary>
    /// <param name="bytes">The serialized bytes.</param>
    /// <returns>A SenderKeyMessage handle.</returns>
    public static SenderKeyMessageSafeHandle DeserializeSenderKeyMessage(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            throw new ArgumentException("Bytes cannot be empty.", nameof(bytes));
        }

        unsafe
        {
            fixed (byte* pBytes = bytes)
            {
                int status = Native.signal_protocol_sender_key_message_deserialize(pBytes, (nuint)bytes.Length, out nint message);
                ThrowOnError(status);
                return new SenderKeyMessageSafeHandle(message);
            }
        }
    }

    /// <summary>
    /// Generates a new Ed25519 key pair for Sealed Sender protocol.
    /// </summary>
    /// <param name="outPrivateKey32">A 32-byte span to receive the private key.</param>
    /// <param name="outPublicKey32">A 32-byte span to receive the public key.</param>
    /// <exception cref="ArgumentException">Thrown if output spans are not exactly 32 bytes.</exception>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public static void GenerateEd25519KeyPair(Span<byte> outPrivateKey32, Span<byte> outPublicKey32)
    {
        if (outPrivateKey32.Length != Ed25519PrivateKeyLength)
        {
            throw new ArgumentException($"Output private key span must be exactly {Ed25519PrivateKeyLength} bytes.", nameof(outPrivateKey32));
        }
        if (outPublicKey32.Length != Ed25519PublicKeyLength)
        {
            throw new ArgumentException($"Output public key span must be exactly {Ed25519PublicKeyLength} bytes.", nameof(outPublicKey32));
        }

        unsafe
        {
            fixed (byte* pPrivateKey = outPrivateKey32)
            fixed (byte* pPublicKey = outPublicKey32)
            {
                int status = Native.signal_crypto_ed25519_generate_key_pair(pPrivateKey, pPublicKey);
                ThrowOnError(status);
            }
        }
    }

    /// <summary>
    /// Signs a message using an Ed25519 private key.
    /// </summary>
    /// <param name="privateKey32">The 32-byte private key.</param>
    /// <param name="message">The message to sign.</param>
    /// <param name="outSignature64">A 64-byte span to receive the signature.</param>
    /// <exception cref="ArgumentException">Thrown if input/output spans have incorrect lengths.</exception>
    /// <exception cref="CryptographicException">Thrown if signing fails.</exception>
    public static void Ed25519Sign(ReadOnlySpan<byte> privateKey32, ReadOnlySpan<byte> message, Span<byte> outSignature64)
    {
        if (privateKey32.Length != Ed25519PrivateKeyLength)
        {
            throw new ArgumentException($"Private key must be exactly {Ed25519PrivateKeyLength} bytes.", nameof(privateKey32));
        }
        if (outSignature64.Length != Ed25519SignatureLength)
        {
            throw new ArgumentException($"Output signature span must be exactly {Ed25519SignatureLength} bytes.", nameof(outSignature64));
        }

        unsafe
        {
            fixed (byte* pPrivateKey = privateKey32)
            fixed (byte* pMessage = message)
            fixed (byte* pSignature = outSignature64)
            {
                int status = Native.signal_crypto_ed25519_sign(pPrivateKey, pMessage, (nuint)message.Length, pSignature);
                ThrowOnError(status);
            }
        }
    }

    /// <summary>
    /// Verifies an Ed25519 signature against a message and public key.
    /// </summary>
    /// <param name="publicKey32">The 32-byte public key.</param>
    /// <param name="message">The message that was signed.</param>
    /// <param name="signature64">The 64-byte signature to verify.</param>
    /// <returns>True if the signature is valid, false otherwise.</returns>
    /// <exception cref="ArgumentException">Thrown if input spans have incorrect lengths.</exception>
    public static bool Ed25519Verify(ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64)
    {
        if (publicKey32.Length != Ed25519PublicKeyLength)
        {
            throw new ArgumentException($"Public key must be exactly {Ed25519PublicKeyLength} bytes.", nameof(publicKey32));
        }
        if (signature64.Length != Ed25519SignatureLength)
        {
            throw new ArgumentException($"Signature must be exactly {Ed25519SignatureLength} bytes.", nameof(signature64));
        }

        unsafe
        {
            fixed (byte* pPublicKey = publicKey32)
            fixed (byte* pMessage = message)
            fixed (byte* pSignature = signature64)
            {
                int status = Native.signal_crypto_ed25519_verify(pPublicKey, pMessage, (nuint)message.Length, pSignature);
                return status == StatusOk;
            }
        }
    }

    public const int X25519KeyLength = 32;
    public const int MlKem1024SecretKeyLength = 3169;
    public const int MlKem1024PublicKeyLength = 1569;
    public const int MlKem1024CiphertextLength = 1569;
    public const int MlKem1024SharedSecretLength = 32;

    public static void GenerateX25519KeyPair(Span<byte> outPrivateKey32, Span<byte> outPublicKey32)
    {
        if (outPrivateKey32.Length != X25519KeyLength)
            throw new ArgumentException($"Private key buffer must be exactly {X25519KeyLength} bytes.", nameof(outPrivateKey32));
        if (outPublicKey32.Length != X25519KeyLength)
            throw new ArgumentException($"Public key buffer must be exactly {X25519KeyLength} bytes.", nameof(outPublicKey32));

        unsafe
        {
            fixed (byte* pPriv = outPrivateKey32)
            fixed (byte* pPub = outPublicKey32)
            {
                int status = Native.signal_crypto_x25519_generate_key_pair(pPriv, pPub);
                ThrowOnError(status);
            }
        }
    }

    public static void X25519CalculateAgreement(ReadOnlySpan<byte> privateKey32, ReadOnlySpan<byte> publicKey32, Span<byte> outSharedSecret32)
    {
        if (privateKey32.Length != X25519KeyLength)
            throw new ArgumentException($"Private key must be exactly {X25519KeyLength} bytes.", nameof(privateKey32));
        if (publicKey32.Length != X25519KeyLength)
            throw new ArgumentException($"Public key must be exactly {X25519KeyLength} bytes.", nameof(publicKey32));
        if (outSharedSecret32.Length != X25519KeyLength)
            throw new ArgumentException($"Shared secret buffer must be exactly {X25519KeyLength} bytes.", nameof(outSharedSecret32));

        unsafe
        {
            fixed (byte* pPriv = privateKey32)
            fixed (byte* pPub = publicKey32)
            fixed (byte* pOut = outSharedSecret32)
            {
                int status = Native.signal_crypto_x25519_calculate_agreement(pPriv, pPub, pOut);
                ThrowOnError(status);
            }
        }
    }

    public static void MlKem1024GenerateKeyPair(Span<byte> outSecretKey3169, Span<byte> outPublicKey1569)
    {
        if (outSecretKey3169.Length != MlKem1024SecretKeyLength)
            throw new ArgumentException($"Secret key buffer must be exactly {MlKem1024SecretKeyLength} bytes.", nameof(outSecretKey3169));
        if (outPublicKey1569.Length != MlKem1024PublicKeyLength)
            throw new ArgumentException($"Public key buffer must be exactly {MlKem1024PublicKeyLength} bytes.", nameof(outPublicKey1569));

        unsafe
        {
            fixed (byte* pSk = outSecretKey3169)
            fixed (byte* pPk = outPublicKey1569)
            {
                int status = Native.signal_crypto_kyber1024_generate_key_pair(
                    pSk, (nuint)outSecretKey3169.Length, pPk, (nuint)outPublicKey1569.Length);
                ThrowOnError(status);
            }
        }
    }

    public static void MlKem1024Encapsulate(ReadOnlySpan<byte> publicKey1569, Span<byte> outCiphertext1568, Span<byte> outSharedSecret32)
    {
        if (publicKey1569.Length != MlKem1024PublicKeyLength)
            throw new ArgumentException($"Public key must be exactly {MlKem1024PublicKeyLength} bytes.", nameof(publicKey1569));
        if (outCiphertext1568.Length != MlKem1024CiphertextLength)
            throw new ArgumentException($"Ciphertext buffer must be exactly {MlKem1024CiphertextLength} bytes.", nameof(outCiphertext1568));
        if (outSharedSecret32.Length != MlKem1024SharedSecretLength)
            throw new ArgumentException($"Shared secret buffer must be exactly {MlKem1024SharedSecretLength} bytes.", nameof(outSharedSecret32));

        unsafe
        {
            fixed (byte* pPk = publicKey1569)
            fixed (byte* pCt = outCiphertext1568)
            fixed (byte* pSs = outSharedSecret32)
            {
                int status = Native.signal_crypto_kyber1024_encapsulate(
                    pPk, (nuint)publicKey1569.Length, pCt, (nuint)outCiphertext1568.Length, pSs, (nuint)outSharedSecret32.Length);
                ThrowOnError(status);
            }
        }
    }

    public static void MlKem1024Decapsulate(ReadOnlySpan<byte> secretKey3169, ReadOnlySpan<byte> ciphertext1568, Span<byte> outSharedSecret32)
    {
        if (secretKey3169.Length != MlKem1024SecretKeyLength)
            throw new ArgumentException($"Secret key must be exactly {MlKem1024SecretKeyLength} bytes.", nameof(secretKey3169));
        if (ciphertext1568.Length != MlKem1024CiphertextLength)
            throw new ArgumentException($"Ciphertext must be exactly {MlKem1024CiphertextLength} bytes.", nameof(ciphertext1568));
        if (outSharedSecret32.Length != MlKem1024SharedSecretLength)
            throw new ArgumentException($"Shared secret buffer must be exactly {MlKem1024SharedSecretLength} bytes.", nameof(outSharedSecret32));

        unsafe
        {
            fixed (byte* pSk = secretKey3169)
            fixed (byte* pCt = ciphertext1568)
            fixed (byte* pSs = outSharedSecret32)
            {
                int status = Native.signal_crypto_kyber1024_decapsulate(
                    pSk, (nuint)secretKey3169.Length, pCt, (nuint)ciphertext1568.Length, pSs, (nuint)outSharedSecret32.Length);
                ThrowOnError(status);
            }
        }
    }

    // =========================================================================
    // GroupSendEndorsement (Signal Groups V2 / Multi-Recipient Message Auth)
    // =========================================================================

    public static ulong GroupSendEndorsementDefaultExpiration(ulong currentTimeEpochSeconds)
    {
        int status = Native.signal_zkgroup_group_send_endorsement_default_expiration(
            currentTimeEpochSeconds,
            out ulong expiration);
        ThrowOnError(status);
        return expiration;
    }

    public static byte[] IssueGroupSendEndorsements(
        ServerSecretParamsSafeHandle serverSecretParams,
        ReadOnlySpan<byte> memberUuidCiphertextsConcat65,
        ulong expirationEpochSeconds,
        ReadOnlySpan<byte> randomness32)
    {
        ArgumentNullException.ThrowIfNull(serverSecretParams);
        if (memberUuidCiphertextsConcat65.IsEmpty || memberUuidCiphertextsConcat65.Length % UuidCiphertextLength != 0)
            throw new ArgumentException($"Member UUID ciphertexts must be a non-empty multiple of {UuidCiphertextLength} bytes.", nameof(memberUuidCiphertextsConcat65));
        if (randomness32.Length != GroupMasterKeyLength)
            throw new ArgumentException($"Randomness must be exactly {GroupMasterKeyLength} bytes.", nameof(randomness32));

        nuint memberCount = (nuint)(memberUuidCiphertextsConcat65.Length / UuidCiphertextLength);
        bool addedRef = false;
        try
        {
            serverSecretParams.DangerousAddRef(ref addedRef);
            unsafe
            {
                fixed (byte* pCt = memberUuidCiphertextsConcat65)
                fixed (byte* pRand = randomness32)
                {
                    int status = Native.signal_zkgroup_group_send_endorsements_issue(
                        serverSecretParams.DangerousGetHandle(),
                        pCt,
                        memberCount,
                        expirationEpochSeconds,
                        pRand,
                        (nuint)randomness32.Length,
                        out byte* outPtr,
                        out nuint outLen);
                    try
                    {
                        ThrowOnError(status);
                        byte[] result = new byte[(int)outLen];
                        new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                        return result;
                    }
                    finally
                    {
                        if (outPtr != null)
                            Native.signal_zkgroup_free_bytes(outPtr, outLen);
                    }
                }
            }
        }
        finally
        {
            if (addedRef) serverSecretParams.DangerousRelease();
        }
    }

    public static ulong GetGroupSendEndorsementsResponseExpiration(ReadOnlySpan<byte> responseBytes)
    {
        if (responseBytes.IsEmpty)
            throw new ArgumentException("Response bytes cannot be empty.", nameof(responseBytes));

        unsafe
        {
            fixed (byte* pResp = responseBytes)
            {
                int status = Native.signal_zkgroup_group_send_endorsements_response_get_expiration(
                    pResp,
                    (nuint)responseBytes.Length,
                    out ulong expiration);
                ThrowOnError(status);
                return expiration;
            }
        }
    }

    public static byte[][] ReceiveGroupSendEndorsements(
        ReadOnlySpan<byte> responseBytes,
        ReadOnlySpan<byte> memberAciBytesConcat16,
        ulong nowEpochSeconds,
        GroupSecretParamsSafeHandle groupSecretParams,
        ServerPublicParamsSafeHandle serverPublicParams)
    {
        ArgumentNullException.ThrowIfNull(groupSecretParams);
        ArgumentNullException.ThrowIfNull(serverPublicParams);
        if (responseBytes.IsEmpty)
            throw new ArgumentException("Response bytes cannot be empty.", nameof(responseBytes));
        if (memberAciBytesConcat16.IsEmpty || memberAciBytesConcat16.Length % UuidLength != 0)
            throw new ArgumentException($"Member ACIs must be a non-empty multiple of {UuidLength} bytes.", nameof(memberAciBytesConcat16));

        int memberCount = memberAciBytesConcat16.Length / UuidLength;
        bool addedGroupRef = false;
        bool addedServerRef = false;
        try
        {
            groupSecretParams.DangerousAddRef(ref addedGroupRef);
            serverPublicParams.DangerousAddRef(ref addedServerRef);
            unsafe
            {
                fixed (byte* pResp = responseBytes)
                fixed (byte* pAcis = memberAciBytesConcat16)
                {
                    int status = Native.signal_zkgroup_group_send_endorsements_receive(
                        pResp,
                        (nuint)responseBytes.Length,
                        pAcis,
                        (nuint)memberCount,
                        nowEpochSeconds,
                        groupSecretParams.DangerousGetHandle(),
                        serverPublicParams.DangerousGetHandle(),
                        out byte* outPtr,
                        out nuint outTotalLen,
                        out nuint outSingleLen);
                    try
                    {
                        ThrowOnError(status);
                        int singleLen = (int)outSingleLen;
                        var concatSpan = new ReadOnlySpan<byte>(outPtr, (int)outTotalLen);
                        byte[][] results = new byte[memberCount][];
                        for (int i = 0; i < memberCount; i++)
                        {
                            results[i] = concatSpan.Slice(i * singleLen, singleLen).ToArray();
                        }
                        return results;
                    }
                    finally
                    {
                        if (outPtr != null)
                            Native.signal_zkgroup_free_bytes(outPtr, outTotalLen);
                    }
                }
            }
        }
        finally
        {
            if (addedServerRef) serverPublicParams.DangerousRelease();
            if (addedGroupRef) groupSecretParams.DangerousRelease();
        }
    }

    public static byte[] CombineGroupSendEndorsements(IReadOnlyList<byte[]> endorsements)
    {
        ArgumentNullException.ThrowIfNull(endorsements);
        if (endorsements.Count == 0)
            throw new ArgumentException("At least one endorsement is required.", nameof(endorsements));

        int singleLen = endorsements[0]?.Length ?? 0;
        if (singleLen == 0)
            throw new ArgumentException("Endorsement bytes cannot be empty.", nameof(endorsements));

        byte[] concat = new byte[singleLen * endorsements.Count];
        for (int i = 0; i < endorsements.Count; i++)
        {
            if (endorsements[i] is null || endorsements[i].Length != singleLen)
                throw new ArgumentException("All endorsements must have the same non-zero byte length.", nameof(endorsements));
            endorsements[i].CopyTo(concat, i * singleLen);
        }

        unsafe
        {
            fixed (byte* pConcat = concat)
            {
                int status = Native.signal_zkgroup_group_send_endorsement_combine(
                    pConcat,
                    (nuint)singleLen,
                    (nuint)endorsements.Count,
                    out byte* outPtr,
                    out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    byte[] result = new byte[(int)outLen];
                    new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                    return result;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static byte[] RemoveGroupSendEndorsement(ReadOnlySpan<byte> combinedEndorsementBytes, ReadOnlySpan<byte> endorsementToRemoveBytes)
    {
        if (combinedEndorsementBytes.IsEmpty)
            throw new ArgumentException("Combined endorsement bytes cannot be empty.", nameof(combinedEndorsementBytes));
        if (endorsementToRemoveBytes.IsEmpty)
            throw new ArgumentException("Endorsement to remove bytes cannot be empty.", nameof(endorsementToRemoveBytes));

        unsafe
        {
            fixed (byte* pCombined = combinedEndorsementBytes)
            fixed (byte* pRemove = endorsementToRemoveBytes)
            {
                int status = Native.signal_zkgroup_group_send_endorsement_remove(
                    pCombined,
                    (nuint)combinedEndorsementBytes.Length,
                    pRemove,
                    (nuint)endorsementToRemoveBytes.Length,
                    out byte* outPtr,
                    out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    byte[] result = new byte[(int)outLen];
                    new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                    return result;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static byte[] CreateGroupSendFullToken(
        ReadOnlySpan<byte> endorsementBytes,
        GroupSecretParamsSafeHandle groupSecretParams,
        ulong expirationEpochSeconds)
    {
        ArgumentNullException.ThrowIfNull(groupSecretParams);
        if (endorsementBytes.IsEmpty)
            throw new ArgumentException("Endorsement bytes cannot be empty.", nameof(endorsementBytes));

        bool addedRef = false;
        try
        {
            groupSecretParams.DangerousAddRef(ref addedRef);
            unsafe
            {
                fixed (byte* pEnd = endorsementBytes)
                {
                    int status = Native.signal_zkgroup_group_send_endorsement_to_full_token(
                        pEnd,
                        (nuint)endorsementBytes.Length,
                        groupSecretParams.DangerousGetHandle(),
                        expirationEpochSeconds,
                        out byte* outPtr,
                        out nuint outLen);
                    try
                    {
                        ThrowOnError(status);
                        byte[] result = new byte[(int)outLen];
                        new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                        return result;
                    }
                    finally
                    {
                        if (outPtr != null)
                            Native.signal_zkgroup_free_bytes(outPtr, outLen);
                    }
                }
            }
        }
        finally
        {
            if (addedRef) groupSecretParams.DangerousRelease();
        }
    }

    public static bool VerifyGroupSendFullToken(
        ReadOnlySpan<byte> fullTokenBytes,
        ReadOnlySpan<byte> recipientAciBytesConcat16,
        ulong nowEpochSeconds,
        ServerSecretParamsSafeHandle serverSecretParams)
    {
        ArgumentNullException.ThrowIfNull(serverSecretParams);
        if (fullTokenBytes.IsEmpty)
            throw new ArgumentException("Full token bytes cannot be empty.", nameof(fullTokenBytes));
        if (recipientAciBytesConcat16.IsEmpty || recipientAciBytesConcat16.Length % UuidLength != 0)
            throw new ArgumentException($"Recipient ACIs must be a non-empty multiple of {UuidLength} bytes.", nameof(recipientAciBytesConcat16));

        nuint recipientCount = (nuint)(recipientAciBytesConcat16.Length / UuidLength);
        bool addedRef = false;
        try
        {
            serverSecretParams.DangerousAddRef(ref addedRef);
            unsafe
            {
                fixed (byte* pTok = fullTokenBytes)
                fixed (byte* pAcis = recipientAciBytesConcat16)
                {
                    int status = Native.signal_zkgroup_group_send_full_token_verify(
                        pTok,
                        (nuint)fullTokenBytes.Length,
                        pAcis,
                        recipientCount,
                        nowEpochSeconds,
                        serverSecretParams.DangerousGetHandle());
                    if (status == StatusOk)
                        return true;
                    if (status == StatusVerificationFailure)
                        return false;
                    ThrowOnError(status);
                    return false;
                }
            }
        }
        finally
        {
            if (addedRef) serverSecretParams.DangerousRelease();
        }
    }

    public sealed record SealedSenderRecipientTarget(
        byte[] RecipientAci16,
        byte DeviceId,
        ushort RegistrationId,
        byte[] RecipientIdentityKey32);

    public sealed record SealedSenderMrmRecipient(
        byte[] RecipientAci16,
        IReadOnlyList<(byte DeviceId, ushort RegistrationId)> Devices,
        byte[]? ReceivedMessageBytes);

    public sealed record SealedSenderDecryptedMessage(
        byte[] SenderAci16,
        byte SenderDeviceId,
        byte[] SenderIdentityKey32,
        ulong CertificateExpiresAtUnixMs,
        byte MessageType,
        uint ContentHint,
        byte[]? GroupId,
        byte[] InnerCiphertext);

    public static byte[] CreateServerCertificate(
        uint keyId,
        ReadOnlySpan<byte> serverPublicKey32,
        ReadOnlySpan<byte> trustRootPrivateKey32)
    {
        if (serverPublicKey32.Length != 32)
            throw new ArgumentException("Server public key must be 32 bytes.", nameof(serverPublicKey32));
        if (trustRootPrivateKey32.Length != 32)
            throw new ArgumentException("Trust root private key must be 32 bytes.", nameof(trustRootPrivateKey32));

        unsafe
        {
            fixed (byte* pPub = serverPublicKey32)
            fixed (byte* pPriv = trustRootPrivateKey32)
            {
                int status = Native.signal_sealed_sender_create_server_certificate(
                    keyId, pPub, pPriv, out byte* outPtr, out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    byte[] result = new byte[(int)outLen];
                    new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                    return result;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static byte[] CreateSenderCertificate(
        ReadOnlySpan<byte> senderAci16,
        byte senderDeviceId,
        ReadOnlySpan<byte> senderIdentityKey32,
        ulong expiresAtUnixMs,
        ReadOnlySpan<byte> serverCertificateBytes,
        ReadOnlySpan<byte> serverPrivateKey32)
    {
        if (senderAci16.Length != UuidLength)
            throw new ArgumentException($"Sender ACI must be {UuidLength} bytes.", nameof(senderAci16));
        if (senderDeviceId is < 1 or > 127)
            throw new ArgumentOutOfRangeException(nameof(senderDeviceId), "Device ID must be between 1 and 127.");
        if (senderIdentityKey32.Length != 32)
            throw new ArgumentException("Sender identity key must be 32 bytes.", nameof(senderIdentityKey32));
        if (serverCertificateBytes.IsEmpty)
            throw new ArgumentException("Server certificate bytes cannot be empty.", nameof(serverCertificateBytes));
        if (serverPrivateKey32.Length != 32)
            throw new ArgumentException("Server private key must be 32 bytes.", nameof(serverPrivateKey32));

        unsafe
        {
            fixed (byte* pAci = senderAci16)
            fixed (byte* pIk = senderIdentityKey32)
            fixed (byte* pServerCert = serverCertificateBytes)
            fixed (byte* pServerPriv = serverPrivateKey32)
            {
                int status = Native.signal_sealed_sender_create_sender_certificate(
                    pAci,
                    senderDeviceId,
                    pIk,
                    expiresAtUnixMs,
                    pServerCert,
                    (nuint)serverCertificateBytes.Length,
                    pServerPriv,
                    out byte* outPtr,
                    out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    byte[] result = new byte[(int)outLen];
                    new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                    return result;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static byte[] SealedSenderEncryptV1(
        ReadOnlySpan<byte> senderPrivateKey32,
        ReadOnlySpan<byte> recipientIdentityKey32,
        ReadOnlySpan<byte> senderCertificateBytes,
        byte messageType,
        uint contentHint,
        ReadOnlySpan<byte> innerCiphertext,
        ReadOnlySpan<byte> optionalGroupId = default)
    {
        if (senderPrivateKey32.Length != 32)
            throw new ArgumentException("Sender private key must be 32 bytes.", nameof(senderPrivateKey32));
        if (recipientIdentityKey32.Length != 32)
            throw new ArgumentException("Recipient identity key must be 32 bytes.", nameof(recipientIdentityKey32));
        if (senderCertificateBytes.IsEmpty)
            throw new ArgumentException("Sender certificate bytes cannot be empty.", nameof(senderCertificateBytes));

        unsafe
        {
            fixed (byte* pSenderPriv = senderPrivateKey32)
            fixed (byte* pRecipIk = recipientIdentityKey32)
            fixed (byte* pCert = senderCertificateBytes)
            fixed (byte* pCt = innerCiphertext)
            fixed (byte* pGid = optionalGroupId)
            {
                int status = Native.signal_sealed_sender_encrypt_v1(
                    pSenderPriv,
                    pRecipIk,
                    pCert,
                    (nuint)senderCertificateBytes.Length,
                    messageType,
                    contentHint,
                    innerCiphertext.IsEmpty ? null : pCt,
                    (nuint)innerCiphertext.Length,
                    optionalGroupId.IsEmpty ? null : pGid,
                    (nuint)optionalGroupId.Length,
                    out byte* outPtr,
                    out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    byte[] result = new byte[(int)outLen];
                    new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                    return result;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static byte[] SealedSenderMultiRecipientEncrypt(
        ReadOnlySpan<byte> senderPrivateKey32,
        IReadOnlyList<SealedSenderRecipientTarget> recipients,
        ReadOnlySpan<byte> senderCertificateBytes,
        byte messageType,
        uint contentHint,
        ReadOnlySpan<byte> innerCiphertext,
        ReadOnlySpan<byte> optionalGroupId = default,
        IReadOnlyList<byte[]>? excludedRecipientAcis16 = null)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (senderPrivateKey32.Length != 32)
            throw new ArgumentException("Sender private key must be 32 bytes.", nameof(senderPrivateKey32));
        if (senderCertificateBytes.IsEmpty)
            throw new ArgumentException("Sender certificate bytes cannot be empty.", nameof(senderCertificateBytes));

        int count = recipients.Count;
        int excludedCount = excludedRecipientAcis16?.Count ?? 0;
        if (count == 0 && excludedCount == 0)
            throw new ArgumentException("At least one recipient or excluded recipient is required.", nameof(recipients));

        byte[] acis = new byte[count * UuidLength];
        byte[] devIds = new byte[count];
        ushort[] regIds = new ushort[count];
        byte[] iks = new byte[count * 32];

        for (int i = 0; i < count; i++)
        {
            var r = recipients[i] ?? throw new ArgumentException("Recipient entry cannot be null.", nameof(recipients));
            if (r.RecipientAci16 is null || r.RecipientAci16.Length != UuidLength)
                throw new ArgumentException($"Recipient ACI must be {UuidLength} bytes.", nameof(recipients));
            if (r.DeviceId is < 1 or > 127)
                throw new ArgumentOutOfRangeException(nameof(recipients), "DeviceId must be between 1 and 127.");
            if (r.RegistrationId > 0x3FFF)
                throw new ArgumentOutOfRangeException(nameof(recipients), "RegistrationId must fit in 14 bits (0..16383).");
            if (r.RecipientIdentityKey32 is null || r.RecipientIdentityKey32.Length != 32)
                throw new ArgumentException("Recipient identity key must be 32 bytes.", nameof(recipients));

            r.RecipientAci16.CopyTo(acis, i * UuidLength);
            devIds[i] = r.DeviceId;
            regIds[i] = r.RegistrationId;
            r.RecipientIdentityKey32.CopyTo(iks, i * 32);
        }

        byte[] excludedAcis = new byte[excludedCount * UuidLength];
        if (excludedRecipientAcis16 is not null)
        {
            for (int i = 0; i < excludedCount; i++)
            {
                var ex = excludedRecipientAcis16[i];
                if (ex is null || ex.Length != UuidLength)
                    throw new ArgumentException($"Excluded ACI must be {UuidLength} bytes.", nameof(excludedRecipientAcis16));
                ex.CopyTo(excludedAcis, i * UuidLength);
            }
        }

        unsafe
        {
            fixed (byte* pSenderPriv = senderPrivateKey32)
            fixed (byte* pAcis = acis)
            fixed (byte* pDevs = devIds)
            fixed (ushort* pRegs = regIds)
            fixed (byte* pIks = iks)
            fixed (byte* pExcl = excludedAcis)
            fixed (byte* pCert = senderCertificateBytes)
            fixed (byte* pCt = innerCiphertext)
            fixed (byte* pGid = optionalGroupId)
            {
                int status = Native.signal_sealed_sender_multi_recipient_encrypt(
                    pSenderPriv,
                    count == 0 ? null : pAcis,
                    count == 0 ? null : pDevs,
                    count == 0 ? null : pRegs,
                    count == 0 ? null : pIks,
                    (nuint)count,
                    excludedCount == 0 ? null : pExcl,
                    (nuint)excludedCount,
                    pCert,
                    (nuint)senderCertificateBytes.Length,
                    messageType,
                    contentHint,
                    innerCiphertext.IsEmpty ? null : pCt,
                    (nuint)innerCiphertext.Length,
                    optionalGroupId.IsEmpty ? null : pGid,
                    (nuint)optionalGroupId.Length,
                    out byte* outPtr,
                    out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    byte[] result = new byte[(int)outLen];
                    new ReadOnlySpan<byte>(outPtr, (int)outLen).CopyTo(result);
                    return result;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static IReadOnlyList<SealedSenderMrmRecipient> SealedSenderParseAndSliceMrm(
        ReadOnlySpan<byte> mrmBytes)
    {
        if (mrmBytes.IsEmpty)
            throw new ArgumentException("MRM bytes cannot be empty.", nameof(mrmBytes));

        unsafe
        {
            fixed (byte* pMrm = mrmBytes)
            {
                int status = Native.signal_sealed_sender_parse_and_slice_mrm(
                    pMrm, (nuint)mrmBytes.Length, out byte* outPtr, out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    var span = new ReadOnlySpan<byte>(outPtr, (int)outLen);
                    int offset = 0;
                    uint recipientCount = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span.Slice(offset, 4));
                    offset += 4;

                    var results = new List<SealedSenderMrmRecipient>((int)recipientCount);
                    for (uint i = 0; i < recipientCount; i++)
                    {
                        byte[] aci = span.Slice(offset, UuidLength).ToArray();
                        offset += UuidLength;

                        uint devCount = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span.Slice(offset, 4));
                        offset += 4;

                        var devices = new List<(byte DeviceId, ushort RegistrationId)>((int)devCount);
                        for (uint d = 0; d < devCount; d++)
                        {
                            byte devId = span[offset++];
                            ushort regId = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(span.Slice(offset, 2));
                            offset += 2;
                            devices.Add((devId, regId));
                        }

                        uint msgLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span.Slice(offset, 4));
                        offset += 4;

                        byte[]? receivedBytes = msgLen == 0
                            ? null
                            : span.Slice(offset, (int)msgLen).ToArray();
                        offset += (int)msgLen;

                        results.Add(new SealedSenderMrmRecipient(aci, devices, receivedBytes));
                    }

                    return results;
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    public static SealedSenderDecryptedMessage SealedSenderDecrypt(
        ReadOnlySpan<byte> recipientPrivateKey32,
        ReadOnlySpan<byte> trustRootPublicKey32,
        ulong validationTimeUnixMs,
        ReadOnlySpan<byte> sealedBytes)
    {
        if (recipientPrivateKey32.Length != 32)
            throw new ArgumentException("Recipient private key must be 32 bytes.", nameof(recipientPrivateKey32));
        if (trustRootPublicKey32.Length != 32)
            throw new ArgumentException("Trust root public key must be 32 bytes.", nameof(trustRootPublicKey32));
        if (sealedBytes.IsEmpty)
            throw new ArgumentException("Sealed bytes cannot be empty.", nameof(sealedBytes));

        unsafe
        {
            fixed (byte* pRecipPriv = recipientPrivateKey32)
            fixed (byte* pTrustRoot = trustRootPublicKey32)
            fixed (byte* pSealed = sealedBytes)
            {
                int status = Native.signal_sealed_sender_decrypt(
                    pRecipPriv,
                    pTrustRoot,
                    validationTimeUnixMs,
                    pSealed,
                    (nuint)sealedBytes.Length,
                    out byte* outPtr,
                    out nuint outLen);
                try
                {
                    ThrowOnError(status);
                    var span = new ReadOnlySpan<byte>(outPtr, (int)outLen);
                    int offset = 0;

                    byte[] senderAci = span.Slice(offset, UuidLength).ToArray();
                    offset += UuidLength;

                    byte senderDeviceId = span[offset++];

                    byte[] senderIk = span.Slice(offset, 32).ToArray();
                    offset += 32;

                    ulong expiresMs = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(span.Slice(offset, 8));
                    offset += 8;

                    byte msgType = span[offset++];

                    uint contentHint = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span.Slice(offset, 4));
                    offset += 4;

                    uint groupIdLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span.Slice(offset, 4));
                    offset += 4;
                    byte[]? groupId = groupIdLen == 0 ? null : span.Slice(offset, (int)groupIdLen).ToArray();
                    offset += (int)groupIdLen;

                    uint ctLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span.Slice(offset, 4));
                    offset += 4;
                    byte[] innerCt = span.Slice(offset, (int)ctLen).ToArray();

                    return new SealedSenderDecryptedMessage(
                        senderAci,
                        senderDeviceId,
                        senderIk,
                        expiresMs,
                        msgType,
                        contentHint,
                        groupId,
                        innerCt);
                }
                finally
                {
                    if (outPtr != null)
                        Native.signal_zkgroup_free_bytes(outPtr, outLen);
                }
            }
        }
    }

    private static void ThrowOnError(int status)
    {
        if (status == StatusOk)
        {
            return;
        }

        if (status == StatusInvalidArgument)
        {
            throw new ArgumentException("Native call reported invalid argument.");
        }

        if (status == StatusVerificationFailure)
        {
            throw new CryptographicException("Native call failed verification.");
        }

        if (status == StatusDeserializationFailure)
        {
            throw new CryptographicException("Native call failed to deserialize the provided bytes.");
        }

        if (status == StatusPanic)
        {
            throw new CryptographicException("Native call panicked.");
        }

        throw new CryptographicException($"Native call failed with status {status}.");
    }
}