using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Signal.Interop.Tests;

public class InteropTests
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void AllocateSecretParamsWithoutDispose()
    {
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(4);
        _ = SignalCrypto.GenerateGroupSecretParams(randomness);
    }

    [Fact]
    public void RustBridge_TestConnection_Returns42()
    {
        // Act
        int result = SignalCrypto.TestConnection();

        // Assert
        Assert.Equal(42, result);
    }

    [Fact]
    public void GroupSecretParams_Generate_With32BytesRandomness_ReturnsInstance()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(7);

        // Act
        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);

        // Assert
        Assert.False(secretParams.IsInvalid);
    }

    [Fact]
    public void GroupSecretParams_GetGroupIdAndBlobKey_With32ByteBuffers_WritesBytes()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(9);

        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);

        Span<byte> groupId = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        Span<byte> blobKey = stackalloc byte[SignalCrypto.GroupMasterKeyLength];

        // Act
        SignalCrypto.GetGroupId(secretParams, groupId);
        SignalCrypto.GetBlobKey(secretParams, blobKey);

        // Assert
        bool anyGroupIdNonZero = false;
        bool anyBlobKeyNonZero = false;
        for (int i = 0; i < SignalCrypto.GroupMasterKeyLength; i++)
        {
            anyGroupIdNonZero |= groupId[i] != 0;
            anyBlobKeyNonZero |= blobKey[i] != 0;
        }

        Assert.True(anyGroupIdNonZero);
        Assert.True(anyBlobKeyNonZero);
    }

    [Fact]
    public void GroupSecretParams_GetBlobKey_IsDeterministicForMasterKey()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(11);

        using GroupSecretParamsSafeHandle secretParamsA = SignalCrypto.GenerateGroupSecretParams(randomness);
        using GroupMasterKeySafeHandle masterKey = SignalCrypto.GetGroupMasterKey(secretParamsA);
        using GroupSecretParamsSafeHandle secretParamsB = SignalCrypto.DeriveGroupSecretParams(masterKey);

        Span<byte> blobKeyA = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        Span<byte> blobKeyB = stackalloc byte[SignalCrypto.GroupMasterKeyLength];

        // Act
        SignalCrypto.GetBlobKey(secretParamsA, blobKeyA);
        SignalCrypto.GetBlobKey(secretParamsB, blobKeyB);

        // Assert
        for (int i = 0; i < SignalCrypto.GroupMasterKeyLength; i++)
        {
            Assert.Equal(blobKeyA[i], blobKeyB[i]);
        }
    }

    [Fact]
    public void GroupMasterKey_SerializeDeserialize_RoundTripsBytes()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(2);

        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);
        using GroupMasterKeySafeHandle masterKey = SignalCrypto.GetGroupMasterKey(secretParams);

        // Act
        byte[] bytesA = SignalCrypto.SerializeGroupMasterKey(masterKey);
        using GroupMasterKeySafeHandle masterKeyB = SignalCrypto.DeserializeGroupMasterKey(bytesA);
        byte[] bytesB = SignalCrypto.SerializeGroupMasterKey(masterKeyB);

        // Assert
        Assert.Equal(bytesA, bytesB);
    }

    [Fact]
    public void AuthCredentialWithPni_FullLoop_IssueReceivePresentVerify_Succeeds()
    {
        // Arrange
        Span<byte> serverRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        serverRand.Fill(1);
        using ServerSecretParamsSafeHandle serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using ServerPublicParamsSafeHandle serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);

        Span<byte> groupRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        groupRand.Fill(2);
        using GroupSecretParamsSafeHandle groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);
        using GroupPublicParamsSafeHandle groupPublic = SignalCrypto.GetGroupPublicParams(groupSecret);

        Span<byte> aci = stackalloc byte[SignalCrypto.UuidLength];
        Span<byte> pni = stackalloc byte[SignalCrypto.UuidLength];
        aci.Fill((byte)'a');
        pni.Fill((byte)'p');

        const ulong redemptionTime = 12345UL * 86400UL;

        Span<byte> issueRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        issueRand.Fill(3);

        using AuthCredentialWithPniResponseSafeHandle response = SignalCrypto.IssueAuthCredentialWithPni(
            aci,
            pni,
            redemptionTime,
            serverSecret,
            issueRand);

        using AuthCredentialWithPniSafeHandle credential = SignalCrypto.ReceiveAuthCredentialWithPni(
            response,
            aci,
            pni,
            redemptionTime,
            serverPublic);

        Span<byte> presentRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        presentRand.Fill(4);

        using AuthCredentialWithPniPresentationSafeHandle presentation = SignalCrypto.PresentAuthCredentialWithPni(
            credential,
            serverPublic,
            groupSecret,
            presentRand);

        // Act
        SignalCrypto.VerifyAuthCredentialWithPniPresentation(
            presentation,
            serverSecret,
            groupPublic,
            redemptionTime);

        // Assert
        Assert.True(true);
    }

    [Fact]
    public void AuthCredentialWithPni_Verify_WithWrongRedemptionTime_ThrowsCryptographicException()
    {
        // Arrange
        Span<byte> serverRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        serverRand.Fill(5);
        using ServerSecretParamsSafeHandle serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using ServerPublicParamsSafeHandle serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);

        Span<byte> groupRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        groupRand.Fill(6);
        using GroupSecretParamsSafeHandle groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);
        using GroupPublicParamsSafeHandle groupPublic = SignalCrypto.GetGroupPublicParams(groupSecret);

        Span<byte> aci = stackalloc byte[SignalCrypto.UuidLength];
        Span<byte> pni = stackalloc byte[SignalCrypto.UuidLength];
        aci.Fill((byte)'a');
        pni.Fill((byte)'p');

        const ulong redemptionTime = 20000UL * 86400UL;
        const ulong wrongRedemptionTime = 20001UL * 86400UL;

        Span<byte> issueRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        issueRand.Fill(7);
        using AuthCredentialWithPniResponseSafeHandle response = SignalCrypto.IssueAuthCredentialWithPni(
            aci,
            pni,
            redemptionTime,
            serverSecret,
            issueRand);

        using AuthCredentialWithPniSafeHandle credential = SignalCrypto.ReceiveAuthCredentialWithPni(
            response,
            aci,
            pni,
            redemptionTime,
            serverPublic);

        Span<byte> presentRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        presentRand.Fill(8);
        using AuthCredentialWithPniPresentationSafeHandle presentation = SignalCrypto.PresentAuthCredentialWithPni(
            credential,
            serverPublic,
            groupSecret,
            presentRand);

        // Act
        try
        {
            SignalCrypto.VerifyAuthCredentialWithPniPresentation(presentation, serverSecret, groupPublic, wrongRedemptionTime);
        }
        catch (CryptographicException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected CryptographicException was not thrown.");
    }

    [Fact]
    public void AuthCredential_Presentation_SerializeDeserialize_RoundTripsSuccessfully()
    {
        // Arrange
        Span<byte> serverRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        serverRand.Fill(10);
        using ServerSecretParamsSafeHandle serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using ServerPublicParamsSafeHandle serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);

        Span<byte> groupRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        groupRand.Fill(11);
        using GroupSecretParamsSafeHandle groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);
        using GroupPublicParamsSafeHandle groupPublic = SignalCrypto.GetGroupPublicParams(groupSecret);

        Span<byte> aci = stackalloc byte[SignalCrypto.UuidLength];
        Span<byte> pni = stackalloc byte[SignalCrypto.UuidLength];
        aci.Fill((byte)'x');
        pni.Fill((byte)'y');

        const ulong redemptionTime = 30000UL * 86400UL;

        Span<byte> issueRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        issueRand.Fill(12);

        // Step 1: Issue credential
        using AuthCredentialWithPniResponseSafeHandle response = SignalCrypto.IssueAuthCredentialWithPni(
            aci,
            pni,
            redemptionTime,
            serverSecret,
            issueRand);

        // Step 2: Receive credential
        using AuthCredentialWithPniSafeHandle credential = SignalCrypto.ReceiveAuthCredentialWithPni(
            response,
            aci,
            pni,
            redemptionTime,
            serverPublic);

        Span<byte> presentRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        presentRand.Fill(13);

        // Step 3: Generate original presentation
        using AuthCredentialWithPniPresentationSafeHandle originalPresentation = SignalCrypto.PresentAuthCredentialWithPni(
            credential,
            serverPublic,
            groupSecret,
            presentRand);

        // Step 4: Serialize to bytes (FFI boundary test)
        byte[] serializedBytes = SignalCrypto.SerializeAuthCredentialWithPniPresentation(originalPresentation);

        // Step 5: Deserialize back to new handle (FFI boundary test)
        using AuthCredentialWithPniPresentationSafeHandle deserializedPresentation =
            SignalCrypto.DeserializeAuthCredentialWithPniPresentation(serializedBytes);

        // Step 6: Verify the deserialized presentation
        SignalCrypto.VerifyAuthCredentialWithPniPresentation(
            deserializedPresentation,
            serverSecret,
            groupPublic,
            redemptionTime);

        // Assert - if we reach here, verification passed
        Assert.True(true);
    }

    [Fact]
    public void GroupPublicParams_SerializeDeserialize_RoundTripsSuccessfully()
    {
        // Arrange
        Span<byte> groupRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        groupRand.Fill(20);
        using GroupSecretParamsSafeHandle groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);
        using GroupPublicParamsSafeHandle originalPublicParams = SignalCrypto.GetGroupPublicParams(groupSecret);

        // Act - Serialize
        byte[] serializedBytes = SignalCrypto.SerializeGroupPublicParams(originalPublicParams);

        // Act - Deserialize
        using GroupPublicParamsSafeHandle deserializedPublicParams = SignalCrypto.DeserializeGroupPublicParams(serializedBytes);

        // Assert - If we can successfully deserialize without an exception, the FFI boundary is working.
        // To be absolutely certain, let's try to use the deserialized handle in a verification step.
        // We'll create a dummy presentation flow to prove the deserialized public params are mathematically sound.
        Span<byte> serverRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        serverRand.Fill(21);
        using ServerSecretParamsSafeHandle serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using ServerPublicParamsSafeHandle serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);

        Span<byte> aci = stackalloc byte[SignalCrypto.UuidLength];
        Span<byte> pni = stackalloc byte[SignalCrypto.UuidLength];
        aci.Fill((byte)'g');
        pni.Fill((byte)'p');

        const ulong redemptionTime = 40000UL * 86400UL;
        Span<byte> issueRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        issueRand.Fill(22);

        using AuthCredentialWithPniResponseSafeHandle response = SignalCrypto.IssueAuthCredentialWithPni(
            aci, pni, redemptionTime, serverSecret, issueRand);
        using AuthCredentialWithPniSafeHandle credential = SignalCrypto.ReceiveAuthCredentialWithPni(
            response, aci, pni, redemptionTime, serverPublic);

        Span<byte> presentRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        presentRand.Fill(23);
        using AuthCredentialWithPniPresentationSafeHandle presentation = SignalCrypto.PresentAuthCredentialWithPni(
            credential, serverPublic, groupSecret, presentRand);

        // Final Assert: Verify using the DESERIALIZED group public params
        SignalCrypto.VerifyAuthCredentialWithPniPresentation(
            presentation,
            serverSecret,
            deserializedPublicParams,
            redemptionTime);

        Assert.True(true);
    }

    [Fact]
    public void ServerPublicParams_SerializeDeserialize_RoundTripsSuccessfully()
    {
        // Arrange
        Span<byte> serverRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        serverRand.Fill(30);
        using ServerSecretParamsSafeHandle serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using ServerPublicParamsSafeHandle originalPublicParams = SignalCrypto.GetServerPublicParams(serverSecret);

        // Act - Serialize
        byte[] serializedBytes = SignalCrypto.SerializeServerPublicParams(originalPublicParams);

        // Act - Deserialize
        using ServerPublicParamsSafeHandle deserializedPublicParams = SignalCrypto.DeserializeServerPublicParams(serializedBytes);

        // Assert - If we can successfully deserialize without an exception, the FFI boundary is working.
        // Let's prove they are mathematically sound by running a presentation flow.
        Span<byte> groupRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        groupRand.Fill(31);
        using GroupSecretParamsSafeHandle groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);
        using GroupPublicParamsSafeHandle groupPublic = SignalCrypto.GetGroupPublicParams(groupSecret);

        Span<byte> aci = stackalloc byte[SignalCrypto.UuidLength];
        Span<byte> pni = stackalloc byte[SignalCrypto.UuidLength];
        aci.Fill((byte)'s');
        pni.Fill((byte)'p');

        const ulong redemptionTime = 50000UL * 86400UL;
        Span<byte> issueRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        issueRand.Fill(32);

        using AuthCredentialWithPniResponseSafeHandle response = SignalCrypto.IssueAuthCredentialWithPni(
            aci, pni, redemptionTime, serverSecret, issueRand);
        
        // Final Assert step 1: Receive using DESERIALIZED server public params
        using AuthCredentialWithPniSafeHandle credential = SignalCrypto.ReceiveAuthCredentialWithPni(
            response, aci, pni, redemptionTime, deserializedPublicParams);

        Span<byte> presentRand = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        presentRand.Fill(33);
        
        // Final Assert step 2: Present using DESERIALIZED server public params
        using AuthCredentialWithPniPresentationSafeHandle presentation = SignalCrypto.PresentAuthCredentialWithPni(
            credential, deserializedPublicParams, groupSecret, presentRand);

        SignalCrypto.VerifyAuthCredentialWithPniPresentation(
            presentation,
            serverSecret,
            groupPublic,
            redemptionTime);

        Assert.True(true);
    }

    [Fact]
    public void Generate_WithWrongLengthRandomness_ThrowsArgumentException()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength - 1];

        // Act
        try
        {
            _ = SignalCrypto.GenerateGroupSecretParams(randomness);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    [Fact]
    public void GetGroupId_WithWrongLengthOutputBuffer_ThrowsArgumentException()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(12);
        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);

        Span<byte> outBuffer = stackalloc byte[SignalCrypto.GroupMasterKeyLength - 1];

        // Act
        try
        {
            SignalCrypto.GetGroupId(secretParams, outBuffer);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    [Fact]
    public void GetBlobKey_WithWrongLengthOutputBuffer_ThrowsArgumentException()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(13);
        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);

        Span<byte> outBuffer = stackalloc byte[SignalCrypto.GroupMasterKeyLength - 1];

        // Act
        try
        {
            SignalCrypto.GetBlobKey(secretParams, outBuffer);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    [Fact]
    public void DeserializeMasterKey_WithWrongLength_ThrowsArgumentException()
    {
        // Arrange
        Span<byte> bytes = stackalloc byte[SignalCrypto.GroupMasterKeyLength - 1];

        // Act
        try
        {
            _ = SignalCrypto.DeserializeGroupMasterKey(bytes);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    [Fact]
    public void SafeHandle_Dispose_IsIdempotent()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(3);

        GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);

        // Act
        secretParams.Dispose();
        secretParams.Dispose();

        // Assert
        Assert.True(secretParams.IsClosed);
    }

    [Fact]
    public void SafeHandle_Finalizer_DoesNotCrash()
    {
        // Act
        AllocateSecretParamsWithoutDispose();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        // Assert
        Assert.True(true);
    }

    [Fact]
    public async Task ConcurrentDispose_DoesNotCrash()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(5);
        GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);

        // Act
        Task t1 = Task.Run(() => secretParams.Dispose());
        Task t2 = Task.Run(() => secretParams.Dispose());
        await Task.WhenAll(t1, t2);

        // Assert
        Assert.True(secretParams.IsClosed);
    }

    // Feature 1: ServerGroupId tests
    [Fact]
    public void GetServerGroupId_WithValidParams_Writes32Bytes()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(14);
        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);
        Span<byte> serverGroupId = stackalloc byte[SignalCrypto.GroupMasterKeyLength];

        // Act
        SignalCrypto.GetServerGroupId(secretParams, serverGroupId);

        // Assert
        bool anyNonZero = false;
        for (int i = 0; i < SignalCrypto.GroupMasterKeyLength; i++)
        {
            anyNonZero |= serverGroupId[i] != 0;
        }
        Assert.True(anyNonZero);
    }

    [Fact]
    public void GetServerGroupId_WithWrongLengthBuffer_ThrowsArgumentException()
    {
        // Arrange
        Span<byte> randomness = stackalloc byte[SignalCrypto.GroupMasterKeyLength];
        randomness.Fill(15);
        using GroupSecretParamsSafeHandle secretParams = SignalCrypto.GenerateGroupSecretParams(randomness);
        Span<byte> outBuffer = stackalloc byte[SignalCrypto.GroupMasterKeyLength - 1];

        // Act
        try
        {
            SignalCrypto.GetServerGroupId(secretParams, outBuffer);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    // Feature 2: SenderKeyRecord tests
    [Fact]
    public void SenderAddress_CanExtractNameAndDeviceId()
    {
        // Arrange
        Span<byte> expectedUuid = stackalloc byte[16];
        expectedUuid.Fill((byte)'c');
        uint expectedDeviceId = 5;

        // Act
        using SenderAddressSafeHandle address = SignalCrypto.NewSenderAddress(expectedUuid, expectedDeviceId);

        Guid extractedName = SignalCrypto.GetSenderAddressName(address.DangerousGetHandle());
        uint extractedDeviceId = SignalCrypto.GetSenderAddressDeviceId(address.DangerousGetHandle());

        // Assert
        Assert.Equal(new Guid(expectedUuid), extractedName);
        Assert.Equal(expectedDeviceId, extractedDeviceId);
    }

    [Fact]
    public void SenderKeyRecord_SerializeDeserialize_RoundTrips()
    {
        // ARRANGE - Create a valid SenderKeyRecord via GroupSessionBuilder
        using var store = new InMemorySenderKeyStore();
        Span<byte> uuid = stackalloc byte[SignalCrypto.UuidLength];
        uuid.Fill((byte)'a');
        using var address = SignalCrypto.NewSenderAddress(uuid, 1);
        Guid distributionId = Guid.NewGuid();

        // Create a distribution message, which internally creates a SenderKeyRecord
        using var distributionMessage = SignalCrypto.CreateSenderKeyDistributionMessage(
            store.CreateVTable(), address, distributionId);

        // The store now contains a serialized SenderKeyRecord
        // Get it from the cache
        byte[] serializedRecord = store.Cache.Values.First();

        // ACT - Deserialize the record
        using var deserializedRecord = SignalCrypto.DeserializeSenderKeyRecord(serializedRecord);

        // ACT - Serialize it again (requires a buffer)
        byte[] reserializedRecord = new byte[serializedRecord.Length];
        int bytesWritten = SignalCrypto.SerializeSenderKeyRecord(deserializedRecord, reserializedRecord);

        // ASSERT - The reserialized bytes should match the original
        Assert.Equal(serializedRecord.Length, bytesWritten);
        Assert.Equal(serializedRecord, reserializedRecord);
    }

    [Fact]
    public void SenderKeyRecord_Deserialize_WithEmptyBytes_ThrowsArgumentException()
    {
        // Arrange
        byte[] bytes = Array.Empty<byte>();

        // Act
        try
        {
            _ = SignalCrypto.DeserializeSenderKeyRecord(bytes);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    // Feature 3: SenderAddress and SenderKeyDistributionMessage tests
    [Fact]
    public void NewSenderAddress_WithValidUuid_ReturnsValidHandle()
    {
        // Arrange
        Span<byte> uuid = stackalloc byte[SignalCrypto.UuidLength];
        uuid.Fill(16);
        uint deviceId = 1;

        // Act
        using SenderAddressSafeHandle address = SignalCrypto.NewSenderAddress(uuid, deviceId);

        // Assert
        Assert.False(address.IsInvalid);
    }

    [Fact]
    public void NewSenderAddress_WithWrongLength_ThrowsArgumentException()
    {
        // Arrange
        Span<byte> uuid = stackalloc byte[SignalCrypto.UuidLength - 1];
        uint deviceId = 1;

        // Act
        try
        {
            _ = SignalCrypto.NewSenderAddress(uuid, deviceId);
        }
        catch (ArgumentException)
        {
            // Assert
            return;
        }

        Assert.Fail("Expected ArgumentException was not thrown.");
    }

    [Fact]
    public void SenderKeyDistributionMessage_SerializeDeserialize_RoundTrips()
    {
        // ARRANGE - Create a valid SenderKeyDistributionMessage via GroupSessionBuilder
        using var store = new InMemorySenderKeyStore();
        Span<byte> uuid = stackalloc byte[SignalCrypto.UuidLength];
        uuid.Fill((byte)'a');
        using var address = SignalCrypto.NewSenderAddress(uuid, 1);
        Guid distributionId = Guid.NewGuid();

        using var distributionMessage = SignalCrypto.CreateSenderKeyDistributionMessage(
            store.CreateVTable(), address, distributionId);

        // ACT - Serialize the message
        byte[] serializedMessage = SignalCrypto.SerializeSenderKeyDistributionMessage(distributionMessage);

        // ACT - Deserialize it
        using var deserializedMessage = SignalCrypto.DeserializeSenderKeyDistributionMessage(serializedMessage);

        // ACT - Serialize it again
        byte[] reserializedMessage = SignalCrypto.SerializeSenderKeyDistributionMessage(deserializedMessage);

        // ASSERT - The reserialized bytes should match the original
        Assert.Equal(serializedMessage, reserializedMessage);
    }

    // Feature 4: GroupCipher and SenderKeyMessage tests
    [Fact]
    public void GetKeyId_WithValidMessage_ReturnsKeyId()
    {
        // ARRANGE - Create a valid SenderKeyMessage via GroupCipher
        using var store = new InMemorySenderKeyStore();
        Span<byte> uuid = stackalloc byte[SignalCrypto.UuidLength];
        uuid.Fill((byte)'a');
        using var address = SignalCrypto.NewSenderAddress(uuid, 1);
        Guid distributionId = Guid.NewGuid();

        // Establish session
        using var distributionMessage = SignalCrypto.CreateSenderKeyDistributionMessage(
            store.CreateVTable(), address, distributionId);

        // Encrypt a message
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("test message");
        using var ciphertextMessage = SignalCrypto.EncryptGroupMessage(
            store.CreateVTable(), address, distributionId, plaintext);

        // ACT - Extract the key ID
        uint keyId = SignalCrypto.GetKeyId(ciphertextMessage);

        // ASSERT - Key ID should be valid (non-zero)
        Assert.NotEqual(0u, keyId);
    }

    [Fact]
    public void SenderKeyMessage_SerializeDeserialize_RoundTrips()
    {
        // ARRANGE - Create a valid SenderKeyMessage via GroupCipher
        using var store = new InMemorySenderKeyStore();
        Span<byte> uuid = stackalloc byte[SignalCrypto.UuidLength];
        uuid.Fill((byte)'a');
        using var address = SignalCrypto.NewSenderAddress(uuid, 1);
        Guid distributionId = Guid.NewGuid();

        // Establish session
        using var distributionMessage = SignalCrypto.CreateSenderKeyDistributionMessage(
            store.CreateVTable(), address, distributionId);

        // Encrypt a message
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("test message");
        using var ciphertextMessage = SignalCrypto.EncryptGroupMessage(
            store.CreateVTable(), address, distributionId, plaintext);

        // ACT - Serialize the message
        byte[] serializedMessage = SignalCrypto.SerializeSenderKeyMessage(ciphertextMessage);

        // ACT - Deserialize it
        using var deserializedMessage = SignalCrypto.DeserializeSenderKeyMessage(serializedMessage);

        // ACT - Serialize it again
        byte[] reserializedMessage = SignalCrypto.SerializeSenderKeyMessage(deserializedMessage);

        // ASSERT - The reserialized bytes should match the original
        Assert.Equal(serializedMessage, reserializedMessage);
    }

    // Group V2 Round-Trip Tests
    [Fact]
    public void ProcessSenderKeyDistributionMessage_GivenValidMessageFromAlice_BobRegistersSessionWithoutError()
    {
        // ARRANGE
        using var aliceStore = new InMemorySenderKeyStore();
        using var bobStore = new InMemorySenderKeyStore();
        
        // Create Alice's address
        Span<byte> aliceUuid = stackalloc byte[SignalCrypto.UuidLength];
        aliceUuid.Fill((byte)'a');
        using var aliceAddress = SignalCrypto.NewSenderAddress(aliceUuid, 1);

        // Generate a distribution ID
        Guid distributionId = Guid.NewGuid();

        // ACT - Alice creates the distribution message (Simulating group invite)
        using var distributionMessage = SignalCrypto.CreateSenderKeyDistributionMessage(
            aliceStore.CreateVTable(), 
            aliceAddress,
            distributionId);

        // ACT - Bob processes Alice's message
        SignalCrypto.ProcessSenderKeyDistributionMessage(
            bobStore.CreateVTable(), 
            aliceAddress, 
            distributionMessage);

        // ASSERT
        // We do not reflect into the crypto state. We assert the behavioral side-effect:
        // Bob's store MUST now contain a record for Alice's address and distribution ID.
        // The cache key format is "senderAddressPtr:distributionId"
        Assert.True(bobStore.Cache.Count > 0);
    }

    [Fact]
    public void DecryptGroupMessage_GivenValidCiphertextFromAlice_BobRecoversOriginalPlaintext()
    {
        // ARRANGE - Fully establish the session first
        using var aliceStore = new InMemorySenderKeyStore();
        using var bobStore = new InMemorySenderKeyStore();
        
        // Create Alice's address
        Span<byte> aliceUuid = stackalloc byte[SignalCrypto.UuidLength];
        aliceUuid.Fill((byte)'a');
        using var aliceAddress = SignalCrypto.NewSenderAddress(aliceUuid, 1);
        
        // Generate a distribution ID
        Guid distributionId = Guid.NewGuid();

        // Alice creates the distribution message
        using var distributionMessage = SignalCrypto.CreateSenderKeyDistributionMessage(
            aliceStore.CreateVTable(), 
            aliceAddress,
            distributionId);
        
        // Bob processes Alice's message
        SignalCrypto.ProcessSenderKeyDistributionMessage(
            bobStore.CreateVTable(), 
            aliceAddress, 
            distributionMessage);

        var originalPlaintext = System.Text.Encoding.UTF8.GetBytes("The Relay is blind.");

        // ACT - Alice encrypts the message
        using var ciphertextMessage = SignalCrypto.EncryptGroupMessage(
            aliceStore.CreateVTable(), 
            aliceAddress,
            distributionId,
            originalPlaintext);

        // ACT - Bob decrypts the message
        var recoveredPlaintext = SignalCrypto.DecryptGroupMessage(
            bobStore.CreateVTable(), 
            aliceAddress, 
            ciphertextMessage);

        // ASSERT
        // Black Box check: the output must perfectly match the input.
        Assert.Equal(originalPlaintext, recoveredPlaintext);
    }

    [Fact]
    public void AuthCredentialWithPni_SerializedRoundTrip_AndAciCiphertext_MatchesEncryptDecryptAci()
    {
        byte[] serverRand = new byte[32];
        byte[] groupRand = new byte[32];
        byte[] issueRand = new byte[32];
        byte[] presentRand = new byte[32];
        byte[] aci = new byte[16];
        byte[] pni = new byte[16];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serverRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(groupRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(issueRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(presentRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(aci);
        System.Security.Cryptography.RandomNumberGenerator.Fill(pni);

        // Redemption time aligned to UTC midnight (Signal ZKGroup requirement)
        ulong redemptionTime = (ulong)(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 86400) * 86400;

        // 1. Server generates and persists ServerSecretParams
        using var origServerSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        byte[] serverSecretBytes = SignalCrypto.SerializeServerSecretParams(origServerSecret);
        using var serverSecret = SignalCrypto.DeserializeServerSecretParams(serverSecretBytes);
        using var serverPub = SignalCrypto.GetServerPublicParams(serverSecret);

        // 2. Group secret/public params
        using var groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);
        using var groupPub = SignalCrypto.GetGroupPublicParams(groupSecret);

        // 3. Server issues credential and serializes response over the wire
        using var origResp = SignalCrypto.IssueAuthCredentialWithPni(aci, pni, redemptionTime, serverSecret, issueRand);
        byte[] respBytes = SignalCrypto.SerializeAuthCredentialWithPniResponse(origResp);
        using var wireResp = SignalCrypto.DeserializeAuthCredentialWithPniResponse(respBytes);

        // 4. Client receives credential, persists it, reloads it, and creates presentation
        using var origCred = SignalCrypto.ReceiveAuthCredentialWithPni(wireResp, aci, pni, redemptionTime, serverPub);
        byte[] credBytes = SignalCrypto.SerializeAuthCredentialWithPni(origCred);
        using var persistedCred = SignalCrypto.DeserializeAuthCredentialWithPni(credBytes);

        using var origPres = SignalCrypto.PresentAuthCredentialWithPni(persistedCred, serverPub, groupSecret, presentRand);
        byte[] presBytes = SignalCrypto.SerializeAuthCredentialWithPniPresentation(origPres);
        using var wirePres = SignalCrypto.DeserializeAuthCredentialWithPniPresentation(presBytes);

        // 5. Server verifies presentation and extracts ACI ciphertext
        SignalCrypto.VerifyAuthCredentialWithPniPresentation(wirePres, serverSecret, groupPub, redemptionTime);
        byte[] presAciCiphertext = SignalCrypto.GetAciCiphertext(wirePres);

        // 6. Client EncryptAci matches presentation's UuidCiphertext and DecryptAci recovers ACI
        byte[] encryptedAci = SignalCrypto.EncryptAci(groupSecret, aci);
        Assert.Equal(SignalCrypto.UuidCiphertextLength, presAciCiphertext.Length);
        Assert.Equal(encryptedAci, presAciCiphertext);

        Span<byte> decryptedAci = stackalloc byte[16];
        SignalCrypto.DecryptAci(groupSecret, presAciCiphertext, decryptedAci);
        Assert.True(decryptedAci.SequenceEqual(aci));
    }

    [Fact]
    public void Deserialization_WithCorruptedBytes_ThrowsCryptographicException()
    {
        byte[] garbage = [0x01, 0x02, 0x03, 0x04, 0x05];
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() => SignalCrypto.DeserializeServerSecretParams(garbage));
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() => SignalCrypto.DeserializeAuthCredentialWithPniResponse(garbage));
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() => SignalCrypto.DeserializeAuthCredentialWithPni(garbage));
    }

    [Fact]
    public void EncryptDecryptAci_DifferentGroupOrDifferentAci_DoesNotCollide()
    {
        byte[] rand1 = new byte[32];
        byte[] rand2 = new byte[32];
        byte[] aciA = new byte[16];
        byte[] aciB = new byte[16];
        System.Security.Cryptography.RandomNumberGenerator.Fill(rand1);
        System.Security.Cryptography.RandomNumberGenerator.Fill(rand2);
        System.Security.Cryptography.RandomNumberGenerator.Fill(aciA);
        System.Security.Cryptography.RandomNumberGenerator.Fill(aciB);

        using var group1 = SignalCrypto.GenerateGroupSecretParams(rand1);
        using var group2 = SignalCrypto.GenerateGroupSecretParams(rand2);

        byte[] ctA = SignalCrypto.EncryptAci(group1, aciA);
        byte[] ctB = SignalCrypto.EncryptAci(group1, aciB);
        Assert.NotEqual(ctA, ctB);

        // Decrypting group1's ciphertext under group2 must not recover aciA (throws or fails verification)
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
        {
            Span<byte> outAci = stackalloc byte[16];
            SignalCrypto.DecryptAci(group2, ctA, outAci);
        });
    }

    [Fact]
    public void X25519_Agreement_IsSymmetricBetweenPeers()
    {
        Span<byte> alicePriv = stackalloc byte[SignalCrypto.X25519KeyLength];
        Span<byte> alicePub = stackalloc byte[SignalCrypto.X25519KeyLength];
        Span<byte> bobPriv = stackalloc byte[SignalCrypto.X25519KeyLength];
        Span<byte> bobPub = stackalloc byte[SignalCrypto.X25519KeyLength];
        SignalCrypto.GenerateX25519KeyPair(alicePriv, alicePub);
        SignalCrypto.GenerateX25519KeyPair(bobPriv, bobPub);

        Span<byte> aliceSecret = stackalloc byte[SignalCrypto.X25519KeyLength];
        Span<byte> bobSecret = stackalloc byte[SignalCrypto.X25519KeyLength];
        SignalCrypto.X25519CalculateAgreement(alicePriv, bobPub, aliceSecret);
        SignalCrypto.X25519CalculateAgreement(bobPriv, alicePub, bobSecret);

        Assert.True(aliceSecret.SequenceEqual(bobSecret));
        Assert.False(aliceSecret.SequenceEqual(new byte[32]));
    }

    [Fact]
    public void MlKem1024_EncapsulateDecapsulate_RecoversMatchingSharedSecret()
    {
        byte[] sk = new byte[SignalCrypto.MlKem1024SecretKeyLength];
        byte[] pk = new byte[SignalCrypto.MlKem1024PublicKeyLength];
        byte[] ct = new byte[SignalCrypto.MlKem1024CiphertextLength];
        byte[] ssSender = new byte[SignalCrypto.MlKem1024SharedSecretLength];
        byte[] ssReceiver = new byte[SignalCrypto.MlKem1024SharedSecretLength];

        SignalCrypto.MlKem1024GenerateKeyPair(sk, pk);
        SignalCrypto.MlKem1024Encapsulate(pk, ct, ssSender);
        SignalCrypto.MlKem1024Decapsulate(sk, ct, ssReceiver);

        Assert.Equal(ssSender, ssReceiver);
        Assert.NotEqual(new byte[32], ssSender);
    }

    [Fact]
    public void GroupSendEndorsement_IssueReceiveCombineRemoveVerify_FullLifecycleSucceeds()
    {
        byte[] serverRand = new byte[32];
        byte[] groupRand = new byte[32];
        byte[] issueRand = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serverRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(groupRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(issueRand);

        byte[] aliceAci = Guid.NewGuid().ToByteArray();
        byte[] bobAci = Guid.NewGuid().ToByteArray();
        byte[] charlieAci = Guid.NewGuid().ToByteArray();

        using var serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using var serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);
        using var groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);

        byte[] aliceCt = SignalCrypto.EncryptAci(groupSecret, aliceAci);
        byte[] bobCt = SignalCrypto.EncryptAci(groupSecret, bobAci);
        byte[] charlieCt = SignalCrypto.EncryptAci(groupSecret, charlieAci);

        byte[] memberCts = [.. aliceCt, .. bobCt, .. charlieCt];
        byte[] memberAcis = [.. aliceAci, .. bobAci, .. charlieAci];

        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        ulong expiration = SignalCrypto.GroupSendEndorsementDefaultExpiration(now);
        Assert.True(expiration > now);

        byte[] responseBytes = SignalCrypto.IssueGroupSendEndorsements(serverSecret, memberCts, expiration, issueRand);
        Assert.Equal(expiration, SignalCrypto.GetGroupSendEndorsementsResponseExpiration(responseBytes));

        byte[][] endorsements = SignalCrypto.ReceiveGroupSendEndorsements(
            responseBytes, memberAcis, now, groupSecret, serverPublic);
        Assert.Equal(3, endorsements.Length);

        // Single-member endorsement (Bob)
        byte[] bobToken = SignalCrypto.CreateGroupSendFullToken(endorsements[1], groupSecret, expiration);
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(bobToken, bobAci, now, serverSecret));
        Assert.False(SignalCrypto.VerifyGroupSendFullToken(bobToken, charlieAci, now, serverSecret));

        // Combined endorsement (Bob + Charlie)
        byte[] bobAndCharlieEndorsement = SignalCrypto.CombineGroupSendEndorsements([endorsements[1], endorsements[2]]);
        byte[] bobAndCharlieToken = SignalCrypto.CreateGroupSendFullToken(bobAndCharlieEndorsement, groupSecret, expiration);
        byte[] bobAndCharlieAcis = [.. bobAci, .. charlieAci];
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(bobAndCharlieToken, bobAndCharlieAcis, now, serverSecret));

        // Remove Charlie from combined -> valid for Bob only
        byte[] bobOnlyEndorsement = SignalCrypto.RemoveGroupSendEndorsement(bobAndCharlieEndorsement, endorsements[2]);
        byte[] bobOnlyToken = SignalCrypto.CreateGroupSendFullToken(bobOnlyEndorsement, groupSecret, expiration);
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(bobOnlyToken, bobAci, now, serverSecret));
        Assert.False(SignalCrypto.VerifyGroupSendFullToken(bobOnlyToken, bobAndCharlieAcis, now, serverSecret));
    }

    [Fact]
    public void GroupSendEndorsement_ExpiredOrWrongRecipient_FailsVerification()
    {
        byte[] serverRand = new byte[32];
        byte[] groupRand = new byte[32];
        byte[] issueRand = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serverRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(groupRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(issueRand);

        byte[] aliceAci = Guid.NewGuid().ToByteArray();
        byte[] bobAci = Guid.NewGuid().ToByteArray();
        byte[] outsiderAci = Guid.NewGuid().ToByteArray();

        using var serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using var serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);
        using var groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);

        byte[] memberCts = [.. SignalCrypto.EncryptAci(groupSecret, aliceAci), .. SignalCrypto.EncryptAci(groupSecret, bobAci)];
        byte[] memberAcis = [.. aliceAci, .. bobAci];

        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        ulong expiration = SignalCrypto.GroupSendEndorsementDefaultExpiration(now);

        byte[] responseBytes = SignalCrypto.IssueGroupSendEndorsements(serverSecret, memberCts, expiration, issueRand);
        byte[][] endorsements = SignalCrypto.ReceiveGroupSendEndorsements(responseBytes, memberAcis, now, groupSecret, serverPublic);
        byte[] bobToken = SignalCrypto.CreateGroupSendFullToken(endorsements[1], groupSecret, expiration);

        // Wrong recipient
        Assert.False(SignalCrypto.VerifyGroupSendFullToken(bobToken, outsiderAci, now, serverSecret));
        // Expired timestamp
        Assert.False(SignalCrypto.VerifyGroupSendFullToken(bobToken, bobAci, expiration + 1, serverSecret));
    }

    [Fact]
    public void GroupSendEndorsement_ReceiveWithMismatchedMemberList_ThrowsCryptographicException()
    {
        byte[] serverRand = new byte[32];
        byte[] groupRand = new byte[32];
        byte[] issueRand = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serverRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(groupRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(issueRand);

        byte[] aliceAci = Guid.NewGuid().ToByteArray();
        byte[] bobAci = Guid.NewGuid().ToByteArray();
        byte[] malloryAci = Guid.NewGuid().ToByteArray();

        using var serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using var serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);
        using var groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);

        byte[] memberCts = [.. SignalCrypto.EncryptAci(groupSecret, aliceAci), .. SignalCrypto.EncryptAci(groupSecret, bobAci)];
        byte[] wrongAcis = [.. aliceAci, .. malloryAci];

        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        ulong expiration = SignalCrypto.GroupSendEndorsementDefaultExpiration(now);

        byte[] responseBytes = SignalCrypto.IssueGroupSendEndorsements(serverSecret, memberCts, expiration, issueRand);

        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
            SignalCrypto.ReceiveGroupSendEndorsements(responseBytes, wrongAcis, now, groupSecret, serverPublic));
    }

    [Fact]
    public void GroupSendEndorsement_CombineAndVerification_AreOrderIndependentAndSymmetricAcrossMembers()
    {
        byte[] serverRand = new byte[32];
        byte[] groupRand = new byte[32];
        byte[] issueRand = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serverRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(groupRand);
        System.Security.Cryptography.RandomNumberGenerator.Fill(issueRand);

        byte[] aliceAci = Guid.NewGuid().ToByteArray();
        byte[] bobAci = Guid.NewGuid().ToByteArray();
        byte[] charlieAci = Guid.NewGuid().ToByteArray();

        using var serverSecret = SignalCrypto.GenerateServerSecretParams(serverRand);
        using var serverPublic = SignalCrypto.GetServerPublicParams(serverSecret);
        using var groupSecret = SignalCrypto.GenerateGroupSecretParams(groupRand);

        // Server issues a single response for {Alice, Bob, Charlie}
        byte[] memberCts =
        [
            .. SignalCrypto.EncryptAci(groupSecret, aliceAci),
            .. SignalCrypto.EncryptAci(groupSecret, bobAci),
            .. SignalCrypto.EncryptAci(groupSecret, charlieAci)
        ];

        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        ulong expiration = SignalCrypto.GroupSendEndorsementDefaultExpiration(now);
        byte[] responseBytes = SignalCrypto.IssueGroupSendEndorsements(serverSecret, memberCts, expiration, issueRand);

        // Alice receives in order [Alice, Bob, Charlie]; Bob receives the SAME response in reversed order [Charlie, Bob, Alice]
        byte[][] aliceView = SignalCrypto.ReceiveGroupSendEndorsements(
            responseBytes, [.. aliceAci, .. bobAci, .. charlieAci], now, groupSecret, serverPublic);
        byte[][] bobView = SignalCrypto.ReceiveGroupSendEndorsements(
            responseBytes, [.. charlieAci, .. bobAci, .. aliceAci], now, groupSecret, serverPublic);

        // Individual endorsements must match identically across member perspectives
        Assert.Equal(aliceView[0], bobView[2]); // Alice
        Assert.Equal(aliceView[1], bobView[1]); // Bob
        Assert.Equal(aliceView[2], bobView[0]); // Charlie

        // Combine commutativity: Combine([Bob, Charlie]) == Combine([Charlie, Bob])
        byte[] bc = SignalCrypto.CombineGroupSendEndorsements([aliceView[1], aliceView[2]]);
        byte[] cb = SignalCrypto.CombineGroupSendEndorsements([aliceView[2], aliceView[1]]);
        Assert.Equal(bc, cb);

        // Algebraic inverse: Remove(Combine([Alice, Bob, Charlie]), Alice) == Combine([Bob, Charlie])
        byte[] all = SignalCrypto.CombineGroupSendEndorsements([aliceView[0], aliceView[1], aliceView[2]]);
        byte[] allMinusAlice = SignalCrypto.RemoveGroupSendEndorsement(all, aliceView[0]);
        Assert.Equal(bc, allMinusAlice);

        // Alice -> {Bob, Charlie} verifies in EITHER recipient order; Bob -> {Alice, Charlie} verifies symmetrically
        byte[] aliceToOthersToken = SignalCrypto.CreateGroupSendFullToken(bc, groupSecret, expiration);
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(aliceToOthersToken, [.. bobAci, .. charlieAci], now, serverSecret));
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(aliceToOthersToken, [.. charlieAci, .. bobAci], now, serverSecret));

        byte[] ac = SignalCrypto.CombineGroupSendEndorsements([bobView[2], bobView[0]]); // Alice + Charlie
        byte[] bobToOthersToken = SignalCrypto.CreateGroupSendFullToken(ac, groupSecret, expiration);
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(bobToOthersToken, [.. aliceAci, .. charlieAci], now, serverSecret));
        Assert.True(SignalCrypto.VerifyGroupSendFullToken(bobToOthersToken, [.. charlieAci, .. aliceAci], now, serverSecret));

        // Cross-check: Alice's token must NOT verify for Bob's recipient set and vice versa
        Assert.False(SignalCrypto.VerifyGroupSendFullToken(aliceToOthersToken, [.. aliceAci, .. charlieAci], now, serverSecret));
        Assert.False(SignalCrypto.VerifyGroupSendFullToken(bobToOthersToken, [.. bobAci, .. charlieAci], now, serverSecret));
    }

    [Fact]
    public void SealedSenderV1_EncryptAndDecrypt_RoundTripAndRejectsExpiredOrWrongTrustRoot()
    {
        byte[] trustRootPriv = new byte[32];
        byte[] trustRootPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(trustRootPriv, trustRootPub);

        byte[] wrongRootPriv = new byte[32];
        byte[] wrongRootPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(wrongRootPriv, wrongRootPub);

        byte[] serverPriv = new byte[32];
        byte[] serverPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(serverPriv, serverPub);

        byte[] alicePriv = new byte[32];
        byte[] alicePub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(alicePriv, alicePub);

        byte[] bobPriv = new byte[32];
        byte[] bobPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(bobPriv, bobPub);

        byte[] aliceAci = Guid.NewGuid().ToByteArray();
        ulong nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        ulong expiresMs = nowMs + 86_400_000;

        byte[] serverCert = SignalCrypto.CreateServerCertificate(1, serverPub, trustRootPriv);
        byte[] senderCert = SignalCrypto.CreateSenderCertificate(aliceAci, 2, alicePub, expiresMs, serverCert, serverPriv);

        byte[] innerCt = System.Text.Encoding.UTF8.GetBytes("inner-double-ratchet-ciphertext");
        byte[] sealedV1 = SignalCrypto.SealedSenderEncryptV1(
            alicePriv,
            bobPub,
            senderCert,
            SignalCrypto.CiphertextTypeWhisper,
            SignalCrypto.ContentHintResendable,
            innerCt);

        Assert.Equal(0x11, sealedV1[0]);

        var decrypted = SignalCrypto.SealedSenderDecrypt(bobPriv, trustRootPub, nowMs, sealedV1);
        Assert.Equal(aliceAci, decrypted.SenderAci16);
        Assert.Equal((byte)2, decrypted.SenderDeviceId);
        Assert.Equal(alicePub, decrypted.SenderIdentityKey32);
        Assert.Equal(expiresMs, decrypted.CertificateExpiresAtUnixMs);
        Assert.Equal(SignalCrypto.CiphertextTypeWhisper, decrypted.MessageType);
        Assert.Equal(SignalCrypto.ContentHintResendable, decrypted.ContentHint);
        Assert.Null(decrypted.GroupId);
        Assert.Equal(innerCt, decrypted.InnerCiphertext);

        // Expired certificate rejected
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
            SignalCrypto.SealedSenderDecrypt(bobPriv, trustRootPub, expiresMs + 1, sealedV1));

        // Wrong trust root rejected
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
            SignalCrypto.SealedSenderDecrypt(bobPriv, wrongRootPub, nowMs, sealedV1));

        // Wrong recipient private key rejected
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
            SignalCrypto.SealedSenderDecrypt(alicePriv, trustRootPub, nowMs, sealedV1));
    }

    [Fact]
    public void SealedSenderV2Mrm_EncryptParseSliceAndDecrypt_MultiRecipientAndMultiDevice()
    {
        byte[] trustRootPriv = new byte[32];
        byte[] trustRootPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(trustRootPriv, trustRootPub);

        byte[] serverPriv = new byte[32];
        byte[] serverPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(serverPriv, serverPub);

        byte[] alicePriv = new byte[32];
        byte[] alicePub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(alicePriv, alicePub);

        byte[] bobPriv = new byte[32];
        byte[] bobPub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(bobPriv, bobPub);

        byte[] charliePriv = new byte[32];
        byte[] charliePub = new byte[32];
        SignalCrypto.GenerateX25519KeyPair(charliePriv, charliePub);

        byte[] aliceAci = Guid.NewGuid().ToByteArray();
        byte[] bobAci = Guid.NewGuid().ToByteArray();
        byte[] charlieAci = Guid.NewGuid().ToByteArray();
        byte[] excludedAci = Guid.NewGuid().ToByteArray();
        byte[] groupId = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(groupId);

        ulong nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        ulong expiresMs = nowMs + 86_400_000;

        byte[] serverCert = SignalCrypto.CreateServerCertificate(7, serverPub, trustRootPriv);
        byte[] senderCert = SignalCrypto.CreateSenderCertificate(aliceAci, 1, alicePub, expiresMs, serverCert, serverPriv);

        var targets = new List<SignalCrypto.SealedSenderRecipientTarget>
        {
            new(bobAci, 1, 1001, bobPub),
            new(bobAci, 2, 1002, bobPub),
            new(charlieAci, 1, 2001, charliePub),
        };

        byte[] sharedSenderKeyCt = System.Text.Encoding.UTF8.GetBytes("shared-sender-key-ciphertext");
        byte[] mrm = SignalCrypto.SealedSenderMultiRecipientEncrypt(
            alicePriv,
            targets,
            senderCert,
            SignalCrypto.CiphertextTypeSenderKey,
            SignalCrypto.ContentHintImplicit,
            sharedSenderKeyCt,
            groupId,
            [excludedAci]);

        Assert.Equal(0x23, mrm[0]);

        var sliced = SignalCrypto.SealedSenderParseAndSliceMrm(mrm);
        Assert.Equal(3, sliced.Count);

        // Bob has 2 devices and a valid v2 ReceivedMessage (0x22)
        Assert.Equal(bobAci, sliced[0].RecipientAci16);
        Assert.Equal(2, sliced[0].Devices.Count);
        Assert.Equal(((byte)1, (ushort)1001), sliced[0].Devices[0]);
        Assert.Equal(((byte)2, (ushort)1002), sliced[0].Devices[1]);
        Assert.NotNull(sliced[0].ReceivedMessageBytes);
        Assert.Equal(0x22, sliced[0].ReceivedMessageBytes![0]);

        // Charlie has 1 device
        Assert.Equal(charlieAci, sliced[1].RecipientAci16);
        Assert.Single(sliced[1].Devices);
        Assert.Equal(((byte)1, (ushort)2001), sliced[1].Devices[0]);
        Assert.NotNull(sliced[1].ReceivedMessageBytes);

        // Excluded recipient has 0 devices and null payload
        Assert.Equal(excludedAci, sliced[2].RecipientAci16);
        Assert.Empty(sliced[2].Devices);
        Assert.Null(sliced[2].ReceivedMessageBytes);

        // Both Bob and Charlie decrypt their respective slices
        var bobDec = SignalCrypto.SealedSenderDecrypt(bobPriv, trustRootPub, nowMs, sliced[0].ReceivedMessageBytes!);
        Assert.Equal(aliceAci, bobDec.SenderAci16);
        Assert.Equal((byte)1, bobDec.SenderDeviceId);
        Assert.Equal(alicePub, bobDec.SenderIdentityKey32);
        Assert.Equal(SignalCrypto.CiphertextTypeSenderKey, bobDec.MessageType);
        Assert.Equal(SignalCrypto.ContentHintImplicit, bobDec.ContentHint);
        Assert.Equal(groupId, bobDec.GroupId);
        Assert.Equal(sharedSenderKeyCt, bobDec.InnerCiphertext);

        var charlieDec = SignalCrypto.SealedSenderDecrypt(charliePriv, trustRootPub, nowMs, sliced[1].ReceivedMessageBytes!);
        Assert.Equal(aliceAci, charlieDec.SenderAci16);
        Assert.Equal(sharedSenderKeyCt, charlieDec.InnerCiphertext);

        // Bob cannot decrypt Charlie's slice
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
            SignalCrypto.SealedSenderDecrypt(bobPriv, trustRootPub, nowMs, sliced[1].ReceivedMessageBytes!));
    }
}