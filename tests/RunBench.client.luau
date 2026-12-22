--!strict

local ReplicatedStorage = game:GetService("ReplicatedStorage")

local BATCH_SECONDS = 0.02
local BATCHES = 5
local ONLY: { [string]: boolean }? = nil

local function Load(Path: { string }): any
	local Ok, Result = pcall(function(): any
		local Instance: Instance = ReplicatedStorage
		for _, Name in Path do
			Instance = Instance:WaitForChild(Name, 5) :: Instance
		end
		return (require :: any)(Instance)
	end)
	return if Ok then Result else nil
end

local function Bytes(Size: number, Salt: number): buffer
	local Result = buffer.create(Size)
	for Index = 0, Size - 1 do
		buffer.writeu8(Result, Index, (Index * 131 + Salt) % 256)
	end
	return Result
end

local function Run(Case: string, Library: string, Callback: () -> ())
	if ONLY and not ONLY[Library] then
		return
	end

	local Ok = pcall(Callback)
	if not Ok then
		print(string.format("%-28s %-24s %s", Case, Library, "unavailable"))
		return
	end

	local Calls = 1
	while true do
		local Start = os.clock()
		for _ = 1, Calls do
			Callback()
		end
		if os.clock() - Start >= BATCH_SECONDS then
			break
		end
		Calls *= 2
		task.wait()
	end

	local Best = math.huge
	for _ = 1, BATCHES do
		local Start = os.clock()
		for _ = 1, Calls do
			Callback()
		end
		Best = math.min(Best, (os.clock() - Start) / Calls)
		task.wait()
	end

	print(string.format("%-28s %-24s %12.2f us", Case, Library, Best * 1e6))
end

local Cryptography = Load({ "Cryptography" })
local HashLib = Load({ "Hashlib" })
local Gamer = Load({ "Gamer" })
local Service = {
	Sha2 = Load({ "CryptographyService", "Util", "Sha2" }),
	Sha3 = Load({ "CryptographyService", "Util", "Sha3" }),
	Hmac = Load({ "CryptographyService", "Util", "Hmac" }),
	ChaCha20 = Load({ "CryptographyService", "Util", "ChaCha20" }),
	Poly1305 = Load({ "CryptographyService", "Util", "Poly1305" }),
	Aead = Load({ "CryptographyService", "Util", "Aead" }),
}
local Dekkonot = {
	SHA256 = Load({ "Dekkonot", "SHA256" }),
	SHA512 = Load({ "Dekkonot", "SHA512" }),
}
local MrRoblick = Load({ "MrRoblick" })
local EncryptedNet = Load({ "EncryptedNet", "chacha20" })
local RobloxGamerPro = Load({ "AES" })
local Reselim = Load({ "Reselim" })
local Lute = Load({ "Lute" })

local Hashing, Encryption, Verification, Utilities =
	Cryptography.Hashing, Cryptography.Encryption, Cryptography.Verification, Cryptography.Utilities
local SHA256Core = Load({ "Cryptography", "Hashing", "SHA2", "SHA256" })
local ChaChaCore = Load({ "Cryptography", "Encryption", "AEAD", "ChaCha" })
local Poly1305Core = Load({ "Cryptography", "Encryption", "AEAD", "Poly1305" })

local Data, Large = Bytes(51200, 7), Bytes(1048576, 3)
local Message, Key, Nonce = Bytes(64, 11), Bytes(32, 13), Bytes(12, 17)
local DataString, KeyString = buffer.tostring(Data), buffer.tostring(Key)
local Output = buffer.create(32)
local KeyBytes, NonceBytes = table.create(32, 0), table.create(12, 0)
for Index = 0, 31 do
	KeyBytes[Index + 1] = buffer.readu8(Key, Index)
end
for Index = 0, 11 do
	NonceBytes[Index + 1] = buffer.readu8(Nonce, Index)
end

print("Cryptography bench, best of five batches")

local SHA256, SHA512 = Hashing.SHA2.SHA256.Digest, Hashing.SHA2.SHA512.Digest
Run("SHA-256 50 KB", "rbx-cryptography", function() SHA256(Data) end)
Run("SHA-256 50 KB", "rbx-cryptography Luau", function() SHA256Core.Digest_Internal(Data, SHA256Core.IV_256, 32) end)
Run("SHA-256 50 KB", "HashLib", function() HashLib.sha256(DataString) end)
Run("SHA-256 50 KB", "Gamer", function() Gamer.SHA256.hash(DataString) end)
Run("SHA-256 50 KB", "CryptographyService", function() Service.Sha2.SHA256.Hash(Data) end)
Run("SHA-256 50 KB", "Dekkonot", function() Dekkonot.SHA256(DataString) end)

Run("SHA-512 50 KB", "rbx-cryptography", function() SHA512(Data) end)
Run("SHA-512 50 KB", "HashLib", function() HashLib.sha512(DataString) end)
Run("SHA-512 50 KB", "CryptographyService", function() Service.Sha2.SHA512.Hash(Data) end)
Run("SHA-512 50 KB", "Dekkonot", function() Dekkonot.SHA512(DataString) end)

Run("SHA3-512 50 KB", "rbx-cryptography", function() Hashing.SHA3.SHA3_512.Digest(Data) end)
Run("SHA3-512 50 KB", "HashLib", function() HashLib.sha3x512(DataString) end)
Run("SHA3-512 50 KB", "CryptographyService", function() Service.Sha3.SHA3_512.Hash(Data) end)

Run("BLAKE3 50 KB", "rbx-cryptography", function() Hashing.Blake3.Digest(Data) end)
Run("BLAKE3 50 KB", "rbx-cryptography Luau", function() Hashing.Blake3.Digest(Data, 64) end)

Run("HMAC-SHA256 50 KB", "rbx-cryptography", function() Hashing.SHA2.SHA256.HMAC(Data, Key) end)
Run("HMAC-SHA256 50 KB", "HashLib", function() HashLib.hmac(HashLib.sha256, KeyString, DataString) end)
Run("HMAC-SHA256 50 KB", "Gamer", function() Gamer.HMAC.sha256(KeyString, DataString) end)
Run("HMAC-SHA256 50 KB", "CryptographyService", function() Service.Hmac.Compute(Service.Sha2.SHA256, Key, Data) end)
Run("KMAC-128 50 KB", "rbx-cryptography", function() Hashing.KMAC.KMAC128(Data, Key, Output) end)
Run("KMAC-256 50 KB", "rbx-cryptography", function() Hashing.KMAC.KMAC256(Data, Key, Output) end)

Run("ChaCha20 50 KB", "rbx-cryptography", function() ChaChaCore.ChaCha20(Data, Key, Nonce) end)
Run("ChaCha20 50 KB", "CryptographyService", function() Service.ChaCha20.Apply(Key, Nonce, 1, Data) end)
Run("ChaCha20 50 KB", "MrRoblick", function() MrRoblick.ChaCha20(Data, Key, Nonce) end)
Run("ChaCha20 50 KB", "EncryptedNet", function() EncryptedNet.crypt(DataString, KeyBytes, NonceBytes) end)
Run("Poly1305 50 KB", "rbx-cryptography", function() Poly1305Core.Tag(Data, Key) end)
Run("Poly1305 50 KB", "CryptographyService", function() Service.Poly1305.Mac(Key, Data) end)
Run("ChaCha20-Poly1305 50 KB", "rbx-cryptography", function() Encryption.ChaCha20Poly1305.Encrypt(Data, Key, Nonce) end)
Run("ChaCha20-Poly1305 50 KB", "CryptographyService", function() Service.Aead.Seal(Key, Nonce, Data) end)
local AesData = Bytes(51200, 7)
Run("AES-256-GCM 50 KB", "rbx-cryptography", function() Encryption.AES.Encrypt(Data, Key, Nonce) end)
Run("AES-256-GCM 50 KB", "RobloxGamerPro200007 CTR", function()
	RobloxGamerPro.new(Key, RobloxGamerPro.modes.CTR, RobloxGamerPro.pads.None):Encrypt(AesData)
end)
local LargeOut = buffer.create(1048576)
Run("XOR 1 MB", "rbx-cryptography", function() Utilities.XOR(Large, Key) end)
Run("XOR 1 MB", "rbx-cryptography (reusing)", function() Utilities.XOR(Large, Key, LargeOut) end)
Run("XOR 1 MB", "Gamer", function() Gamer.XOR.crypt(Large, Key) end)

local Ed25519 = Verification.Ed25519
local PublicKey = Ed25519.PublicKey(Key)
local Signature = Ed25519.Sign(Message, Key, PublicKey)
Run("Ed25519 public key", "rbx-cryptography", function() Ed25519.PublicKey(Key) end)
Run("Ed25519 sign", "rbx-cryptography", function() Ed25519.Sign(Message, Key, PublicKey) end)
Run("Ed25519 verify", "rbx-cryptography", function() Ed25519.Verify(Message, PublicKey, Signature) end)
local PeerKey = Verification.X25519.PublicKey(Bytes(32, 19))
Run("X25519 exchange", "rbx-cryptography", function() Verification.X25519.Exchange(Key, PeerKey) end)

local MLDSA44 = Verification.MLDSA44
local DsaPublic, DsaSecret = MLDSA44.KeyGen(Key)
local DsaSignature = MLDSA44.SignDeterministic(Message, DsaSecret) :: buffer
Run("ML-DSA-44 keygen", "rbx-cryptography", function() MLDSA44.KeyGen(Key, DsaPublic, DsaSecret) end)
Run("ML-DSA-44 sign", "rbx-cryptography", function() MLDSA44.SignDeterministic(Message, DsaSecret, nil, DsaSignature) end)
Run("ML-DSA-44 verify", "rbx-cryptography", function() MLDSA44.Verify(Message, DsaPublic, DsaSignature) end)

local MLKEM512 = Verification.MLKEM512
local KemPublic, KemSecret = MLKEM512.KeyGen(Key, Key)
local KemCiphertext = MLKEM512.Encapsulate(KemPublic)
Run("ML-KEM-512 keygen", "rbx-cryptography", function() MLKEM512.KeyGen(Key, Key) end)
Run("ML-KEM-512 encapsulate", "rbx-cryptography", function() MLKEM512.Encapsulate(KemPublic) end)
Run("ML-KEM-512 decapsulate", "rbx-cryptography", function() MLKEM512.Decapsulate(KemCiphertext :: buffer, KemSecret) end)

local Base64 = Utilities.Base64
Run("Base64 round trip 50 KB", "rbx-cryptography", function() Base64.Decode(Base64.Encode(Data)) end)
Run("Base64 round trip 50 KB", "HashLib", function() HashLib.base64ToBin(HashLib.binToBase64(DataString)) end)
Run("Base64 round trip 50 KB", "Gamer", function() Gamer.Base64.Decode(Gamer.Base64.Encode(Data)) end)
Run("Base64 round trip 50 KB", "Reselim", function() Reselim.decode(Reselim.encode(Data)) end)
Run("Base64 round trip 50 KB", "Lute", function() Lute.decode(Lute.encode(Data)) end)

print("Cryptography bench done")
