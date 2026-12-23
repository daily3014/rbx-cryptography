--[=[
	rbx-cryptography benchmark suite

	Run with:
		luau --codegen -O2 bench/compare.luau
		luau --codegen -O2 bench/compare.luau -a SHA-256 XOR
]=]

--!native
--!optimize 2

local Cryptography = require("../src")
local ChaChaCore = require("../src/Encryption/AEAD/ChaCha")
local Poly1305Core = require("../src/Encryption/AEAD/Poly1305")
local Blake3Internal = require("../src/Hashing/Blake3/Internal")

local Hashing = Cryptography.Hashing
local Encryption = Cryptography.Encryption
local Verification = Cryptography.Verification
local Utilities = Cryptography.Utilities
local ToHex = Utilities.Conversions.ToHex
local FromHex = Utilities.Conversions.FromHex

local Clock = os.clock
local BATCH_SECONDS = 0.02
local BATCHES = 9

local Args = { ... }
local Filter: { [string]: boolean }? = nil
if #Args > 0 then
	Filter = {}
	for _, Arg in Args do
		(Filter :: { [string]: boolean })[string.lower(Arg)] = true
	end
end

local function ShouldRun(Case: string): boolean
	if not Filter then
		return true
	end
	local Lower = string.lower(Case)
	for Pattern in Filter do
		if string.find(Lower, Pattern, 1, true) then
			return true
		end
	end
	return false
end

local function OptionalRequire(Loader: () -> any): any
	local Ok, Result = pcall(Loader)
	if Ok then
		return Result
	end
	return nil
end

local function Bytes(Size: number, Salt: number): buffer
	local Result = buffer.create(Size)
	for Index = 0, Size - 1 do
		buffer.writeu8(Result, Index, (Index * 131 + Salt) % 256)
	end
	return Result
end

local function BuffersEqual(A: buffer, B: buffer): boolean
	return buffer.tostring(A) == buffer.tostring(B)
end

local HashLib = OptionalRequire(function()
	return require("./libs/Hashlib")
end)
local Gamer = OptionalRequire(function()
	return require("./libs/Gamer")
end)
local Service = {
	Sha2 = OptionalRequire(function()
		return require("./libs/CryptographyService/Sha2")
	end),
	Sha3 = OptionalRequire(function()
		return require("./libs/CryptographyService/Sha3")
	end),
	Hmac = OptionalRequire(function()
		return require("./libs/CryptographyService/Hmac")
	end),
	Hkdf = OptionalRequire(function()
		return require("./libs/CryptographyService/Hkdf")
	end),
	ChaCha20 = OptionalRequire(function()
		return require("./libs/CryptographyService/ChaCha20")
	end),
	Poly1305 = OptionalRequire(function()
		return require("./libs/CryptographyService/Poly1305")
	end),
	Aead = OptionalRequire(function()
		return require("./libs/CryptographyService/Aead")
	end),
}
local Dekkonot = {
	SHA256 = OptionalRequire(function()
		return require("./libs/Dekkonot/SHA256")
	end),
	SHA512 = OptionalRequire(function()
		return require("./libs/Dekkonot/SHA512")
	end),
}
local MrRoblick = OptionalRequire(function()
	return require("./libs/MrRoblick")
end)
local EncryptedNet = OptionalRequire(function()
	return require("./libs/EncryptedNet/chacha20")
end)
local RobloxGamerPro = OptionalRequire(function()
	return require("./libs/AES")
end)
local Reselim = OptionalRequire(function()
	return require("./libs/Reselim")
end)
local Lute = OptionalRequire(function()
	return require("./libs/Lute")
end)

type RowResult = {
	Case: string,
	Library: string,
	Microseconds: number,
	ByteCount: number?,
}

local Results: { RowResult } = {}

@native
local function TimeBatch(Callback: () -> (), Calls: number): number
	local Start = Clock()
	for _ = 1, Calls do
		Callback()
	end
	return Clock() - Start
end

local function Run(Case: string, Library: string, ByteCount: number?, Verify: (() -> boolean)?, Callback: () -> ())
	if not ShouldRun(Case) then
		return
	end

	if Verify then
		local Ok, Valid = pcall(Verify)
		if not Ok then
			print(string.format("%-26s %-48s ERROR: %s", Case, Library, tostring(Valid)))
			return
		end
		if not Valid then
			print(string.format("%-26s %-48s MISMATCH (skipped)", Case, Library))
			return
		end
	else
		local Ok, Err = pcall(Callback)
		if not Ok then
			print(string.format("%-26s %-48s ERROR: %s", Case, Library, tostring(Err)))
			return
		end
	end

	local Calls = 1
	while TimeBatch(Callback, Calls) < BATCH_SECONDS do
		Calls *= 2
	end

	local Best = math.huge
	for _ = 1, BATCHES do
		local PerCall = TimeBatch(Callback, Calls) / Calls
		if PerCall < Best then
			Best = PerCall
		end
	end

	local Us = Best * 1e6
	table.insert(Results, {
		Case = Case,
		Library = Library,
		Microseconds = Us,
		ByteCount = ByteCount,
	})

	if ByteCount then
		local MbPerSec = (ByteCount / 1000000) / Best
		print(string.format("%-26s %-48s %10.2f us  (%9.2f MB/s)", Case, Library, Us, MbPerSec))
	else
		local OpsPerSec = 1 / Best
		print(string.format("%-26s %-48s %10.2f us  (%9.0f ops/s)", Case, Library, Us, OpsPerSec))
	end
end

local KB_50 = 51200
local MB_1 = 1048576

local Data = Bytes(KB_50, 7)
local Large = Bytes(MB_1, 3)
local LargeOut = buffer.create(MB_1)
local Message = Bytes(64, 11)
local Key = Bytes(32, 13)
local Key16 = Bytes(16, 13)
local Key24 = Bytes(24, 13)
local Salt = Bytes(16, 29)
local Info = buffer.fromstring("rbx-cryptography-bench-info")
local Context = buffer.fromstring("rbx-cryptography-bench-context")
local Nonce = Bytes(12, 17)
local Nonce24 = Bytes(24, 23)
local OneAttempt = Bytes(64, 2)

local DataString = buffer.tostring(Data)
local KeyString = buffer.tostring(Key)

local Output32 = buffer.create(32)
local KeyBytes = table.create(32, 0)
local NonceBytes = table.create(12, 0)
for Index = 0, 31 do
	KeyBytes[Index + 1] = buffer.readu8(Key, Index)
end
for Index = 0, 11 do
	NonceBytes[Index + 1] = buffer.readu8(Nonce, Index)
end

print(string.format("rbx-cryptography benchmark (best of %d batches >= %.0f ms)", BATCHES, BATCH_SECONDS * 1000))
print(string.rep("-", 102))

-- MD5 (50 KB)
do
	local Digest = Hashing.MD5.Digest
	local Expected = Digest(Data)
	local ExpectedRaw = buffer.tostring(Expected)
	local ExpectedHex = ToHex(Expected)

	Run("MD5", "rbx-cryptography", KB_50, nil, function()
		Digest(Data)
	end)
	if HashLib then
		local Fn = HashLib.md5
		Run("MD5", "HashLib", KB_50, function()
			return Fn(DataString) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
	if Gamer then
		local Fn = Gamer.MD5.hash
		Run("MD5", "Gamer", KB_50, function()
			return Fn(DataString) == ExpectedRaw
		end, function()
			Fn(DataString)
		end)
	end
end

-- SHA-1 (50 KB)
do
	local Digest = Hashing.SHA1.Digest
	local Expected = Digest(Data)
	local ExpectedRaw = buffer.tostring(Expected)
	local ExpectedHex = ToHex(Expected)

	Run("SHA-1", "rbx-cryptography", KB_50, nil, function()
		Digest(Data)
	end)
	if HashLib then
		local Fn = HashLib.sha1
		Run("SHA-1", "HashLib", KB_50, function()
			return Fn(DataString) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
	if Gamer then
		local Fn = Gamer.SHA1.hash
		Run("SHA-1", "Gamer", KB_50, function()
			return Fn(DataString) == ExpectedRaw
		end, function()
			Fn(DataString)
		end)
	end
end

-- SHA-256 (50 KB)
do
	local Digest = Hashing.SHA2.SHA256.Digest
	local Expected = Digest(Data)
	local ExpectedRaw = buffer.tostring(Expected)
	local ExpectedHex = ToHex(Expected)

	Run("SHA-256", "rbx-cryptography", KB_50, nil, function()
		Digest(Data)
	end)
	if HashLib then
		local Fn = HashLib.sha256
		Run("SHA-256", "HashLib", KB_50, function()
			return Fn(DataString) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
	if Gamer then
		local Fn = Gamer.SHA256.hash
		Run("SHA-256", "Gamer", KB_50, function()
			return Fn(DataString) == ExpectedRaw
		end, function()
			Fn(DataString)
		end)
	end
	if Service.Sha2 then
		local Fn = Service.Sha2.SHA256.Hash
		Run("SHA-256", "CryptographyService", KB_50, function()
			return BuffersEqual(Fn(Data), Expected)
		end, function()
			Fn(Data)
		end)
	end
	if Dekkonot.SHA256 then
		local Fn = Dekkonot.SHA256
		Run("SHA-256", "Dekkonot", KB_50, function()
			return string.lower(Fn(DataString)) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
end

-- SHA-512 (50 KB)
do
	local Digest = Hashing.SHA2.SHA512.Digest
	local Expected = Digest(Data)
	local ExpectedHex = ToHex(Expected)

	Run("SHA-512", "rbx-cryptography", KB_50, nil, function()
		Digest(Data)
	end)
	if HashLib then
		local Fn = HashLib.sha512
		Run("SHA-512", "HashLib", KB_50, function()
			return Fn(DataString) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
	if Service.Sha2 then
		local Fn = Service.Sha2.SHA512.Hash
		Run("SHA-512", "CryptographyService", KB_50, function()
			return BuffersEqual(Fn(Data), Expected)
		end, function()
			Fn(Data)
		end)
	end
	if Dekkonot.SHA512 then
		local Fn = Dekkonot.SHA512
		Run("SHA-512", "Dekkonot", KB_50, function()
			return string.lower(Fn(DataString)) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
end

-- SHA3-256 (50 KB)
do
	local Digest = Hashing.SHA3.SHA3_256.Digest
	local Expected = Digest(Data)
	local ExpectedHex = ToHex(Expected)

	Run("SHA3-256", "rbx-cryptography", KB_50, nil, function()
		Digest(Data)
	end)
	if HashLib then
		local Fn = HashLib.sha3x256
		Run("SHA3-256", "HashLib", KB_50, function()
			return Fn(DataString) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
	if Service.Sha3 then
		local Fn = Service.Sha3.SHA3_256.Hash
		Run("SHA3-256", "CryptographyService", KB_50, function()
			return BuffersEqual(Fn(Data), Expected)
		end, function()
			Fn(Data)
		end)
	end
end

-- SHA3-512 (50 KB)
do
	local Digest = Hashing.SHA3.SHA3_512.Digest
	local Expected = Digest(Data)
	local ExpectedHex = ToHex(Expected)

	Run("SHA3-512", "rbx-cryptography", KB_50, nil, function()
		Digest(Data)
	end)
	if HashLib then
		local Fn = HashLib.sha3x512
		Run("SHA3-512", "HashLib", KB_50, function()
			return Fn(DataString) == ExpectedHex
		end, function()
			Fn(DataString)
		end)
	end
	if Service.Sha3 then
		local Fn = Service.Sha3.SHA3_512.Hash
		Run("SHA3-512", "CryptographyService", KB_50, function()
			return BuffersEqual(Fn(Data), Expected)
		end, function()
			Fn(Data)
		end)
	end
end

-- SHAKE128 & SHAKE256 (50 KB -> 32 B)
do
	local Shake128 = Hashing.SHA3.SHAKE128.Digest
	local Shake256 = Hashing.SHA3.SHAKE256.Digest
	local Expected128 = Shake128(Data, 32)
	local Expected128Hex = ToHex(Expected128)
	local Expected256 = Shake256(Data, 32)
	local Expected256Hex = ToHex(Expected256)

	Run("SHAKE", "rbx-cryptography SHAKE128", KB_50, nil, function()
		Shake128(Data, 32)
	end)
	Run("SHAKE", "rbx-cryptography SHAKE256", KB_50, nil, function()
		Shake256(Data, 32)
	end)
	if HashLib then
		local Fn128, Fn256 = HashLib.shake128, HashLib.shake256
		Run("SHAKE", "HashLib SHAKE128", KB_50, function()
			return Fn128(DataString, 32) == Expected128Hex
		end, function()
			Fn128(DataString, 32)
		end)
		Run("SHAKE", "HashLib SHAKE256", KB_50, function()
			return Fn256(DataString, 32) == Expected256Hex
		end, function()
			Fn256(DataString, 32)
		end)
	end
	if Service.Sha3 then
		local Fn128, Fn256 = Service.Sha3.Shake128, Service.Sha3.Shake256
		Run("SHAKE", "CryptographyService SHAKE128", KB_50, function()
			return BuffersEqual(Fn128(Data, 32), Expected128)
		end, function()
			Fn128(Data, 32)
		end)
		Run("SHAKE", "CryptographyService SHAKE256", KB_50, function()
			return BuffersEqual(Fn256(Data, 32), Expected256)
		end, function()
			Fn256(Data, 32)
		end)
	end
end

-- BLAKE3 (50 KB, pure Luau; EncodingService runs inside Roblox Studio)
do
	local ProcessMessage = Blake3Internal.ProcessMessage
	local IV = Blake3Internal.INITIAL_VECTORS
	Run("BLAKE3", "rbx-cryptography Luau", KB_50, nil, function()
		ProcessMessage(IV, 0, Data, 32)
	end)
end

-- HMAC & Keyed BLAKE3 (50 KB)
do
	local Blake3Keyed = Hashing.Blake3.NewKeyed(Key)
	local Sha256Hmac = Hashing.SHA2.SHA256.NewHMAC(Key)
	local ExpectedSha256 = Sha256Hmac.Compute(Data)
	local ExpectedRaw = buffer.tostring(ExpectedSha256)
	local ExpectedHex = ToHex(ExpectedSha256)

	Run("HMAC", "rbx-cryptography BLAKE3 (keyed)", KB_50, nil, function()
		Blake3Keyed.Digest(Data)
	end)
	Run("HMAC", "rbx-cryptography SHA-256", KB_50, nil, function()
		Sha256Hmac.Compute(Data)
	end)
	Run("HMAC", "rbx-cryptography BLAKE3 (keyed) 64B", nil, nil, function()
		Blake3Keyed.Digest(Message)
	end)
	Run("HMAC", "rbx-cryptography SHA-256 64B", nil, nil, function()
		Sha256Hmac.Compute(Message)
	end)
	if HashLib then
		local HmacFn, Sha256Fn = HashLib.hmac, HashLib.sha256
		Run("HMAC", "HashLib SHA-256", KB_50, function()
			return HmacFn(Sha256Fn, KeyString, DataString) == ExpectedHex
		end, function()
			HmacFn(Sha256Fn, KeyString, DataString)
		end)
	end
	if Service.Hmac and Service.Sha2 then
		local Compute, Spec = Service.Hmac.Compute, Service.Sha2.SHA256
		Run("HMAC", "CryptographyService SHA-256", KB_50, function()
			return BuffersEqual(Compute(Spec, Key, Data), ExpectedSha256)
		end, function()
			Compute(Spec, Key, Data)
		end)
	end
	if Gamer then
		local Fn = Gamer.HMAC.sha256
		Run("HMAC", "Gamer SHA-256", KB_50, function()
			return Fn(KeyString, DataString) == ExpectedRaw
		end, function()
			Fn(KeyString, DataString)
		end)
	end
end

-- KMAC (50 KB)
do
	local Kmac128 = Hashing.KMAC.NewKMAC128(Key)
	local Kmac256 = Hashing.KMAC.NewKMAC256(Key)
	Run("KMAC", "rbx-cryptography KMAC-128", KB_50, nil, function()
		Kmac128.ComputeInto(Data, Output32)
	end)
	Run("KMAC", "rbx-cryptography KMAC-256", KB_50, nil, function()
		Kmac256.ComputeInto(Data, Output32)
	end)
	Run("KMAC", "rbx-cryptography KMAC-128 64B", nil, nil, function()
		Kmac128.ComputeInto(Message, Output32)
	end)
	Run("KMAC", "rbx-cryptography KMAC-256 64B", nil, nil, function()
		Kmac256.ComputeInto(Message, Output32)
	end)
end

-- Key derivation (32 B input -> 32 B key)
do
	local Blake3Deriver = Hashing.Blake3.NewDeriver(Context)
	local Hkdf256 = Hashing.SHA2.SHA256.HKDF
	local Hkdf512 = Hashing.SHA2.SHA512.HKDF
	local ExpectedHkdf256 = Hkdf256(Key, 32, Info, Salt)

	Run("Key derivation", "rbx-cryptography BLAKE3 NewDeriver", nil, nil, function()
		Blake3Deriver.Derive(Key, 32)
	end)
	Run("Key derivation", "rbx-cryptography HKDF-SHA256", nil, nil, function()
		Hkdf256(Key, 32, Info, Salt)
	end)
	Run("Key derivation", "rbx-cryptography HKDF-SHA512", nil, nil, function()
		Hkdf512(Key, 32, Info, Salt)
	end)
	if Service.Hkdf and Service.Sha2 then
		local Derive, Spec = Service.Hkdf.Derive, Service.Sha2.SHA256
		Run("Key derivation", "CryptographyService HKDF-SHA256", nil, function()
			return BuffersEqual(Derive(Spec, Key, Salt, Info, 32), ExpectedHkdf256)
		end, function()
			Derive(Spec, Key, Salt, Info, 32)
		end)
	end
end

-- ChaCha20 (50 KB)
do
	local ChaCha20 = ChaChaCore.ChaCha20
	local Expected = ChaCha20(Data, Key, Nonce, 1)

	Run("ChaCha20", "rbx-cryptography", KB_50, nil, function()
		ChaCha20(Data, Key, Nonce, 1)
	end)
	if Service.ChaCha20 then
		local Apply = Service.ChaCha20.Apply
		Run("ChaCha20", "CryptographyService", KB_50, function()
			return BuffersEqual(Apply(Key, Nonce, 1, Data), Expected)
		end, function()
			Apply(Key, Nonce, 1, Data)
		end)
	end
	if MrRoblick then
		local Fn = MrRoblick.ChaCha20
		Run("ChaCha20", "MrRoblick", KB_50, function()
			local Out = Fn(Data, Key, Nonce)
			return buffer.len(Out) == KB_50
		end, function()
			Fn(Data, Key, Nonce)
		end)
	end
	if EncryptedNet then
		local Crypt = EncryptedNet.crypt
		Run("ChaCha20", "EncryptedNet", KB_50, function()
			local Out = Crypt(DataString, KeyBytes, NonceBytes)
			return type(Out) == "table"
				and #Out == KB_50
				and Out[1] == buffer.readu8(Expected, 0)
				and Out[KB_50] == buffer.readu8(Expected, KB_50 - 1)
		end, function()
			Crypt(DataString, KeyBytes, NonceBytes)
		end)
	end
end

-- Poly1305 (50 KB)
do
	local Tag = Poly1305Core.Tag
	local Expected = Tag(Data, Key)

	Run("Poly1305", "rbx-cryptography", KB_50, nil, function()
		Tag(Data, Key)
	end)
	if Service.Poly1305 then
		local Mac = Service.Poly1305.Mac
		Run("Poly1305", "CryptographyService", KB_50, function()
			return BuffersEqual(Mac(Key, Data), Expected)
		end, function()
			Mac(Key, Data)
		end)
	end
end

-- ChaCha20-Poly1305 (50 KB)
do
	local Cipher = Encryption.ChaCha20Poly1305.New(Key)
	local ExpectedCt, ExpectedTag = Cipher.Encrypt(Data, Nonce)
	local ExpectedSealed = buffer.tostring(ExpectedCt) .. buffer.tostring(ExpectedTag)

	Run("ChaCha20-Poly1305", "rbx-cryptography", KB_50, function()
		local Plain = Cipher.Decrypt(ExpectedCt, Nonce, ExpectedTag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Cipher.Encrypt(Data, Nonce)
	end)
	if Service.Aead then
		local Seal = Service.Aead.Seal
		Run("ChaCha20-Poly1305", "CryptographyService", KB_50, function()
			local Sealed = Seal(Key, Nonce, Data)
			return buffer.tostring(Sealed) == ExpectedSealed
		end, function()
			Seal(Key, Nonce, Data)
		end)
	end
end

-- XChaCha20-Poly1305 (50 KB)
do
	local Cipher = Encryption.XChaCha20Poly1305.New(Key)
	local ExpectedCt, ExpectedTag = Cipher.Encrypt(Data, Nonce24)
	local ExpectedSealed = buffer.tostring(ExpectedCt) .. buffer.tostring(ExpectedTag)

	Run("XChaCha20-Poly1305", "rbx-cryptography", KB_50, function()
		local Plain = Cipher.Decrypt(ExpectedCt, Nonce24, ExpectedTag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Cipher.Encrypt(Data, Nonce24)
	end)
	if Service.Aead then
		local XSeal = Service.Aead.XSeal
		Run("XChaCha20-Poly1305", "CryptographyService", KB_50, function()
			local Sealed = XSeal(Key, Nonce24, Data)
			return buffer.tostring(Sealed) == ExpectedSealed
		end, function()
			XSeal(Key, Nonce24, Data)
		end)
	end
end

-- AES-GCM (50 KB)
do
	local Aes128 = Encryption.AES.New(Key16)
	local Aes192 = Encryption.AES.New(Key24)
	local Aes256 = Encryption.AES.New(Key)

	Run("AES-GCM", "rbx-cryptography AES-128-GCM", KB_50, function()
		local Ct, Tag = Aes128.Encrypt(Data, Nonce)
		local Plain = Aes128.Decrypt(Ct, Nonce, Tag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Aes128.Encrypt(Data, Nonce)
	end)
	Run("AES-GCM", "rbx-cryptography AES-192-GCM", KB_50, function()
		local Ct, Tag = Aes192.Encrypt(Data, Nonce)
		local Plain = Aes192.Decrypt(Ct, Nonce, Tag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Aes192.Encrypt(Data, Nonce)
	end)
	Run("AES-GCM", "rbx-cryptography AES-256-GCM", KB_50, function()
		local Ct, Tag = Aes256.Encrypt(Data, Nonce)
		local Plain = Aes256.Decrypt(Ct, Nonce, Tag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Aes256.Encrypt(Data, Nonce)
	end)

	local AesTx = Encryption.AES.New(Bytes(32, 41))
	local Msg4K = Bytes(4096, 42)
	local Ct64, Tag64 = Aes256.Encrypt(Message, Nonce)
	local Ct4K, Tag4K = Aes256.Encrypt(Msg4K, Nonce)
	Run("AES-GCM", "rbx-cryptography AES-256-GCM TX/RX 64B", nil, function()
		local Plain = Aes256.Decrypt(Ct64, Nonce, Tag64)
		return Plain ~= nil and BuffersEqual(Plain, Message)
	end, function()
		AesTx.Encrypt(Message, Nonce)
		Aes256.Decrypt(Ct64, Nonce, Tag64)
	end)
	Run("AES-GCM", "rbx-cryptography AES-256-GCM TX/RX 4KB", nil, function()
		local Plain = Aes256.Decrypt(Ct4K, Nonce, Tag4K)
		return Plain ~= nil and BuffersEqual(Plain, Msg4K)
	end, function()
		AesTx.Encrypt(Msg4K, Nonce)
		Aes256.Decrypt(Ct4K, Nonce, Tag4K)
	end)
	if RobloxGamerPro then
		-- RobloxGamerPro's AES mutates its input buffer in place, so give it a dedicated copy.
		local AesData = Bytes(KB_50, 7)
		local NewAes = RobloxGamerPro.new
		local ModeCtr = RobloxGamerPro.modes.CTR
		local PadNone = RobloxGamerPro.pads.None
		Run("AES-GCM", "RobloxGamerPro200007 AES-256 (CTR, no auth)", KB_50, function()
			local Ct = NewAes(Key, ModeCtr, PadNone):Encrypt(AesData)
			return buffer.len(Ct) == KB_50
		end, function()
			NewAes(Key, ModeCtr, PadNone):Encrypt(AesData)
		end)
	end
end

-- XOR (1 MB)
do
	local Xor = Utilities.XOR
	local Expected = Xor(Large, Key)
	local ExpectedStr = buffer.tostring(Expected)

	Run("XOR", "rbx-cryptography", MB_1, function()
		Xor(Large, Key, LargeOut)
		return BuffersEqual(LargeOut, Expected)
	end, function()
		Xor(Large, Key, LargeOut)
	end)
	if Gamer then
		local Crypt = Gamer.XOR.crypt
		Run("XOR", "Gamer", MB_1, function()
			return Crypt(Large, Key) == ExpectedStr
		end, function()
			Crypt(Large, Key)
		end)
	end
end

-- Base64 encode and decode (50 KB)
do
	local Encode, Decode = Utilities.Base64.Encode, Utilities.Base64.Decode
	Run("Base64 encode and decode", "rbx-cryptography", KB_50, function()
		return BuffersEqual(Decode(Encode(Data)), Data)
	end, function()
		Decode(Encode(Data))
	end)
	if Reselim then
		local Enc, Dec = Reselim.encode, Reselim.decode
		Run("Base64 encode and decode", "Reselim", KB_50, function()
			return BuffersEqual(Dec(Enc(Data)), Data)
		end, function()
			Dec(Enc(Data))
		end)
	end
	if Lute then
		local Enc, Dec = Lute.encode, Lute.decode
		Run("Base64 encode and decode", "Lute", KB_50, function()
			return BuffersEqual(Dec(Enc(Data)), Data)
		end, function()
			Dec(Enc(Data))
		end)
	end
	if Gamer then
		local Enc, Dec = Gamer.Base64.Encode, Gamer.Base64.Decode
		Run("Base64 encode and decode", "Gamer", KB_50, function()
			return Dec(Enc(Data)) == DataString
		end, function()
			Dec(Enc(Data))
		end)
	end
	if HashLib then
		local Enc, Dec = HashLib.binToBase64, HashLib.base64ToBin
		Run("Base64 encode and decode", "HashLib", KB_50, function()
			return Dec(Enc(DataString)) == DataString
		end, function()
			Dec(Enc(DataString))
		end)
	end
end

-- Hex encode and decode (50 KB)
do
	Run("Hex encode and decode", "rbx-cryptography", KB_50, function()
		local Decoded = FromHex(ToHex(Data))
		return Decoded ~= nil and BuffersEqual(Decoded, Data)
	end, function()
		FromHex(ToHex(Data))
	end)
	if Gamer then
		local Enc, Dec = Gamer.Hex.encode, Gamer.Hex.decode
		Run("Hex encode and decode", "Gamer", KB_50, function()
			return Dec(Enc(DataString)) == DataString
		end, function()
			Dec(Enc(DataString))
		end)
	end
end

-- CSPRNG (50 KB)
do
	local RandomBytes = Utilities.CSPRNG.RandomBytes
	Run("CSPRNG", "rbx-cryptography", KB_50, function()
		return buffer.len(RandomBytes(KB_50)) == KB_50
	end, function()
		RandomBytes(KB_50)
	end)
end

-- Ed25519 (64 B)
do
	local PublicKeyFn = Verification.Ed25519.PublicKey
	local PublicKey = PublicKeyFn(Key)
	local Signer = Verification.Ed25519.NewSigner(Key, PublicKey)
	local Verifier = assert(Verification.Ed25519.NewVerifier(PublicKey))
	local Signature = Signer.Sign(Message)

	Run("Ed25519", "rbx-cryptography public key", nil, nil, function()
		PublicKeyFn(Key)
	end)
	Run("Ed25519", "rbx-cryptography sign", nil, nil, function()
		Signer.Sign(Message)
	end)
	Run("Ed25519", "rbx-cryptography verify", nil, function()
		return Verifier.Verify(Message, Signature) == true
	end, function()
		Verifier.Verify(Message, Signature)
	end)

	local PeerVerifiers = table.create(12)
	local PeerSignatures = table.create(12)
	for Index = 1, 12 do
		local PeerSk = Bytes(32, 30 + Index)
		local PeerPk = PublicKeyFn(PeerSk)
		local PeerSigner = Verification.Ed25519.NewSigner(PeerSk, PeerPk)
		local PeerSig = PeerSigner.Sign(Message)
		local PeerVerifier = assert(Verification.Ed25519.NewVerifier(PeerPk))
		PeerVerifier.Verify(Message, PeerSig)
		PeerVerifier.Verify(Message, PeerSig)
		PeerVerifiers[Index] = PeerVerifier
		PeerSignatures[Index] = PeerSig
	end
	Run("Ed25519", "rbx-cryptography 12-peer verify", nil, function()
		for Index = 1, 12 do
			if not PeerVerifiers[Index].Verify(Message, PeerSignatures[Index]) then
				return false
			end
		end
		return true
	end, function()
		for Index = 1, 12 do
			PeerVerifiers[Index].Verify(Message, PeerSignatures[Index])
		end
	end)

	local BatchVerifiers = table.create(64)
	local BatchMessages = table.create(64, Message)
	local BatchSignatures = table.create(64)
	for Index = 1, 64 do
		local PeerSk = Bytes(32, 100 + Index)
		local PeerPk = PublicKeyFn(PeerSk)
		local PeerSigner = Verification.Ed25519.NewSigner(PeerSk, PeerPk)
		local PeerSig = PeerSigner.Sign(Message)
		local PeerVerifier = assert(Verification.Ed25519.NewVerifier(PeerPk))
		PeerVerifier.Verify(Message, PeerSig)
		PeerVerifier.Verify(Message, PeerSig)
		BatchSignatures[Index] = PeerSig
		BatchVerifiers[Index] = PeerVerifier
	end
	local VerifyBatch = Verification.Ed25519.VerifyBatch
	Run("Ed25519", "rbx-cryptography 64-peer VerifyBatch", nil, function()
		return VerifyBatch(BatchVerifiers, BatchMessages, BatchSignatures) == true
	end, function()
		VerifyBatch(BatchVerifiers, BatchMessages, BatchSignatures)
	end)

	local BatchBadSigs = table.clone(BatchSignatures)
	local Tampered = buffer.create(64)
	buffer.copy(Tampered, 0, BatchSignatures[48], 0, 64)
	buffer.writeu8(Tampered, 32, bit32.bxor(buffer.readu8(Tampered, 32), 1))
	BatchBadSigs[48] = Tampered
	Run("Ed25519", "rbx-cryptography 64-peer VerifyBatch (1 bad)", nil, function()
		local Ok, Res = VerifyBatch(BatchVerifiers, BatchMessages, BatchBadSigs)
		return Ok == false and Res[48] == false and Res[1] == true
	end, function()
		VerifyBatch(BatchVerifiers, BatchMessages, BatchBadSigs)
	end)
end

-- X25519 exchange
do
	local PeerKey = Verification.X25519.PublicKey(Bytes(32, 19))
	local Peer = assert(Verification.X25519.NewPeer(PeerKey))

	Run("X25519 exchange", "rbx-cryptography", nil, nil, function()
		Peer.Exchange(Key)
	end)

	local Peers = table.create(8)
	for Index = 1, 8 do
		local Pk = Verification.X25519.PublicKey(Bytes(32, 50 + Index))
		local Handle = assert(Verification.X25519.NewPeer(Pk))
		Handle.Exchange(Key)
		Handle.Exchange(Key)
		Peers[Index] = Handle
	end
	Run("X25519 exchange", "rbx-cryptography 8-peer exchange", nil, nil, function()
		for Index = 1, 8 do
			Peers[Index].Exchange(Key)
		end
	end)
end

-- ML-KEM (512, 768, 1024)
for _, Set in { { "512", Verification.MLKEM512 }, { "768", Verification.MLKEM768 }, { "1024", Verification.MLKEM1024 } } do
	local Kem: any = Set[2]
	local KeyGen = Kem.KeyGen
	local Library = `rbx-cryptography ML-KEM-{Set[1]}`
	local KemPublic, KemSecret = KeyGen(Key, Key)
	local Encap = assert(Kem.NewEncapsulationKey(KemPublic))
	local Decap = Kem.NewDecapsulationKey(KemSecret)
	local KemCiphertext, KemShared = Encap.EncapsulateWithSeed(Key)

	Run("ML-KEM key generation", Library, nil, nil, function()
		KeyGen(Key, Key)
	end)
	Run("ML-KEM encapsulate", Library, nil, nil, function()
		Encap.EncapsulateWithSeed(Key)
	end)
	Run("ML-KEM decapsulate", Library, nil, function()
		return BuffersEqual(Decap.Decapsulate(KemCiphertext), KemShared)
	end, function()
		Decap.Decapsulate(KemCiphertext)
	end)
end

-- ML-KEM-768 multi-key (8 keys)
do
	local Kem = Verification.MLKEM768
	local Decaps = table.create(8)
	local Ciphertexts = table.create(8)
	for Index = 1, 8 do
		local Seed = Bytes(32, 70 + Index)
		local Pk, Sk = Kem.KeyGen(Seed, Seed)
		local Encap = assert(Kem.NewEncapsulationKey(Pk))
		Ciphertexts[Index] = Encap.EncapsulateWithSeed(Seed)
		Encap.Clear()
		Decaps[Index] = Kem.NewDecapsulationKey(Sk)
	end
	Run("ML-KEM decapsulate", "rbx-cryptography ML-KEM-768 8-key decap", nil, function()
		for Index = 1, 8 do
			if Decaps[Index].Decapsulate(Ciphertexts[Index]) == nil then
				return false
			end
		end
		return true
	end, function()
		for Index = 1, 8 do
			Decaps[Index].Decapsulate(Ciphertexts[Index])
		end
	end)
end

-- ML-DSA (44, 65, 87, 64 B 1-attempt message)
for _, Set in { { "44", Verification.MLDSA44 }, { "65", Verification.MLDSA65 }, { "87", Verification.MLDSA87 } } do
	local Dsa: any = Set[2]
	local KeyGen = Dsa.KeyGen
	local Library = `rbx-cryptography ML-DSA-{Set[1]}`
	local DsaPublic, DsaSecret = KeyGen(Key)
	local Signer = assert(Dsa.NewSigner(DsaSecret))
	local Verifier = assert(Dsa.NewVerifier(DsaPublic))
	local DsaSignature = Signer.SignDeterministic(OneAttempt)

	Run("ML-DSA key generation", Library, nil, nil, function()
		KeyGen(Key, DsaPublic, DsaSecret)
	end)
	Run("ML-DSA sign", Library, nil, function()
		return Signer.SignDeterministic(OneAttempt, nil, DsaSignature) ~= nil
	end, function()
		Signer.SignDeterministic(OneAttempt, nil, DsaSignature)
	end)
	Run("ML-DSA verify", Library, nil, function()
		return Verifier.Verify(OneAttempt, DsaSignature) == true
	end, function()
		Verifier.Verify(OneAttempt, DsaSignature)
	end)
end

-- ML-DSA-44 multi-key (8 keys)
do
	local Dsa = Verification.MLDSA44
	local Verifiers = table.create(8)
	local Signatures = table.create(8)
	for Index = 1, 8 do
		local Seed = Bytes(32, 90 + Index)
		local Pk, Sk = Dsa.KeyGen(Seed)
		local Signer = assert(Dsa.NewSigner(Sk))
		Signatures[Index] = assert(Signer.SignDeterministic(OneAttempt))
		Signer.Clear()
		Verifiers[Index] = assert(Dsa.NewVerifier(Pk))
	end
	Run("ML-DSA verify", "rbx-cryptography ML-DSA-44 8-key verify", nil, function()
		for Index = 1, 8 do
			if not Verifiers[Index].Verify(OneAttempt, Signatures[Index]) then
				return false
			end
		end
		return true
	end, function()
		for Index = 1, 8 do
			Verifiers[Index].Verify(OneAttempt, Signatures[Index])
		end
	end)
end

assert(buffer.tostring(Data) == DataString, "Shared input buffer Data was mutated during benchmarking")
print(string.rep("-", 102))
print(`Completed {#Results} benchmarks.`)
