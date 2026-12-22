--[=[
	rbx-cryptography benchmark suite (standalone Luau CLI)

	Run with:
		luau --codegen -O2 bench/compare.luau
		luau --codegen -O2 bench/compare.luau -a SHA-256 XOR   -- optional case filter

	Every case runs a correctness check first, warms up, calibrates a batch of at least
	20 ms, and reports the best of 9 batches.

	Optional competitor libraries live in the gitignored `bench/libs/` directory.
	Missing libraries are skipped cleanly so this script always runs against
	rbx-cryptography on its own.

	Competitor sources:
		- bench/libs/Hashlib/init.luau         HashLib (Egor Skriptunoff / boatbomber)
		- bench/libs/Gamer.luau                Gamer Crypto v2.0.0 (@DarkGamer)
		- bench/libs/CryptographyService/      CryptographyService (Util/*)
		- bench/libs/Dekkonot/                 Dekkonot (SHA256, SHA512)
		- bench/libs/MrRoblick.luau            chacha20-luau (@MrRoblick)
		- bench/libs/EncryptedNet/             EncryptedNet ChaCha20 (Anavrins)
		- bench/libs/AES/                      AES (@RobloxGamerPro200007)
		- bench/libs/Reselim.luau              Base64 (@Reselim)
		- bench/libs/Lute.luau                 Lute Base64
]=]

--!optimize 2

local Cryptography = require("../src")
local ChaChaCore = require("../src/Encryption/AEAD/ChaCha")
local Poly1305Core = require("../src/Encryption/AEAD/Poly1305")
local Blake3Core = require("../src/Hashing/Blake3Core")

local Hashing = Cryptography.Hashing
local Encryption = Cryptography.Encryption
local Verification = Cryptography.Verification
local Utilities = Cryptography.Utilities
local ToHex = Utilities.Conversions.ToHex
local FromHex = Utilities.Conversions.FromHex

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
	while true do
		local Start = os.clock()
		for _ = 1, Calls do
			Callback()
		end
		if os.clock() - Start >= BATCH_SECONDS then
			break
		end
		Calls *= 2
	end

	local Best = math.huge
	for _ = 1, BATCHES do
		local Start = os.clock()
		for _ = 1, Calls do
			Callback()
		end
		local PerCall = (os.clock() - Start) / Calls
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
	local Expected = Hashing.MD5.Digest(Data)
	local ExpectedRaw = buffer.tostring(Expected)
	local ExpectedHex = ToHex(Expected)

	Run("MD5", "rbx-cryptography", KB_50, nil, function()
		Hashing.MD5.Digest(Data)
	end)
	if HashLib then
		Run("MD5", "HashLib", KB_50, function()
			return HashLib.md5(DataString) == ExpectedHex
		end, function()
			HashLib.md5(DataString)
		end)
	end
	if Gamer then
		Run("MD5", "Gamer", KB_50, function()
			return Gamer.MD5.hash(DataString) == ExpectedRaw
		end, function()
			Gamer.MD5.hash(DataString)
		end)
	end
end

-- SHA-1 (50 KB)
do
	local Expected = Hashing.SHA1.Digest(Data)
	local ExpectedRaw = buffer.tostring(Expected)
	local ExpectedHex = ToHex(Expected)

	Run("SHA-1", "rbx-cryptography", KB_50, nil, function()
		Hashing.SHA1.Digest(Data)
	end)
	if HashLib then
		Run("SHA-1", "HashLib", KB_50, function()
			return HashLib.sha1(DataString) == ExpectedHex
		end, function()
			HashLib.sha1(DataString)
		end)
	end
	if Gamer then
		Run("SHA-1", "Gamer", KB_50, function()
			return Gamer.SHA1.hash(DataString) == ExpectedRaw
		end, function()
			Gamer.SHA1.hash(DataString)
		end)
	end
end

-- SHA-256 (50 KB)
do
	local Expected = Hashing.SHA2.SHA256.Digest(Data)
	local ExpectedRaw = buffer.tostring(Expected)
	local ExpectedHex = ToHex(Expected)

	Run("SHA-256", "rbx-cryptography", KB_50, nil, function()
		Hashing.SHA2.SHA256.Digest(Data)
	end)
	if HashLib then
		Run("SHA-256", "HashLib", KB_50, function()
			return HashLib.sha256(DataString) == ExpectedHex
		end, function()
			HashLib.sha256(DataString)
		end)
	end
	if Gamer then
		Run("SHA-256", "Gamer", KB_50, function()
			return Gamer.SHA256.hash(DataString) == ExpectedRaw
		end, function()
			Gamer.SHA256.hash(DataString)
		end)
	end
	if Service.Sha2 then
		Run("SHA-256", "CryptographyService", KB_50, function()
			return BuffersEqual(Service.Sha2.SHA256.Hash(Data), Expected)
		end, function()
			Service.Sha2.SHA256.Hash(Data)
		end)
	end
	if Dekkonot.SHA256 then
		Run("SHA-256", "Dekkonot", KB_50, function()
			return string.lower(Dekkonot.SHA256(DataString)) == ExpectedHex
		end, function()
			Dekkonot.SHA256(DataString)
		end)
	end
end

-- SHA-512 (50 KB)
do
	local Expected = Hashing.SHA2.SHA512.Digest(Data)
	local ExpectedHex = ToHex(Expected)

	Run("SHA-512", "rbx-cryptography", KB_50, nil, function()
		Hashing.SHA2.SHA512.Digest(Data)
	end)
	if HashLib then
		Run("SHA-512", "HashLib", KB_50, function()
			return HashLib.sha512(DataString) == ExpectedHex
		end, function()
			HashLib.sha512(DataString)
		end)
	end
	if Service.Sha2 then
		Run("SHA-512", "CryptographyService", KB_50, function()
			return BuffersEqual(Service.Sha2.SHA512.Hash(Data), Expected)
		end, function()
			Service.Sha2.SHA512.Hash(Data)
		end)
	end
	if Dekkonot.SHA512 then
		Run("SHA-512", "Dekkonot", KB_50, function()
			return string.lower(Dekkonot.SHA512(DataString)) == ExpectedHex
		end, function()
			Dekkonot.SHA512(DataString)
		end)
	end
end

-- SHA3-256 (50 KB)
do
	local Expected = Hashing.SHA3.SHA3_256.Digest(Data)
	local ExpectedHex = ToHex(Expected)

	Run("SHA3-256", "rbx-cryptography", KB_50, nil, function()
		Hashing.SHA3.SHA3_256.Digest(Data)
	end)
	if HashLib then
		Run("SHA3-256", "HashLib", KB_50, function()
			return HashLib.sha3x256(DataString) == ExpectedHex
		end, function()
			HashLib.sha3x256(DataString)
		end)
	end
	if Service.Sha3 then
		Run("SHA3-256", "CryptographyService", KB_50, function()
			return BuffersEqual(Service.Sha3.SHA3_256.Hash(Data), Expected)
		end, function()
			Service.Sha3.SHA3_256.Hash(Data)
		end)
	end
end

-- SHA3-512 (50 KB)
do
	local Expected = Hashing.SHA3.SHA3_512.Digest(Data)
	local ExpectedHex = ToHex(Expected)

	Run("SHA3-512", "rbx-cryptography", KB_50, nil, function()
		Hashing.SHA3.SHA3_512.Digest(Data)
	end)
	if HashLib then
		Run("SHA3-512", "HashLib", KB_50, function()
			return HashLib.sha3x512(DataString) == ExpectedHex
		end, function()
			HashLib.sha3x512(DataString)
		end)
	end
	if Service.Sha3 then
		Run("SHA3-512", "CryptographyService", KB_50, function()
			return BuffersEqual(Service.Sha3.SHA3_512.Hash(Data), Expected)
		end, function()
			Service.Sha3.SHA3_512.Hash(Data)
		end)
	end
end

-- SHAKE128 & SHAKE256 (50 KB -> 32 B)
do
	local Expected128 = Hashing.SHA3.SHAKE128.Digest(Data, 32)
	local Expected128Hex = ToHex(Expected128)
	local Expected256 = Hashing.SHA3.SHAKE256.Digest(Data, 32)
	local Expected256Hex = ToHex(Expected256)

	Run("SHAKE", "rbx-cryptography SHAKE128", KB_50, nil, function()
		Hashing.SHA3.SHAKE128.Digest(Data, 32)
	end)
	Run("SHAKE", "rbx-cryptography SHAKE256", KB_50, nil, function()
		Hashing.SHA3.SHAKE256.Digest(Data, 32)
	end)
	if HashLib then
		Run("SHAKE", "HashLib SHAKE128", KB_50, function()
			return HashLib.shake128(DataString, 32) == Expected128Hex
		end, function()
			HashLib.shake128(DataString, 32)
		end)
		Run("SHAKE", "HashLib SHAKE256", KB_50, function()
			return HashLib.shake256(DataString, 32) == Expected256Hex
		end, function()
			HashLib.shake256(DataString, 32)
		end)
	end
	if Service.Sha3 then
		Run("SHAKE", "CryptographyService SHAKE128", KB_50, function()
			return BuffersEqual(Service.Sha3.Shake128(Data, 32), Expected128)
		end, function()
			Service.Sha3.Shake128(Data, 32)
		end)
		Run("SHAKE", "CryptographyService SHAKE256", KB_50, function()
			return BuffersEqual(Service.Sha3.Shake256(Data, 32), Expected256)
		end, function()
			Service.Sha3.Shake256(Data, 32)
		end)
	end
end

-- BLAKE3 (50 KB, pure Luau; EncodingService runs inside Roblox Studio)
do
	Run("BLAKE3", "rbx-cryptography Luau", KB_50, nil, function()
		Blake3Core.ProcessMessage(Blake3Core.INITIAL_VECTORS, 0, Data, 32)
	end)
end

-- HMAC & Keyed BLAKE3 (50 KB)
do
	local ExpectedSha256 = Hashing.SHA2.SHA256.HMAC(Data, Key)
	local ExpectedRaw = buffer.tostring(ExpectedSha256)
	local ExpectedHex = ToHex(ExpectedSha256)

	Run("HMAC", "rbx-cryptography BLAKE3 (keyed)", KB_50, nil, function()
		Hashing.Blake3.DigestKeyed(Data, Key)
	end)
	Run("HMAC", "rbx-cryptography SHA-256", KB_50, nil, function()
		Hashing.SHA2.SHA256.HMAC(Data, Key)
	end)
	if HashLib then
		Run("HMAC", "HashLib SHA-256", KB_50, function()
			return HashLib.hmac(HashLib.sha256, KeyString, DataString) == ExpectedHex
		end, function()
			HashLib.hmac(HashLib.sha256, KeyString, DataString)
		end)
	end
	if Service.Hmac and Service.Sha2 then
		Run("HMAC", "CryptographyService SHA-256", KB_50, function()
			return BuffersEqual(Service.Hmac.Compute(Service.Sha2.SHA256, Key, Data), ExpectedSha256)
		end, function()
			Service.Hmac.Compute(Service.Sha2.SHA256, Key, Data)
		end)
	end
	if Gamer then
		Run("HMAC", "Gamer SHA-256", KB_50, function()
			return Gamer.HMAC.sha256(KeyString, DataString) == ExpectedRaw
		end, function()
			Gamer.HMAC.sha256(KeyString, DataString)
		end)
	end
end

-- KMAC (50 KB)
do
	Run("KMAC", "rbx-cryptography KMAC-128", KB_50, nil, function()
		Hashing.KMAC.KMAC128(Data, Key, Output32)
	end)
	Run("KMAC", "rbx-cryptography KMAC-256", KB_50, nil, function()
		Hashing.KMAC.KMAC256(Data, Key, Output32)
	end)
end

-- Key derivation (32 B input -> 32 B key)
do
	local Blake3Deriver = Hashing.Blake3.DeriveKey(Context)
	local ExpectedHkdf256 = Hashing.SHA2.SHA256.HKDF(Key, 32, Info, Salt)

	Run("Key derivation", "rbx-cryptography BLAKE3 DeriveKey", nil, nil, function()
		Blake3Deriver(Key, 32)
	end)
	Run("Key derivation", "rbx-cryptography HKDF-SHA256", nil, nil, function()
		Hashing.SHA2.SHA256.HKDF(Key, 32, Info, Salt)
	end)
	Run("Key derivation", "rbx-cryptography HKDF-SHA512", nil, nil, function()
		Hashing.SHA2.SHA512.HKDF(Key, 32, Info, Salt)
	end)
	if Service.Hkdf and Service.Sha2 then
		Run("Key derivation", "CryptographyService HKDF-SHA256", nil, function()
			return BuffersEqual(Service.Hkdf.Derive(Service.Sha2.SHA256, Key, Salt, Info, 32), ExpectedHkdf256)
		end, function()
			Service.Hkdf.Derive(Service.Sha2.SHA256, Key, Salt, Info, 32)
		end)
	end
end

-- ChaCha20 (50 KB)
do
	local Expected = ChaChaCore.ChaCha20(Data, Key, Nonce, 1)

	Run("ChaCha20", "rbx-cryptography", KB_50, nil, function()
		ChaChaCore.ChaCha20(Data, Key, Nonce, 1)
	end)
	if Service.ChaCha20 then
		Run("ChaCha20", "CryptographyService", KB_50, function()
			return BuffersEqual(Service.ChaCha20.Apply(Key, Nonce, 1, Data), Expected)
		end, function()
			Service.ChaCha20.Apply(Key, Nonce, 1, Data)
		end)
	end
	if MrRoblick then
		Run("ChaCha20", "MrRoblick", KB_50, function()
			local Out = MrRoblick.ChaCha20(Data, Key, Nonce)
			return buffer.len(Out) == KB_50
		end, function()
			MrRoblick.ChaCha20(Data, Key, Nonce)
		end)
	end
	if EncryptedNet then
		Run("ChaCha20", "EncryptedNet", KB_50, function()
			local Out = EncryptedNet.crypt(DataString, KeyBytes, NonceBytes)
			return type(Out) == "table"
				and #Out == KB_50
				and Out[1] == buffer.readu8(Expected, 0)
				and Out[KB_50] == buffer.readu8(Expected, KB_50 - 1)
		end, function()
			EncryptedNet.crypt(DataString, KeyBytes, NonceBytes)
		end)
	end
end

-- Poly1305 (50 KB)
do
	local Expected = Poly1305Core.Tag(Data, Key)

	Run("Poly1305", "rbx-cryptography", KB_50, nil, function()
		Poly1305Core.Tag(Data, Key)
	end)
	if Service.Poly1305 then
		Run("Poly1305", "CryptographyService", KB_50, function()
			return BuffersEqual(Service.Poly1305.Mac(Key, Data), Expected)
		end, function()
			Service.Poly1305.Mac(Key, Data)
		end)
	end
end

-- ChaCha20-Poly1305 (50 KB)
do
	local ExpectedCt, ExpectedTag = Encryption.ChaCha20Poly1305.Encrypt(Data, Key, Nonce)
	local ExpectedSealed = buffer.tostring(ExpectedCt) .. buffer.tostring(ExpectedTag)

	Run("ChaCha20-Poly1305", "rbx-cryptography", KB_50, function()
		local Plain = Encryption.ChaCha20Poly1305.Decrypt(ExpectedCt, Key, Nonce, ExpectedTag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Encryption.ChaCha20Poly1305.Encrypt(Data, Key, Nonce)
	end)
	if Service.Aead then
		Run("ChaCha20-Poly1305", "CryptographyService", KB_50, function()
			local Sealed = Service.Aead.Seal(Key, Nonce, Data)
			return buffer.tostring(Sealed) == ExpectedSealed
		end, function()
			Service.Aead.Seal(Key, Nonce, Data)
		end)
	end
end

-- XChaCha20-Poly1305 (50 KB)
do
	local ExpectedCt, ExpectedTag = Encryption.XChaCha20Poly1305.Encrypt(Data, Key, Nonce24)
	local ExpectedSealed = buffer.tostring(ExpectedCt) .. buffer.tostring(ExpectedTag)

	Run("XChaCha20-Poly1305", "rbx-cryptography", KB_50, function()
		local Plain = Encryption.XChaCha20Poly1305.Decrypt(ExpectedCt, Key, Nonce24, ExpectedTag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Encryption.XChaCha20Poly1305.Encrypt(Data, Key, Nonce24)
	end)
	if Service.Aead then
		Run("XChaCha20-Poly1305", "CryptographyService", KB_50, function()
			local Sealed = Service.Aead.XSeal(Key, Nonce24, Data)
			return buffer.tostring(Sealed) == ExpectedSealed
		end, function()
			Service.Aead.XSeal(Key, Nonce24, Data)
		end)
	end
end

-- AES-GCM (50 KB)
do
	Run("AES-GCM", "rbx-cryptography AES-128-GCM", KB_50, function()
		local Ct, Tag = Encryption.AES.Encrypt(Data, Key16, Nonce)
		local Plain = Encryption.AES.Decrypt(Ct, Key16, Nonce, Tag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Encryption.AES.Encrypt(Data, Key16, Nonce)
	end)
	Run("AES-GCM", "rbx-cryptography AES-192-GCM", KB_50, function()
		local Ct, Tag = Encryption.AES.Encrypt(Data, Key24, Nonce)
		local Plain = Encryption.AES.Decrypt(Ct, Key24, Nonce, Tag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Encryption.AES.Encrypt(Data, Key24, Nonce)
	end)
	Run("AES-GCM", "rbx-cryptography AES-256-GCM", KB_50, function()
		local Ct, Tag = Encryption.AES.Encrypt(Data, Key, Nonce)
		local Plain = Encryption.AES.Decrypt(Ct, Key, Nonce, Tag)
		return Plain ~= nil and BuffersEqual(Plain, Data)
	end, function()
		Encryption.AES.Encrypt(Data, Key, Nonce)
	end)
	if RobloxGamerPro then
		-- RobloxGamerPro's AES mutates its input buffer in place, so give it a dedicated copy.
		local AesData = Bytes(KB_50, 7)
		Run("AES-GCM", "RobloxGamerPro200007 AES-256 (CTR, no auth)", KB_50, function()
			local Cipher = RobloxGamerPro.new(Key, RobloxGamerPro.modes.CTR, RobloxGamerPro.pads.None)
			local Ct = Cipher:Encrypt(AesData)
			return buffer.len(Ct) == KB_50
		end, function()
			RobloxGamerPro.new(Key, RobloxGamerPro.modes.CTR, RobloxGamerPro.pads.None):Encrypt(AesData)
		end)
	end
end

-- XOR (1 MB)
do
	local Expected = Utilities.XOR(Large, Key)
	local ExpectedStr = buffer.tostring(Expected)

	Run("XOR", "rbx-cryptography", MB_1, nil, function()
		Utilities.XOR(Large, Key)
	end)
	Run("XOR", "rbx-cryptography (reusing buffer)", MB_1, function()
		Utilities.XOR(Large, Key, LargeOut)
		return BuffersEqual(LargeOut, Expected)
	end, function()
		Utilities.XOR(Large, Key, LargeOut)
	end)
	if Gamer then
		Run("XOR", "Gamer", MB_1, function()
			return Gamer.XOR.crypt(Large, Key) == ExpectedStr
		end, function()
			Gamer.XOR.crypt(Large, Key)
		end)
	end
end

-- Base64 encode and decode (50 KB)
do
	local Base64 = Utilities.Base64
	Run("Base64 encode and decode", "rbx-cryptography", KB_50, function()
		return BuffersEqual(Base64.Decode(Base64.Encode(Data)), Data)
	end, function()
		Base64.Decode(Base64.Encode(Data))
	end)
	if Reselim then
		Run("Base64 encode and decode", "Reselim", KB_50, function()
			return BuffersEqual(Reselim.decode(Reselim.encode(Data)), Data)
		end, function()
			Reselim.decode(Reselim.encode(Data))
		end)
	end
	if Lute then
		Run("Base64 encode and decode", "Lute", KB_50, function()
			return BuffersEqual(Lute.decode(Lute.encode(Data)), Data)
		end, function()
			Lute.decode(Lute.encode(Data))
		end)
	end
	if Gamer then
		Run("Base64 encode and decode", "Gamer", KB_50, function()
			return Gamer.Base64.Decode(Gamer.Base64.Encode(Data)) == DataString
		end, function()
			Gamer.Base64.Decode(Gamer.Base64.Encode(Data))
		end)
	end
	if HashLib then
		Run("Base64 encode and decode", "HashLib", KB_50, function()
			return HashLib.base64ToBin(HashLib.binToBase64(DataString)) == DataString
		end, function()
			HashLib.base64ToBin(HashLib.binToBase64(DataString))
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
		Run("Hex encode and decode", "Gamer", KB_50, function()
			return Gamer.Hex.decode(Gamer.Hex.encode(DataString)) == DataString
		end, function()
			Gamer.Hex.decode(Gamer.Hex.encode(DataString))
		end)
	end
end

-- CSPRNG (50 KB)
do
	local CSPRNG = Utilities.CSPRNG
	Run("CSPRNG", "rbx-cryptography", KB_50, function()
		return buffer.len(CSPRNG.RandomBytes(KB_50)) == KB_50
	end, function()
		CSPRNG.RandomBytes(KB_50)
	end)
end

-- Ed25519 (64 B)
do
	local Ed25519 = Verification.Ed25519
	local PublicKey = Ed25519.PublicKey(Key)
	local Signature = Ed25519.Sign(Message, Key, PublicKey)

	Run("Ed25519", "rbx-cryptography public key", nil, nil, function()
		Ed25519.PublicKey(Key)
	end)
	Run("Ed25519", "rbx-cryptography sign", nil, nil, function()
		Ed25519.Sign(Message, Key, PublicKey)
	end)
	Run("Ed25519", "rbx-cryptography verify", nil, function()
		return Ed25519.Verify(Message, PublicKey, Signature) == true
	end, function()
		Ed25519.Verify(Message, PublicKey, Signature)
	end)
end

-- X25519 exchange
do
	local X25519 = Verification.X25519
	local PeerKey = X25519.PublicKey(Bytes(32, 19))

	Run("X25519 exchange", "rbx-cryptography", nil, nil, function()
		X25519.Exchange(Key, PeerKey)
	end)
end

-- ML-KEM (512, 768, 1024)
for _, Set in { { "512", Verification.MLKEM512 }, { "768", Verification.MLKEM768 }, { "1024", Verification.MLKEM1024 } } do
	local Kem: any = Set[2]
	local Library = `rbx-cryptography ML-KEM-{Set[1]}`
	local KemPublic, KemSecret = Kem.KeyGen(Key, Key)
	local KemCiphertext, KemShared = Kem.Encapsulate_Internal(Key, KemPublic)

	Run("ML-KEM key generation", Library, nil, nil, function()
		Kem.KeyGen(Key, Key)
	end)
	Run("ML-KEM encapsulate", Library, nil, nil, function()
		Kem.Encapsulate_Internal(Key, KemPublic)
	end)
	Run("ML-KEM decapsulate", Library, nil, function()
		return BuffersEqual(Kem.Decapsulate(KemCiphertext, KemSecret), KemShared)
	end, function()
		Kem.Decapsulate(KemCiphertext, KemSecret)
	end)
end

-- ML-DSA (44, 65, 87, 64 B 1-attempt message)
for _, Set in { { "44", Verification.MLDSA44 }, { "65", Verification.MLDSA65 }, { "87", Verification.MLDSA87 } } do
	local Dsa: any = Set[2]
	local Library = `rbx-cryptography ML-DSA-{Set[1]}`
	local DsaPublic, DsaSecret = Dsa.KeyGen(Key)
	local DsaSignature = Dsa.SignDeterministic(OneAttempt, DsaSecret)

	Run("ML-DSA key generation", Library, nil, nil, function()
		Dsa.KeyGen(Key, DsaPublic, DsaSecret)
	end)
	Run("ML-DSA sign", Library, nil, function()
		return Dsa.SignDeterministic(OneAttempt, DsaSecret, nil, DsaSignature) ~= nil
	end, function()
		Dsa.SignDeterministic(OneAttempt, DsaSecret, nil, DsaSignature)
	end)
	Run("ML-DSA verify", Library, nil, function()
		return Dsa.Verify(OneAttempt, DsaPublic, DsaSignature) == true
	end, function()
		Dsa.Verify(OneAttempt, DsaPublic, DsaSignature)
	end)
end

assert(buffer.tostring(Data) == DataString, "Shared input buffer Data was mutated during benchmarking")
print(string.rep("-", 102))
print(`Completed {#Results} benchmarks.`)
