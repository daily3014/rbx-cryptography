--[=[
	ClearCaches Test Suite
--]=]

--!strict

local Testing = require("../")

local Cryptography = require("../../src")

local function Filled(Length: number, Value: number): buffer
	local Result = buffer.create(Length)
	for Index = 0, Length - 1 do
		buffer.writeu8(Result, Index, (Index * 31 + Value) % 256)
	end
	return Result
end

local function Joined(...: buffer?): string
	local Parts = {}
	for Index = 1, select("#", ...) do
		local Part = select(Index, ...)
		table.insert(Parts, if Part then buffer.tostring(Part) else "<nil>")
	end
	return table.concat(Parts, "|")
end

local Hashing = Cryptography.Hashing
local Utilities = Cryptography.Utilities
local Encryption = Cryptography.Encryption
local Verification = Cryptography.Verification

local Key16 = Filled(16, 1)
local Key32 = Filled(32, 2)
local Nonce = Filled(12, 3)
local Nonce24 = Filled(24, 3)
local Short = Filled(100, 4)
local Long = Filled(5000, 5)

local CASES: { { Name: string, Run: () -> string } } = {
	{ Name = "AES-GCM short and long", Run = function()
		local C1, T1 = Encryption.AES.Encrypt(Short, Key16, Nonce)
		local C2, T2 = Encryption.AES.Encrypt(Long, Key16, Nonce)
		return Joined(C1, T1, C2, T2, Encryption.AES.Decrypt(C2, Key16, Nonce, T2))
	end },
	{ Name = "AES-GCM with an all-zero key", Run = function()
		local ZeroKey = buffer.create(32)
		local C, T = Encryption.AES.Encrypt(Long, ZeroKey, Nonce)
		return Joined(C, T)
	end },
	{ Name = "ChaCha20-Poly1305 and XChaCha20-Poly1305", Run = function()
		local C1, T1 = Encryption.ChaCha20Poly1305.Encrypt(Long, Key32, Nonce)
		local C2, T2 = Encryption.XChaCha20Poly1305.Encrypt(Long, Key32, Nonce24)
		return Joined(
			C1,
			T1,
			Encryption.ChaCha20Poly1305.Decrypt(C1, Key32, Nonce, T1),
			C2,
			T2,
			Encryption.XChaCha20Poly1305.Decrypt(C2, Key32, Nonce24, T2)
		)
	end },
	{ Name = "HMAC, KeyedHMAC and HKDF", Run = function()
		local Mac = Hashing.SHA2.SHA512.KeyedHMAC(Key32)
		local Sha3Mac = Hashing.SHA3.SHA3_256.KeyedHMAC(Key32)
		return Joined(
			Hashing.SHA2.SHA256.HMAC(Long, Key32),
			Mac(Short),
			Hashing.SHA2.SHA256.HKDF(Key32, 100, Short, Key16),
			Hashing.SHA3.SHA3_256.HMAC(Long, Key32),
			Sha3Mac(Short),
			Hashing.SHA3.SHA3_256.HKDF(Key32, 100, Short, Key16),
			Hashing.MD5.HMAC(Short, Key32)
		)
	end },
	{ Name = "KMAC", Run = function()
		return Joined(Hashing.KMAC.KMAC128(Long, Key32, buffer.create(64)), Hashing.KMAC.KMAC256(Short, Key32, buffer.create(32), Key16))
	end },
	{ Name = "SHA-2 and SHA-3", Run = function()
		return Joined(Hashing.SHA2.SHA512.Digest(Long), Hashing.SHA3.SHA3_256.Digest(Long), Hashing.SHA3.SHAKE256.Digest(Short, 200))
	end },
	{ Name = "Blake3", Run = function()
		return Joined(Hashing.Blake3.Digest(Long, 100), Hashing.Blake3.DigestKeyed(Short, Key32))
	end },
	{ Name = "XOR and hex", Run = function()
		local Hex = Utilities.Conversions.ToHex(Short)
		return Joined(Utilities.XOR(Long, Filled(7, 6)), buffer.fromstring(Hex), Utilities.Conversions.FromHex(Hex))
	end },
	{ Name = "Ed25519 and X25519", Run = function()
		local PublicKey = Verification.Ed25519.PublicKey(Key32)
		local Signature = Verification.Ed25519.Sign(Short, Key32, PublicKey)
		local Valid = Verification.Ed25519.Verify(Short, PublicKey, Signature)
		local Shared = Verification.X25519.Exchange(Key32, Verification.X25519.PublicKey(Filled(32, 9)))
		return Joined(PublicKey, Signature, buffer.fromstring(tostring(Valid)), Shared)
	end },
	{ Name = "ML-KEM", Run = function()
		local Scheme = Verification.MLKEM768
		local PublicKey, SecretKey = Scheme.KeyGen(Key32, Filled(32, 7))
		local Ciphertext, Shared = Scheme.Encapsulate_Internal(Filled(32, 8), PublicKey)
		return Joined(PublicKey, Ciphertext, Shared, Scheme.Decapsulate(Ciphertext :: buffer, SecretKey))
	end },
	{ Name = "ML-DSA", Run = function()
		local Scheme = Verification.MLDSA44
		local PublicKey, SecretKey = Scheme.KeyGen(Key32)
		local Signature = Scheme.SignDeterministic(Short, SecretKey)
		local Valid = Signature ~= nil and Scheme.Verify(Short, PublicKey, Signature)
		return Joined(PublicKey, Signature, buffer.fromstring(tostring(Valid)))
	end },
}

Testing.Describe("ClearCaches", function()
	for _, Case in CASES do
		Testing.Test(`{Case.Name} gives the same results after clearing`, function()
			local Before = Case.Run()
			Case.Run()
			Cryptography.ClearCaches()
			local After = Case.Run()
			Testing.Expect(After == Before).ToBe(true)
		end)
	end
end)


local function ErrorBlamesCaller(Run: () -> (), LibraryFile: string): boolean
	local Ok, Message = pcall(Run)
	if Ok then
		return false
	end
	local Text = tostring(Message)
	return not string.find(Text, LibraryFile, 1, true) and not string.find(Text, (string.gsub(LibraryFile, "/", ".")), 1, true)
end

Testing.Describe("ClearCaches and Preload", function()
	local CSPRNG = Utilities.CSPRNG
	local DRAWS: { { Name: string, Run: () -> any } } = {
		{ Name = "RandomBytes", Run = function() return CSPRNG.RandomBytes(64) end },
		{ Name = "RandomInt", Run = function() return CSPRNG.RandomInt(1, 1000000) end },
		{ Name = "RandomNumber", Run = function() return CSPRNG.RandomNumber(0, 1) end },
		{ Name = "RandomString", Run = function() return CSPRNG.RandomString(40) end },
		{ Name = "RandomHex", Run = function() return CSPRNG.RandomHex(32) end },
	}

	for _, Draw in DRAWS do
		Testing.Test(`CSPRNG {Draw.Name} rekeys and keeps working after ClearCaches`, function()
			Cryptography.ClearCaches()
			local First = Draw.Run()
			local Second = Draw.Run()
			Testing.Expect(First ~= nil).ToBe(true)
			if type(First) == "buffer" then
				Testing.Expect(buffer.tostring(First) ~= buffer.tostring(Second :: buffer)).ToBe(true)
			elseif type(First) == "string" then
				Testing.Expect(First ~= Second).ToBe(true)
			end
		end)
	end

	Testing.Test("SHA2.ClearCaches leaves SHA-256 and SHA-512 working", function()
		local Before = Joined(Hashing.SHA2.SHA256.Digest(Long), Hashing.SHA2.SHA512.Digest(Long))
		Hashing.SHA2.ClearCaches()
		Testing.Expect(Joined(Hashing.SHA2.SHA256.Digest(Long), Hashing.SHA2.SHA512.Digest(Long)) == Before).ToBe(true)
	end)

	Testing.Test("Preload checks its paths and points at the caller", function()
		Testing.Expect((pcall(Cryptography.Preload, "Hashing/NoSuchAlgorithm"))).ToBe(false)
		Testing.Expect((pcall(Cryptography.Preload, 5 :: any))).ToBe(false)
		Testing.Expect((pcall(Cryptography.Preload, "Hashing/SHA2/SHA256"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Hashing/Blake3"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Encryption/ChaCha20Poly1305"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Encryption/XChaCha20Poly1305"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Verification/Ed25519"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Verification/X25519"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Verification/MLKEM768"))).ToBe(true)
		Testing.Expect((pcall(Cryptography.Preload, "Verification/MLDSA65"))).ToBe(true)
		Testing.Expect(ErrorBlamesCaller(function() Cryptography.Preload("Hashing/NoSuchAlgorithm") end, "src/init")).ToBe(true)
		Testing.Expect(ErrorBlamesCaller(function() Cryptography.Preload("Hashing/NoSuchAlgorithm") end, "src/Lazy")).ToBe(true)
	end)

	Testing.Test("CtCompare errors point at the caller", function()
		Testing.Expect(ErrorBlamesCaller(function() Utilities.CtCompare(5 :: any, buffer.create(1)) end, "Utilities/Functions")).ToBe(true)
		Testing.Expect(Utilities.CtCompare(buffer.fromstring("ab"), buffer.fromstring("ab"))).ToBe(true)
	end)
end)

return 0
