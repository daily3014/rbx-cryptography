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
	{ Name = "ChaCha20-Poly1305", Run = function()
		local C, T = Encryption.AEAD.Encrypt(Long, Key32, Nonce)
		return Joined(C, T, Encryption.AEAD.Decrypt(C, Key32, Nonce, T), Encryption.AEAD.Poly1305(Short, Key32))
	end },
	{ Name = "HMAC, KeyedHMAC and HKDF", Run = function()
		local Mac = Hashing.KeyedHMAC(Key32, Hashing.SHA2.SHA512, 128)
		return Joined(Hashing.HMAC(Long, Key32, Hashing.SHA2.SHA256, 64), Mac(Short), Hashing.HKDF(Key32, Key16, Short, 100, Hashing.SHA2.SHA256, 64, 32))
	end },
	{ Name = "KMAC", Run = function()
		return Joined(Hashing.KMAC.KMAC128(Long, Key32, buffer.create(64)), Hashing.KMAC.KMAC256(Short, Key32, buffer.create(32), Key16))
	end },
	{ Name = "SHA-2 and SHA-3", Run = function()
		return Joined(Hashing.SHA2.SHA512(Long), Hashing.SHA3.SHA3_256(Long), Hashing.SHA3.SHAKE256(Short, 200))
	end },
	{ Name = "BLAKE2b and Blake3", Run = function()
		return Joined(Hashing.Blake2b.Digest(Long, 64, Key32), Hashing.Blake3.Digest(Long, 100), Hashing.Blake3.DigestKeyed(Short, Key32))
	end },
	{ Name = "XOR and hex", Run = function()
		local Hex = Utilities.Conversions.ToHex(Short)
		return Joined(Utilities.XOR(Long, Filled(7, 6)), buffer.fromstring(Hex), Utilities.Conversions.FromHex(Hex))
	end },
	{ Name = "EdDSA and X25519", Run = function()
		local PublicKey = Verification.EdDSA.PublicKey(Key32)
		local Signature = Verification.EdDSA.Sign(Short, Key32, PublicKey)
		local Valid = Verification.EdDSA.Verify(Short, PublicKey, Signature)
		local Shared = Verification.EdDSA.X25519.Exchange(Key32, Verification.EdDSA.X25519.PublicKey(Filled(32, 9)))
		return Joined(PublicKey, Signature, buffer.fromstring(tostring(Valid)), Shared)
	end },
	{ Name = "ML-KEM", Run = function()
		local Scheme = Verification.MlKEM.ML_KEM_768
		local PublicKey, SecretKey = Scheme.KeyGen(Key32, Filled(32, 7))
		local Ciphertext, Shared = Scheme.Encapsulate(Filled(32, 8), PublicKey)
		return Joined(PublicKey, Ciphertext, Shared, Scheme.Decapsulate(Ciphertext :: buffer, SecretKey))
	end },
	{ Name = "ML-DSA", Run = function()
		local Scheme = Verification.MlDSA.ML_DSA_44
		local PublicKey, SecretKey = buffer.create(Scheme.PubKeyByteLen), buffer.create(Scheme.SecKeyByteLen)
		Scheme.KeyGen(Key32, PublicKey, SecretKey)
		local Signature = buffer.create(Scheme.SigByteLen)
		Scheme.Sign(Short, Key32, SecretKey, buffer.create(0), Signature)
		local Valid = Scheme.Verify(Short, PublicKey, buffer.create(0), Signature)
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

return 0
