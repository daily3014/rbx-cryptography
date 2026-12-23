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
		local Cipher = Encryption.AES.New(Key16)
		local C1, T1 = Cipher.Encrypt(Short, Nonce)
		local C2, T2 = Cipher.Encrypt(Long, Nonce)
		local Pt = Cipher.Decrypt(C2, Nonce, T2)
		Cipher.Clear()
		return Joined(C1, T1, C2, T2, Pt)
	end },
	{ Name = "AES-GCM with an all-zero key", Run = function()
		local Cipher = Encryption.AES.New(buffer.create(32))
		local C, T = Cipher.Encrypt(Long, Nonce)
		Cipher.Clear()
		return Joined(C, T)
	end },
	{ Name = "ChaCha20-Poly1305 and XChaCha20-Poly1305", Run = function()
		local C = Encryption.ChaCha20Poly1305.New(Key32)
		local XC = Encryption.XChaCha20Poly1305.New(Key32)
		local C1, T1 = C.Encrypt(Long, Nonce)
		local C2, T2 = XC.Encrypt(Long, Nonce24)
		local P1 = C.Decrypt(C1, Nonce, T1)
		local P2 = XC.Decrypt(C2, Nonce24, T2)
		C.Clear()
		XC.Clear()
		return Joined(C1, T1, P1, C2, T2, P2)
	end },
	{ Name = "HMAC and HKDF", Run = function()
		local Mac256 = Hashing.SHA2.SHA256.NewHMAC(Key32)
		local Mac512 = Hashing.SHA2.SHA512.NewHMAC(Key32)
		local Sha3Mac = Hashing.SHA3.SHA3_256.NewHMAC(Key32)
		local Md5Mac = Hashing.MD5.NewHMAC(Key32)
		local Out = Joined(
			Mac256.Compute(Long),
			Mac512.Compute(Short),
			Hashing.SHA2.SHA256.HKDF(Key32, 100, Short, Key16),
			Sha3Mac.Compute(Long),
			Sha3Mac.Compute(Short),
			Hashing.SHA3.SHA3_256.HKDF(Key32, 100, Short, Key16),
			Md5Mac.Compute(Short)
		)
		Mac256.Clear()
		Mac512.Clear()
		Sha3Mac.Clear()
		Md5Mac.Clear()
		return Out
	end },
	{ Name = "KMAC", Run = function()
		local K128 = Hashing.KMAC.NewKMAC128(Key32)
		local K256 = Hashing.KMAC.NewKMAC256(Key32, Key16)
		local Out = Joined(K128.Compute(Long, 64), K256.Compute(Short, 32))
		K128.Clear()
		K256.Clear()
		return Out
	end },
	{ Name = "SHA-2 and SHA-3", Run = function()
		return Joined(Hashing.SHA2.SHA512.Digest(Long), Hashing.SHA3.SHA3_256.Digest(Long), Hashing.SHA3.SHAKE256.Digest(Short, 200))
	end },
	{ Name = "Blake3", Run = function()
		local Keyed = Hashing.Blake3.NewKeyed(Key32)
		local Out = Joined(Hashing.Blake3.Digest(Long, 100), Keyed.Digest(Short))
		Keyed.Clear()
		return Out
	end },
	{ Name = "XOR and hex", Run = function()
		local Hex = Utilities.Conversions.ToHex(Short)
		return Joined(Utilities.XOR(Long, Filled(7, 6)), buffer.fromstring(Hex), Utilities.Conversions.FromHex(Hex))
	end },
	{ Name = "Ed25519 and X25519", Run = function()
		local PublicKey = Verification.Ed25519.PublicKey(Key32)
		local Signer = Verification.Ed25519.NewSigner(Key32, PublicKey)
		local Signature = Signer.Sign(Short)
		Signer.Clear()
		local Verifier = assert(Verification.Ed25519.NewVerifier(PublicKey))
		local Valid = Verifier.Verify(Short, Signature)
		Verifier.Clear()
		local Peer = assert(Verification.X25519.NewPeer(Verification.X25519.PublicKey(Filled(32, 9))))
		local Shared = Peer.Exchange(Key32)
		Peer.Clear()
		return Joined(PublicKey, Signature, buffer.fromstring(tostring(Valid)), Shared)
	end },
	{ Name = "ML-KEM", Run = function()
		local Scheme = Verification.MLKEM768
		local PublicKey, SecretKey = Scheme.KeyGen(Key32, Filled(32, 7))
		local Encap = assert(Scheme.NewEncapsulationKey(PublicKey))
		local Decap = Scheme.NewDecapsulationKey(SecretKey)
		local Ciphertext, Shared = Encap.EncapsulateWithSeed(Filled(32, 8))
		local Recovered = Decap.Decapsulate(Ciphertext)
		Encap.Clear()
		Decap.Clear()
		return Joined(PublicKey, Ciphertext, Shared, Recovered)
	end },
	{ Name = "ML-DSA", Run = function()
		local Scheme = Verification.MLDSA44
		local PublicKey, SecretKey = Scheme.KeyGen(Key32)
		local Signer = assert(Scheme.NewSigner(SecretKey))
		local Verifier = assert(Scheme.NewVerifier(PublicKey))
		local Signature = Signer.SignDeterministic(Short)
		local Valid = Signature ~= nil and Verifier.Verify(Short, Signature)
		Signer.Clear()
		Verifier.Clear()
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

	Testing.Test("ClearCaches leaves SHA-256 and SHA-512 working", function()
		local Before = Joined(Hashing.SHA2.SHA256.Digest(Long), Hashing.SHA2.SHA512.Digest(Long))
		Cryptography.ClearCaches()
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
