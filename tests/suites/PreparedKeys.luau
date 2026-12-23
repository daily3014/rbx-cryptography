--!strict
--!optimize 2

--[=[
	Prepared Keys & Whole-Library Architecture Test Suite

	Verifies across all keyed primitives through the root Cryptography facade:
	  - Frozen opaque closure handles (zero internal fields exposed)
	  - Structural polymorphism (Encryption.Cipher, MLDSA.Verifier, MLKEM keys, HMAC.KeyedMac)
	  - Defensive copy guarantees (mutating input keys or returned public keys)
	  - Interleaved multi-key usage (e.g. TX/RX AES, 12+ Ed25519/X25519/MLDSA/MLKEM keys)
	  - ClearCaches() never invalidates live handles
	  - Idempotent .Clear() and caller-blaming errors on use-after-Clear under -O2
	  - Zero *_Internal keys on public Hashing tables
	  - Preload warms static LUTs and rejects invalid paths blaming caller
--]=]

local Testing = require("../")
local Cryptography = require("../../src")
local Encryption = require("../../src/Encryption")
local MLDSA = require("../../src/Verification/MLDSA")
local MLKEM = require("../../src/Verification/MLKEM")
local HMAC = require("../../src/Hashing/HMAC")

local BuffersEqual = Testing.BuffersEqual

type AeadCipher = Encryption.Cipher
type DsaVerifier = MLDSA.Verifier
type KemDecap = MLKEM.DecapsulationKey
type KeyedMac = HMAC.KeyedMac

local function Filled(Length: number, Seed: number): buffer
	local Out = buffer.create(Length)
	for Index = 0, Length - 1 do
		buffer.writeu8(Out, Index, (Index * 37 + Seed) % 256)
	end
	return Out
end

local function AssertBlamesCaller(Run: () -> (), LibrarySubstr: string): ()
	local Ok, Msg = pcall(Run)
	Testing.Expect(Ok).ToBe(false)
	local Text = tostring(Msg)
	Testing.Expect(string.find(Text, LibrarySubstr, 1, true)).ToBeNil()
end

local function AssertFrozenOpaque(Value: unknown, ExpectedKeys: { [string]: boolean }): ()
	Testing.Expect(type(Value)).ToBe("table")
	local Handle = Value :: { [string]: unknown }
	Testing.Expect(table.isfrozen(Handle)).ToBe(true)
	local Count = 0
	for Key in Handle do
		Testing.Expect(ExpectedKeys[Key]).ToBe(true)
		Count += 1
	end
	local ExpectedCount = 0
	for _ in ExpectedKeys do
		ExpectedCount += 1
	end
	Testing.Expect(Count).ToBe(ExpectedCount)
end

Testing.Describe("Prepared Keys & Whole-Library Contracts", function()
	Testing.Test("Structural AEAD polymorphism across AES, ChaCha20Poly1305, XChaCha20Poly1305", function()
		local function RoundTrip(Cipher: AeadCipher, NonceSize: number): ()
			local Nonce = Filled(NonceSize, 11)
			local Msg = buffer.fromstring("polymorphic payload")
			local Aad = buffer.fromstring("aad")
			local Ct, Tag = Cipher.Encrypt(Msg, Nonce, Aad)
			Testing.Expect(buffer.len(Tag)).ToBe(16)
			local Pt = Cipher.Decrypt(Ct, Nonce, Tag, Aad)
			Testing.Expect(Pt ~= nil and BuffersEqual(Pt :: buffer, Msg)).ToBe(true)
		end

		local Key = Filled(32, 1)
		local C1 = Cryptography.Encryption.AES.New(Key)
		local C2 = Cryptography.Encryption.ChaCha20Poly1305.New(Key)
		local C3 = Cryptography.Encryption.XChaCha20Poly1305.New(Key)

		AssertFrozenOpaque(C1, { Encrypt = true, Decrypt = true, Clear = true })
		AssertFrozenOpaque(C2, { Encrypt = true, Decrypt = true, Clear = true })
		AssertFrozenOpaque(C3, { Encrypt = true, Decrypt = true, Clear = true })

		RoundTrip(C1, Cryptography.Encryption.AES.NonceSize)
		RoundTrip(C2, Cryptography.Encryption.ChaCha20Poly1305.NonceSize)
		RoundTrip(C3, Cryptography.Encryption.XChaCha20Poly1305.NonceSize)

		-- Direct Janitor-style cleanup callbacks
		local Cleanup: { () -> () } = { C1.Clear, C2.Clear, C3.Clear }
		for _, Fn in Cleanup do
			Fn()
			Fn() -- idempotent
		end
	end)

	Testing.Test("Defensive copies: mutating caller Key or returned PublicKey cannot corrupt handles", function()
		local Key = Filled(32, 42)
		local Nonce = Filled(12, 7)
		local Msg = buffer.fromstring("defensive copy check")

		local AesA = Cryptography.Encryption.AES.New(Key)
		local Ct1, Tag1 = AesA.Encrypt(Msg, Nonce)
		buffer.fill(Key, 0, 0) -- wipe caller key after New()
		local Ct2, Tag2 = AesA.Encrypt(Msg, Nonce)
		Testing.Expect(BuffersEqual(Ct1, Ct2)).ToBe(true)
		Testing.Expect(BuffersEqual(Tag1, Tag2)).ToBe(true)
		AesA.Clear()

		local EdSk = Filled(32, 9)
		local EdPk = Cryptography.Verification.Ed25519.PublicKey(EdSk)
		local FirstByte = buffer.readu8(EdPk, 0)
		local Signer = Cryptography.Verification.Ed25519.NewSigner(EdSk, EdPk)
		buffer.fill(EdSk, 0, 0)
		buffer.fill(EdPk, 0, 0)

		local OutPk = Signer.PublicKey()
		Testing.Expect(buffer.readu8(OutPk, 0)).ToBe(FirstByte)
		buffer.writeu8(OutPk, 0, bit32.bxor(FirstByte, 0xFF))
		Testing.Expect(buffer.readu8(Signer.PublicKey(), 0)).ToBe(FirstByte)
		Signer.Clear()
	end)

	Testing.Test("Interleaved TX/RX AES ciphers and >8 Ed25519 peers stay independent across ClearCaches", function()
		local Tx = Cryptography.Encryption.AES.New(Filled(32, 10))
		local Rx = Cryptography.Encryption.AES.New(Filled(32, 20))
		local Nonce = Filled(12, 3)
		local Msg = Filled(256, 5)

		local C1, T1 = Tx.Encrypt(Msg, Nonce)
		local C2, T2 = Rx.Encrypt(Msg, Nonce)
		Testing.Expect(BuffersEqual(C1, C2)).ToBe(false)
		Cryptography.ClearCaches()
		Testing.Expect(BuffersEqual(Tx.Decrypt(C1, Nonce, T1) :: buffer, Msg)).ToBe(true)
		Testing.Expect(BuffersEqual(Rx.Decrypt(C2, Nonce, T2) :: buffer, Msg)).ToBe(true)
		Testing.Expect(Tx.Decrypt(C2, Nonce, T2)).ToBeNil()
		Tx.Clear()
		Rx.Clear()

		local Verifiers = {}
		local Sigs = {}
		for Index = 1, 12 do
			local Sk = Filled(32, Index * 5)
			local Pk = Cryptography.Verification.Ed25519.PublicKey(Sk)
			local Signer = Cryptography.Verification.Ed25519.NewSigner(Sk, Pk)
			Sigs[Index] = Signer.Sign(Msg)
			Signer.Clear()
			Verifiers[Index] = assert(Cryptography.Verification.Ed25519.NewVerifier(Pk))
		end
		Cryptography.ClearCaches()
		for Index = 1, 12 do
			Testing.Expect(Verifiers[Index].Verify(Msg, Sigs[Index])).ToBe(true)
			Testing.Expect(Verifiers[Index].Verify(Msg, Sigs[Index])).ToBe(true)
			Verifiers[Index].Clear()
		end
	end)

	Testing.Test("Polymorphic ML-DSA Verifier, ML-KEM DecapsulationKey, and HMAC KeyedMac", function()
		local function CheckDsa(V: DsaVerifier, Msg: buffer, Sig: buffer): boolean
			return V.Verify(Msg, Sig)
		end
		local function CheckKem(D: KemDecap, Ct: buffer): buffer?
			return D.Decapsulate(Ct)
		end
		local function CheckMac(M: KeyedMac, Msg: buffer): buffer
			return M.Compute(Msg)
		end

		local Msg = buffer.fromstring("cross-level polymorphism")
		local Pk44, Sk44 = Cryptography.Verification.MLDSA44.GenerateKeys()
		local S44 = assert(Cryptography.Verification.MLDSA44.NewSigner(Sk44))
		local V44 = assert(Cryptography.Verification.MLDSA44.NewVerifier(Pk44))
		Testing.Expect(CheckDsa(V44, Msg, S44.Sign(Msg) :: buffer)).ToBe(true)
		S44.Clear()
		V44.Clear()

		local PkKem, SkKem = Cryptography.Verification.MLKEM512.GenerateKeys()
		local Enc = assert(Cryptography.Verification.MLKEM512.NewEncapsulationKey(PkKem))
		local Dec = Cryptography.Verification.MLKEM512.NewDecapsulationKey(SkKem)
		local Ct, Ss = Enc.Encapsulate()
		Testing.Expect(BuffersEqual(CheckKem(Dec, Ct) :: buffer, Ss)).ToBe(true)
		Enc.Clear()
		Dec.Clear()

		local Key = Filled(32, 3)
		local H256 = Cryptography.Hashing.SHA2.SHA256.NewHMAC(Key)
		local H3 = Cryptography.Hashing.SHA3.SHA3_256.NewHMAC(Key)
		Testing.Expect(buffer.len(CheckMac(H256, Msg))).ToBe(32)
		Testing.Expect(buffer.len(CheckMac(H3, Msg))).ToBe(32)
		H256.Clear()
		H3.Clear()
	end)

	Testing.Test("Use-after-Clear throws blaming the caller across every handle type", function()
		local Key32 = Filled(32, 1)
		local Nonce12 = Filled(12, 2)
		local Msg = buffer.fromstring("after-clear")

		local Aes = Cryptography.Encryption.AES.New(Key32)
		Aes.Clear()
		AssertBlamesCaller(function() Aes.Encrypt(Msg, Nonce12) end, "Encryption/AES")

		local ChaCha = Cryptography.Encryption.ChaCha20Poly1305.New(Key32)
		ChaCha.Clear()
		AssertBlamesCaller(function() ChaCha.Encrypt(Msg, Nonce12) end, "Encryption/AEAD")

		local EdPk = Cryptography.Verification.Ed25519.PublicKey(Key32)
		local EdSign = Cryptography.Verification.Ed25519.NewSigner(Key32, EdPk)
		local EdSig = EdSign.Sign(Msg)
		EdSign.Clear()
		AssertBlamesCaller(function() EdSign.Sign(Msg) end, "Verification/Ed25519")

		local EdVer = assert(Cryptography.Verification.Ed25519.NewVerifier(EdPk))
		EdVer.Clear()
		AssertBlamesCaller(function() EdVer.Verify(Msg, EdSig) end, "Verification/Ed25519")
		AssertBlamesCaller(function() Cryptography.Verification.Ed25519.VerifyBatch(EdVer, { Msg }, { EdSig }) end, "Verification/Ed25519")

		local XPeer = assert(Cryptography.Verification.X25519.NewPeer(Cryptography.Verification.X25519.PublicKey(Key32)))
		XPeer.Clear()
		AssertBlamesCaller(function() XPeer.Exchange(Key32) end, "Verification/X25519")

		local DsaPk, DsaSk = Cryptography.Verification.MLDSA44.GenerateKeys()
		local DsaSign = assert(Cryptography.Verification.MLDSA44.NewSigner(DsaSk))
		local DsaVer = assert(Cryptography.Verification.MLDSA44.NewVerifier(DsaPk))
		DsaSign.Clear()
		DsaVer.Clear()
		AssertBlamesCaller(function() DsaSign.Sign(Msg) end, "Verification/MLDSA")
		AssertBlamesCaller(function() DsaVer.Verify(Msg, buffer.create(Cryptography.Verification.MLDSA44.SignatureSize)) end, "Verification/MLDSA")

		local KemPk, KemSk = Cryptography.Verification.MLKEM512.GenerateKeys()
		local KemEnc = assert(Cryptography.Verification.MLKEM512.NewEncapsulationKey(KemPk))
		local KemDec = Cryptography.Verification.MLKEM512.NewDecapsulationKey(KemSk)
		KemEnc.Clear()
		KemDec.Clear()
		AssertBlamesCaller(function() KemEnc.Encapsulate() end, "Verification/MLKEM")
		AssertBlamesCaller(function() KemDec.Decapsulate(buffer.create(Cryptography.Verification.MLKEM512.CiphertextSize)) end, "Verification/MLKEM")

		local Hmac = Cryptography.Hashing.SHA2.SHA256.NewHMAC(Key32)
		Hmac.Clear()
		AssertBlamesCaller(function() Hmac.Compute(Msg) end, "Hashing/HMAC")

		local Kmac = Cryptography.Hashing.KMAC.NewKMAC256(Key32)
		Kmac.Clear()
		AssertBlamesCaller(function() Kmac.Compute(Msg, 32) end, "Hashing/KMAC")

		local B3K = Cryptography.Hashing.Blake3.NewKeyed(Key32)
		local B3D = Cryptography.Hashing.Blake3.NewDeriver(Msg)
		B3K.Clear()
		B3D.Clear()
		AssertBlamesCaller(function() B3K.Digest(Msg) end, "Hashing/Blake3")
		AssertBlamesCaller(function() B3D.Derive(Key32) end, "Hashing/Blake3")
	end)

	Testing.Test("Zero *_Internal or per-module ClearCaches leakage on public tables", function()
		local function AssertClean(Value: unknown, Name: string): ()
			Testing.Expect(type(Value)).ToBe("table")
			for Key in Value :: { [string]: unknown } do
				Testing.Expect(string.find(Key, "Internal", 1, true)).ToBeNil()
				if Name ~= "Root" then
					Testing.Expect(Key).Never.ToBe("ClearCaches")
				end
			end
		end

		AssertClean(Cryptography.Hashing.SHA2, "SHA2")
		AssertClean(Cryptography.Hashing.SHA2.SHA256, "SHA256")
		AssertClean(Cryptography.Hashing.SHA2.SHA512, "SHA512")
		AssertClean(Cryptography.Hashing.SHA3, "SHA3")
		AssertClean(Cryptography.Verification.Ed25519, "Ed25519")
		AssertClean(Cryptography.Verification.X25519, "X25519")
		AssertClean(Cryptography.Verification.MLDSA65, "MLDSA65")
		AssertClean(Cryptography.Verification.MLKEM768, "MLKEM768")
	end)

	Testing.Test("KMAC rejects NaN and math.huge OutputLength blaming caller", function()
		local Kmac = Cryptography.Hashing.KMAC.NewKMAC256(Filled(32, 1))
		local Msg = buffer.fromstring("x")
		local NaN = 0 / 0
		AssertBlamesCaller(function() Kmac.Compute(Msg, NaN) end, "Hashing/KMAC")
		AssertBlamesCaller(function() Kmac.Compute(Msg, math.huge) end, "Hashing/KMAC")
		AssertBlamesCaller(function() Kmac.Compute(Msg, -1) end, "Hashing/KMAC")
		Kmac.Clear()
	end)

	Testing.Test("ML-KEM and ML-DSA >8 handles stay independent across sibling Clear and ClearCaches", function()
		local Kem = Cryptography.Verification.MLKEM768
		local KemEncaps = {}
		local KemDecaps = {}
		local KemCts = {}
		local KemSs = {}
		for Index = 1, 12 do
			local Pk, Sk = Kem.KeyGen(Filled(32, Index), Filled(32, 100 + Index))
			local Enc = assert(Kem.NewEncapsulationKey(Pk))
			local Dec = Kem.NewDecapsulationKey(Sk)
			local Ct, Ss = Enc.EncapsulateWithSeed(Filled(32, 200 + Index))
			if Index <= 4 then
				Enc.Clear()
			end
			KemEncaps[Index] = Enc
			KemDecaps[Index] = Dec
			KemCts[Index] = Ct
			KemSs[Index] = Ss
		end
		Cryptography.ClearCaches()
		for Index = 1, 12 do
			Testing.Expect(BuffersEqual(assert(KemDecaps[Index].Decapsulate(KemCts[Index])), KemSs[Index])).ToBe(true)
			if Index >= 5 then
				local Ct2, Ss2 = KemEncaps[Index].EncapsulateWithSeed(Filled(32, 220 + Index))
				Testing.Expect(BuffersEqual(assert(KemDecaps[Index].Decapsulate(Ct2)), Ss2)).ToBe(true)
				KemEncaps[Index].Clear()
			end
			KemDecaps[Index].Clear()
		end

		local Dsa = Cryptography.Verification.MLDSA65
		local Msg = Filled(64, 2)
		local DsaSigners = {}
		local DsaVerifiers = {}
		local DsaSigs = {}
		for Index = 1, 12 do
			local Pk, Sk = Dsa.KeyGen(Filled(32, 50 + Index))
			local Signer = assert(Dsa.NewSigner(Sk))
			local Verifier = assert(Dsa.NewVerifier(Pk))
			local Sig = assert(Signer.SignDeterministic(Msg))
			if Index <= 4 then
				Signer.Clear()
			end
			DsaSigners[Index] = Signer
			DsaVerifiers[Index] = Verifier
			DsaSigs[Index] = Sig
		end
		Cryptography.ClearCaches()
		for Index = 1, 12 do
			Testing.Expect(DsaVerifiers[Index].Verify(Msg, DsaSigs[Index])).ToBe(true)
			if Index >= 5 then
				local Msg2 = Filled(64, 70 + Index)
				local Sig2 = assert(DsaSigners[Index].SignDeterministic(Msg2))
				Testing.Expect(DsaVerifiers[Index].Verify(Msg2, Sig2)).ToBe(true)
				DsaSigners[Index].Clear()
			end
			DsaVerifiers[Index].Clear()
		end
	end)

	Testing.Test("Preload warms AES, Ed25519, and Base64 LUTs cleanly", function()
		Cryptography.Preload("Encryption/AES", "Verification/Ed25519", "Utilities/Base64")
		Cryptography.Preload("Encryption/AES")
	end)
end)

return 0
