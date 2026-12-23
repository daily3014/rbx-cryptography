--[=[
	Ed25519 Tadashi Test Suite

	Test Vector Source:
		tests/tadashi/ed25519_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local EDDSA = require("../../src/Verification/Ed25519")
local FromHex = Testing.FromHex
local BuffersEqual = Testing.BuffersEqual

type Ed25519Test = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	sk: string,
	pk: string,
	msg: string,
	sig: string,
	result: string,
}

type Ed25519Group = {
	type: string,
	keySize: number?,
	tests: { Ed25519Test },
}

type Ed25519Data = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { Ed25519Group },
}

local ED25519_VECTORS = require("../tadashi/ed25519_test") :: any

Testing.Describe("Ed25519 Tadashi Tests", function()
	local Data: Ed25519Data = ED25519_VECTORS

	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm}`, function()
			for _, Test in ipairs(Group.tests) do
				local Comment = Test.comment or ""
				local TestName = `Test_{Test.tcId}`
				if Comment ~= "" then
					TestName = `Test_{Test.tcId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local Pk = FromHex(Test.pk)
					local Msg = FromHex(Test.msg)
					local Sig = FromHex(Test.sig)

					if Test.sk and #Test.sk > 0 and Test.result == "valid" then
						local Sk = FromHex(Test.sk)
						local DerivedPk = EDDSA.PublicKey(Sk)
						Testing.Expect(BuffersEqual(DerivedPk, Pk)).ToBe(true)

						local Signer = EDDSA.NewSigner(Sk, Pk)
						local DerivedSig = Signer.Sign(Msg)
						Testing.Expect(BuffersEqual(DerivedSig, Sig)).ToBe(true)
						Signer.Clear()
					end

					local Verifier = EDDSA.NewVerifier(Pk)
					local Verified = Verifier ~= nil and Verifier.Verify(Msg, Sig)
					if Verifier then
						Verifier.Clear()
					end
					Testing.Expect(Verified).ToBe(Test.result == "valid")
				end)
			end
		end)
	end

	Testing.Test("Prepared verifier 6x4 comb promotion verifies valid and rejects tampered signatures", function()
		local Sk = FromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
		local Pk = EDDSA.PublicKey(Sk)
		local Msg1 = buffer.fromstring("first message")
		local Msg2 = buffer.fromstring("second message after comb promotion")
		local Signer = EDDSA.NewSigner(Sk, Pk)
		local Sig1 = Signer.Sign(Msg1)
		local Sig2 = Signer.Sign(Msg2)
		Signer.Clear()

		local Verifier = assert(EDDSA.NewVerifier(Pk))
		Testing.Expect(Verifier.Verify(Msg1, Sig1)).ToBe(true)
		Testing.Expect(Verifier.Verify(Msg2, Sig2)).ToBe(true)
		Testing.Expect(Verifier.Verify(Msg1, Sig1)).ToBe(true)
		Testing.Expect(Verifier.Verify(Msg1, Sig2)).ToBe(false)

		local Tampered = buffer.create(64)
		buffer.copy(Tampered, 0, Sig2, 0, 64)
		buffer.writeu8(Tampered, 40, bit32.bxor(buffer.readu8(Tampered, 40), 1))
		Testing.Expect(Verifier.Verify(Msg2, Tampered)).ToBe(false)

		local FlippedSign = buffer.create(64)
		buffer.copy(FlippedSign, 0, Sig2, 0, 64)
		buffer.writeu8(FlippedSign, 31, bit32.bxor(buffer.readu8(FlippedSign, 31), 0x80))
		Testing.Expect(Verifier.Verify(Msg2, FlippedSign)).ToBe(false)

		local NonCanonicalY = buffer.create(64)
		buffer.fill(NonCanonicalY, 0, 0xFF, 32)
		buffer.copy(NonCanonicalY, 32, Sig2, 32, 32)
		Testing.Expect(Verifier.Verify(Msg2, NonCanonicalY)).ToBe(false)

		local NegativeZeroR = buffer.create(64)
		buffer.writeu8(NegativeZeroR, 0, 1)
		buffer.writeu8(NegativeZeroR, 31, 0x80)
		buffer.copy(NegativeZeroR, 32, Sig2, 32, 32)
		Testing.Expect(Verifier.Verify(Msg2, NegativeZeroR)).ToBe(false)

		-- Cofactor-only signature: R shifted by order-2 point (0, -1), valid only under 8*(sB - kA - R) == O.
		local SHA512 = require("../../src/Hashing/SHA2/SHA512")
		local FieldQuadratic = require("../../src/Verification/Ed25519/FieldQuadratic")
		local Edwards25519 = require("../../src/Verification/Ed25519/Edwards25519")
		local Scalar = buffer.create(32)
		buffer.copy(Scalar, 0, SHA512.Digest(Sk), 0, 32)
		buffer.writeu8(Scalar, 0, bit32.band(buffer.readu8(Scalar, 0), 0xF8))
		buffer.writeu8(Scalar, 31, bit32.bor(bit32.band(buffer.readu8(Scalar, 31), 0x7F), 0x40))

		local Nonce = buffer.create(96)
		local NonceBytes = buffer.create(32)
		local R = buffer.create(32)
		FieldQuadratic.DecodeWide(SHA512.Digest(buffer.fromstring("cofactor-nonce")), Nonce)
		FieldQuadratic.EncodeInto(Nonce, NonceBytes)
		Edwards25519.MulGBytesEncodeInto(NonceBytes, R)

		local RSign = bit32.rshift(buffer.readu8(R, 31), 7)
		buffer.writeu8(R, 31, bit32.band(buffer.readu8(R, 31), 0x7F))
		local Borrow = 0
		for Index = 0, 31 do
			local PByte = if Index == 0 then 0xED elseif Index == 31 then 0x7F else 0xFF
			local Diff = PByte - buffer.readu8(R, Index) - Borrow
			Borrow = if Diff < 0 then 1 else 0
			buffer.writeu8(R, Index, Diff + Borrow * 256)
		end
		buffer.writeu8(R, 31, bit32.bor(buffer.readu8(R, 31), bit32.lshift(1 - RSign, 7)))

		local HashInput = buffer.create(64 + buffer.len(Msg2))
		buffer.copy(HashInput, 0, R, 0, 32)
		buffer.copy(HashInput, 32, Pk, 0, 32)
		buffer.copy(HashInput, 64, Msg2, 0, buffer.len(Msg2))

		local Secret96 = buffer.create(96)
		local Challenge = buffer.create(96)
		local S = buffer.create(32)
		FieldQuadratic.Decode(Scalar, Secret96)
		FieldQuadratic.DecodeWide(SHA512.Digest(HashInput), Challenge)
		FieldQuadratic.Mul(Secret96, Challenge, Challenge)
		FieldQuadratic.Add(Nonce, Challenge, Challenge)
		FieldQuadratic.EncodeInto(Challenge, S)

		local CofactorSig = buffer.create(64)
		buffer.copy(CofactorSig, 0, R, 0, 32)
		buffer.copy(CofactorSig, 32, S, 0, 32)
		Testing.Expect(Verifier.Verify(Msg2, CofactorSig)).ToBe(true)

		local Caches = require("../../src/Caches")
		Caches.ClearAll()
		Testing.Expect(Verifier.Verify(Msg2, Sig2)).ToBe(true)
		Testing.Expect(Verifier.Verify(Msg2, CofactorSig)).ToBe(true)
		Verifier.Clear()
	end)

	Testing.Test("VerifyBatch verifies same-key and multi-key batches and isolates bad signatures via bisection", function()
		local Count = 40
		local Verifiers = {}
		local Messages = {}
		local Signatures = {}

		for Index = 1, Count do
			local Sk = buffer.create(32)
			buffer.fill(Sk, 0, Index * 11 + 3)
			local Pk = EDDSA.PublicKey(Sk)
			local Signer = EDDSA.NewSigner(Sk, Pk)
			local Msg = buffer.fromstring(`batch-msg-{Index}`)
			local Sig = Signer.Sign(Msg)
			Signer.Clear()

			Verifiers[Index] = assert(EDDSA.NewVerifier(Pk))
			Messages[Index] = Msg
			Signatures[Index] = Sig
		end

		local AllOk, Results = EDDSA.VerifyBatch(Verifiers, Messages, Signatures)
		Testing.Expect(AllOk).ToBe(true)
		for Index = 1, Count do
			Testing.Expect(Results[Index]).ToBe(true)
		end

		local LeftBadSigs = table.clone(Signatures)
		local LeftTampered = buffer.create(64)
		buffer.copy(LeftTampered, 0, Signatures[7], 0, 64)
		buffer.writeu8(LeftTampered, 32, bit32.bxor(buffer.readu8(LeftTampered, 32), 1))
		LeftBadSigs[7] = LeftTampered
		LeftBadSigs[35] = buffer.create(10)

		local LeftMixOk, LeftMixRes = EDDSA.VerifyBatch(Verifiers, Messages, LeftBadSigs)
		Testing.Expect(LeftMixOk).ToBe(false)
		for Index = 1, Count do
			Testing.Expect(LeftMixRes[Index]).ToBe(Index ~= 7 and Index ~= 35)
		end

		local RightBadSigs = table.clone(Signatures)
		local RightTampered = buffer.create(64)
		buffer.copy(RightTampered, 0, Signatures[33], 0, 64)
		buffer.writeu8(RightTampered, 32, bit32.bxor(buffer.readu8(RightTampered, 32), 1))
		RightBadSigs[33] = RightTampered

		local RightMixOk, RightMixRes = EDDSA.VerifyBatch(Verifiers, Messages, RightBadSigs)
		Testing.Expect(RightMixOk).ToBe(false)
		for Index = 1, Count do
			Testing.Expect(RightMixRes[Index]).ToBe(Index ~= 33)
		end

		-- Heavily poisoned batch (many tampered-S + S=0 valid-R forgeries across fresh verifiers)
		-- exercises bisection failure-budget bailout and MulG(0) edge case
		local FreshVerifiers = {}
		local PoisonedSigs = {}
		for Index = 1, Count do
			local Sk = buffer.create(32)
			buffer.fill(Sk, 0, Index * 7 + 5)
			local Pk = EDDSA.PublicKey(Sk)
			local Signer = EDDSA.NewSigner(Sk, Pk)
			local Sig = Signer.Sign(Messages[Index])
			Signer.Clear()
			FreshVerifiers[Index] = assert(EDDSA.NewVerifier(Pk))

			if Index % 2 == 1 then
				local Forged = buffer.create(64)
				buffer.copy(Forged, 0, Sig, 0, 32)
				-- S = 0 on odd indices 1, 5, 9... and tampered S on 3, 7, 11...
				if Index % 4 == 3 then
					buffer.copy(Forged, 32, Sig, 32, 32)
					buffer.writeu8(Forged, 32, bit32.bxor(buffer.readu8(Forged, 32), 1))
				end
				PoisonedSigs[Index] = Forged
			else
				PoisonedSigs[Index] = Sig
			end
		end
		local PoisonOk, PoisonRes = EDDSA.VerifyBatch(FreshVerifiers, Messages, PoisonedSigs)
		Testing.Expect(PoisonOk).ToBe(false)
		for Index = 1, Count do
			Testing.Expect(PoisonRes[Index]).ToBe(Index % 2 == 0)
		end
		for Index = 1, Count do
			FreshVerifiers[Index].Clear()
		end

		-- Same-key burst (fresh single verifier, uses Comb6x4 fast path after first valid sig)
		local SkSingle = buffer.create(32)
		buffer.fill(SkSingle, 0, 99)
		local PkSingle = EDDSA.PublicKey(SkSingle)
		local SingleSigner = EDDSA.NewSigner(SkSingle, PkSingle)
		local SingleMsgs = {}
		local SingleSigs = {}
		for Index = 1, 10 do
			local M = buffer.fromstring(`same-key-{Index}`)
			SingleMsgs[Index] = M
			SingleSigs[Index] = SingleSigner.Sign(M)
		end
		SingleSigner.Clear()
		local SingleVerifier = assert(EDDSA.NewVerifier(PkSingle))
		local SameOk, SameRes = EDDSA.VerifyBatch(SingleVerifier, SingleMsgs, SingleSigs)
		Testing.Expect(SameOk).ToBe(true)
		for Index = 1, 10 do
			Testing.Expect(SameRes[Index]).ToBe(true)
		end

		-- Same-key with 1 tampered sig
		local BadSingle = table.clone(SingleSigs)
		local T2 = buffer.create(64)
		buffer.copy(T2, 0, SingleSigs[4], 0, 64)
		buffer.writeu8(T2, 40, bit32.bxor(buffer.readu8(T2, 40), 1))
		BadSingle[4] = T2
		local SameBadOk, SameBadRes = EDDSA.VerifyBatch(SingleVerifier, SingleMsgs, BadSingle)
		Testing.Expect(SameBadOk).ToBe(false)
		for Index = 1, 10 do
			Testing.Expect(SameBadRes[Index]).ToBe(Index ~= 4)
		end

		-- Empty batch
		local EmptyOk, EmptyRes = EDDSA.VerifyBatch(SingleVerifier, {}, {})
		Testing.Expect(EmptyOk).ToBe(true)
		Testing.Expect(#EmptyRes).ToBe(0)

		SingleVerifier.Clear()
		for Index = 1, Count do
			Verifiers[Index].Clear()
		end
	end)
end)

return 0
