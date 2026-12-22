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

						local DerivedSig = EDDSA.Sign(Msg, Sk, Pk)
						Testing.Expect(BuffersEqual(DerivedSig, Sig)).ToBe(true)
					end

					local Ok, Verified = pcall(EDDSA.Verify, Msg, Pk, Sig)
					Testing.Expect(Ok and Verified == true).ToBe(Test.result == "valid")
				end)
			end
		end)
	end

	Testing.Test("Cached PK 6x4 comb promotion verifies valid and rejects tampered signatures", function()
		local Sk = FromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
		local Pk = EDDSA.PublicKey(Sk)
		local Msg1 = buffer.fromstring("first message")
		local Msg2 = buffer.fromstring("second message after comb promotion")
		local Sig1 = EDDSA.Sign(Msg1, Sk, Pk)
		local Sig2 = EDDSA.Sign(Msg2, Sk, Pk)

		Testing.Expect(EDDSA.Verify(Msg1, Pk, Sig1)).ToBe(true)
		Testing.Expect(EDDSA.Verify(Msg2, Pk, Sig2)).ToBe(true)
		Testing.Expect(EDDSA.Verify(Msg1, Pk, Sig1)).ToBe(true)
		Testing.Expect(EDDSA.Verify(Msg1, Pk, Sig2)).ToBe(false)

		local Tampered = buffer.create(64)
		buffer.copy(Tampered, 0, Sig2, 0, 64)
		buffer.writeu8(Tampered, 40, bit32.bxor(buffer.readu8(Tampered, 40), 1))
		Testing.Expect(EDDSA.Verify(Msg2, Pk, Tampered)).ToBe(false)

		local FlippedSign = buffer.create(64)
		buffer.copy(FlippedSign, 0, Sig2, 0, 64)
		buffer.writeu8(FlippedSign, 31, bit32.bxor(buffer.readu8(FlippedSign, 31), 0x80))
		Testing.Expect(EDDSA.Verify(Msg2, Pk, FlippedSign)).ToBe(false)

		local NonCanonicalY = buffer.create(64)
		buffer.fill(NonCanonicalY, 0, 0xFF, 32)
		buffer.copy(NonCanonicalY, 32, Sig2, 32, 32)
		Testing.Expect(EDDSA.Verify(Msg2, Pk, NonCanonicalY)).ToBe(false)

		local NegativeZeroR = buffer.create(64)
		buffer.writeu8(NegativeZeroR, 0, 1)
		buffer.writeu8(NegativeZeroR, 31, 0x80)
		buffer.copy(NegativeZeroR, 32, Sig2, 32, 32)
		Testing.Expect(EDDSA.Verify(Msg2, Pk, NegativeZeroR)).ToBe(false)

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
		Testing.Expect(EDDSA.Verify(Msg2, Pk, CofactorSig)).ToBe(true)

		EDDSA.ClearCaches()
		Testing.Expect(EDDSA.Verify(Msg2, Pk, Sig2)).ToBe(true)
		Testing.Expect(EDDSA.Verify(Msg2, Pk, CofactorSig)).ToBe(true)
	end)
end)

return 0
