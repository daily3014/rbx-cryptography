--[=[
	Ed25519 Tadashi Test Suite

	Test Vector Source:
		tests/tadashi/ed25519_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local EDDSA = require("../../src/Verification/EdDSA")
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
	end)
end)

return 0
