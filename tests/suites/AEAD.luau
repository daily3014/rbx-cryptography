--[=[
	ChaCha20-Poly1305 & XChaCha20-Poly1305 Tadashi Test Suite

	Test Vector Sources:
		ChaCha20:  tests/tadashi/chacha20_poly1305_test.luau
		XChaCha20: tests/tadashi/xchacha20_poly1305_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local AEAD = require("../../src/Encryption/AEAD")
local FromHex = Testing.FromHex
local BuffersEqual = Testing.BuffersEqual

type AeadTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	key: string,
	iv: string,
	aad: string?,
	msg: string,
	ct: string,
	tag: string,
	result: string,
}

type AeadGroup = {
	type: string,
	keySize: number,
	ivSize: number,
	tagSize: number,
	source: { name: string, version: string }?,
	tests: { AeadTest },
}

type AeadData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { AeadGroup },
}

local CHACHA20_VECTORS = require("../tadashi/chacha20_poly1305_test") :: any
local XCHACHA20_VECTORS = require("../tadashi/xchacha20_poly1305_test") :: any

local function RunAeadTests(Data: AeadData, IsXChaCha: boolean)
	for GroupIndex, Group in ipairs(Data.testGroups) do
		local IvSize = Group.ivSize
		local KeySize = Group.keySize
		local TagSize = Group.tagSize

		local SourceName = if Group.source then Group.source.name else "tadashi"

		Testing.Describe(
			`Group_{GroupIndex}: {KeySize}bit_Key_{IvSize}bit_IV_{TagSize}bit_Tag (Source: {SourceName})`,
			function()
				for _, Test in ipairs(Group.tests) do
					local TestId = Test.tcId
					local Comment = Test.comment or ""
					local ExpectedResult = Test.result

					local TestName = `Test_{TestId}`
					if Comment ~= "" then
						TestName = `Test_{TestId}_{Comment:sub(1, 25):gsub(" ", "_")}`
					end

					Testing.Test(TestName, function()
						local Key = FromHex(Test.key)
						local Iv = FromHex(Test.iv)
						local Aad = FromHex(Test.aad or "")
						local Msg = FromHex(Test.msg)
						local ExpectedCt = FromHex(Test.ct)
						local ExpectedTag = FromHex(Test.tag)

						if ExpectedResult == "valid" then
							local Ct, Tag
							if IsXChaCha then
								Ct, Tag = AEAD.Encrypt(Msg, Key, Iv, Aad, true)
							else
								Ct, Tag = AEAD.Encrypt(Msg, Key, Iv, Aad)
							end

							Testing.Expect(BuffersEqual(Ct, ExpectedCt)).ToBe(true)
							Testing.Expect(BuffersEqual(Tag, ExpectedTag)).ToBe(true)

							local Plaintext
							if IsXChaCha then
								Plaintext = AEAD.Decrypt(Ct, Key, Iv, Tag, Aad, true)
							else
								Plaintext = AEAD.Decrypt(Ct, Key, Iv, Tag, Aad)
							end

							Testing.Expect(Plaintext).ToBeDefined()
							if Plaintext then
								Testing.Expect(BuffersEqual(Plaintext, Msg)).ToBe(true)
							end
						elseif ExpectedResult == "invalid" then
							local Ok, Plaintext
							if IsXChaCha then
								Ok, Plaintext = pcall(AEAD.Decrypt, ExpectedCt, Key, Iv, ExpectedTag, Aad, true)
							else
								Ok, Plaintext = pcall(AEAD.Decrypt, ExpectedCt, Key, Iv, ExpectedTag, Aad, nil, nil)
							end

							Testing.Expect(Ok == false or Plaintext == nil).ToBe(true)
						end
					end)
				end
			end
		)
	end
end

Testing.Describe("ChaCha20-Poly1305 Tadashi Tests", function()
	local Data = CHACHA20_VECTORS
	RunAeadTests(Data, false)
end)

Testing.Describe("XChaCha20-Poly1305 Tadashi Tests", function()
	local Data = XCHACHA20_VECTORS
	RunAeadTests(Data, true)
end)

return 0
