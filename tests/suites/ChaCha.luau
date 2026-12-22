--[=[
	ChaCha20 & XChaCha20 Stream Cipher Tadashi Test Suite

	The AEAD constructions (ChaCha20-Poly1305 and XChaCha20-Poly1305) live in
	tests/AEAD.luau. This file covers the raw stream ciphers.

	Test Vector Sources:
		ChaCha20:  tests/tadashi/chacha20_test.luau
		XChaCha20: tests/tadashi/xchacha20_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local ChaCha = require("../../src/Encryption/AEAD/ChaCha")
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type ChaChaTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	key: string?,
	iv: string?,
	counter: number?,
	msg: string?,
	ct: string?,
	nonce: string?,
	subkey: string?,
	result: string,
}

type ChaChaGroup = {
	type: string,
	tests: { ChaChaTest },
}

type ChaChaData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { ChaChaGroup },
}

local CHACHA20_VECTORS = require("../tadashi/chacha20_test") :: any
local XCHACHA20_VECTORS = require("../tadashi/xchacha20_test") :: any

local function RunChaChaTests(Data: ChaChaData, IsXChaCha: boolean)
	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm} ({Group.type})`, function()
			for _, Test in ipairs(Group.tests) do
				local TestId = Test.tcId
				local Comment = Test.comment or ""

				local TestName = `Test_{TestId}`
				if Comment ~= "" then
					TestName = `Test_{TestId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local Key = FromHex(Test.key :: string)

					if Group.type == "HChaCha20" then
						local Nonce = FromHex(Test.nonce :: string)
						local Subkey = ChaCha.HChaCha20(Key, Nonce)
						Testing.Expect(ToHex(Subkey)).ToBe(Test.subkey :: string)
						return
					end

					local Iv = FromHex(Test.iv :: string)
					local Msg = FromHex(Test.msg :: string)
					local ExpectedCt = Test.ct :: string

					local Crypt = if IsXChaCha then ChaCha.XChaCha20 else ChaCha.ChaCha20
					local Success, Ct = pcall(Crypt, Msg, Key, Iv, Test.counter :: number)
					if not Success then
						Testing.Expect(Test.result).ToBe("acceptable")
						return
					end

					Testing.Expect(ToHex(Ct)).ToBe(ExpectedCt)
				end)
			end
		end)
	end
end

Testing.Describe("ChaCha20 Tadashi Tests", function()
	local Data = CHACHA20_VECTORS
	RunChaChaTests(Data, false)
end)

Testing.Describe("XChaCha20 Tadashi Tests", function()
	local Data = XCHACHA20_VECTORS
	RunChaChaTests(Data, true)
end)

return 0
