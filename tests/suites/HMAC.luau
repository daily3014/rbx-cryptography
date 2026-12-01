--[=[
	HMAC Tadashi Test Suite

	Test Vector Sources:
		tests/tadashi/hmac_sha256_test.luau
		tests/tadashi/hmac_sha512_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local HMAC = require("../../src/Hashing/HMAC")
local SHA2 = require("../../src/Hashing/SHA2")
local FromHex = Testing.FromHex

type HmacTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	key: string,
	msg: string,
	tag: string,
	result: string,
}

type HmacGroup = {
	type: string,
	tagSize: number,
	blockSize: number,
	tests: { HmacTest },
}

type HmacData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { HmacGroup },
}

local HMAC_VARIANTS = {
	{
		Name = "HMAC-SHA256",
		Vectors = require("../tadashi/hmac_sha256_test") :: any,
		HashFn = SHA2.SHA256,
		BlockSize = 64,
	},
	{
		Name = "HMAC-SHA512",
		Vectors = require("../tadashi/hmac_sha512_test") :: any,
		HashFn = SHA2.SHA512,
		BlockSize = 128,
	},
}

local function RunHmacTests(Data: HmacData, HashFn: any, BlockSize: number)
	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm} ({Group.tagSize}-bit tag)`, function()
			for _, Test in ipairs(Group.tests) do
				local TestId = Test.tcId
				local Comment = Test.comment or ""

				local TestName = `Test_{TestId}`
				if Comment ~= "" then
					TestName = `Test_{TestId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local Key = FromHex(Test.key)
					local Msg = FromHex(Test.msg)
					local Tag = HMAC(Msg, Key, HashFn, BlockSize, true)
					Testing.Expect(buffer.tostring(Tag)).ToBe(Test.tag)
				end)
			end
		end)
	end
end

for _, Variant in ipairs(HMAC_VARIANTS) do
	Testing.Describe(`{Variant.Name} Tadashi Tests`, function()
		RunHmacTests(Variant.Vectors, Variant.HashFn, Variant.BlockSize)
	end)
end

return 0
