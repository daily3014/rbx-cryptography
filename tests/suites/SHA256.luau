--[=[
	SHA-256 Tadashi Test Suite

	Test Vector Source:
		tests/tadashi/sha256_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local SHA256 = require("../../src/Hashing/SHA2/SHA256").Digest
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type HashTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	msg: string?,
	msgPattern: { pattern: string, length: number }?,
	digest: string,
	result: string,
}

type HashGroup = {
	type: string,
	digestSize: number,
	blockSize: number,
	tests: { HashTest },
}

type HashData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { HashGroup },
}

local SHA256_VECTORS = require("../tadashi/sha256_test") :: any

Testing.Describe("SHA-256 Tadashi Tests", function()
	local Data: HashData = SHA256_VECTORS

	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm} ({Group.digestSize}-bit digest)`, function()
			for _, Test in ipairs(Group.tests) do
				local Comment = Test.comment or ""
				local TestName = `Test_{Test.tcId}`
				if Comment ~= "" then
					TestName = `Test_{Test.tcId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local Msg = if Test.msgPattern
						then Testing.ExpandPattern(Test.msgPattern.pattern, Test.msgPattern.length)
						else FromHex(Test.msg :: string)

					Testing.Expect(ToHex(SHA256(Msg))).ToBe(Test.digest)
				end)
			end
		end)
	end
end)

return 0
