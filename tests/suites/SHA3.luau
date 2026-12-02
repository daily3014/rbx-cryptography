--[=[
	SHA-3 Family Tadashi Test Suite

	Covers SHA3-224, SHA3-256, SHA3-384, SHA3-512 and the SHAKE128 / SHAKE256
	extendable-output functions, all per FIPS 202.

	Test Vector Sources:
		tests/tadashi/sha3_224_test.luau
		tests/tadashi/sha3_256_test.luau
		tests/tadashi/sha3_384_test.luau
		tests/tadashi/sha3_512_test.luau
		tests/tadashi/shake128_test.luau
		tests/tadashi/shake256_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local SHA3 = require("../../src/Hashing/SHA3")
local FromHex = Testing.FromHex

type DigestTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	msg: string,
	outputLen: number?,
	digest: string,
	result: string,
}

type DigestGroup = {
	type: string,
	digestSize: number?,
	rate: number,
	tests: { DigestTest },
}

type DigestData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { DigestGroup },
}

local SHA3_VECTORS = {
	{
		Name = "SHA3-224",
		Vectors = require("../tadashi/sha3_224_test") :: any,
		Fn = SHA3.SHA3_224.Digest,
	},
	{
		Name = "SHA3-256",
		Vectors = require("../tadashi/sha3_256_test") :: any,
		Fn = SHA3.SHA3_256.Digest,
	},
	{
		Name = "SHA3-384",
		Vectors = require("../tadashi/sha3_384_test") :: any,
		Fn = SHA3.SHA3_384.Digest,
	},
	{
		Name = "SHA3-512",
		Vectors = require("../tadashi/sha3_512_test") :: any,
		Fn = SHA3.SHA3_512.Digest,
	},
}

local SHAKE_VECTORS = {
	{
		Name = "SHAKE128",
		Vectors = require("../tadashi/shake128_test") :: any,
		Fn = SHA3.SHAKE128.Digest,
	},
	{
		Name = "SHAKE256",
		Vectors = require("../tadashi/shake256_test") :: any,
		Fn = SHA3.SHAKE256.Digest,
	},
}

local function RunSha3Tests(Data: DigestData, HashFn: (buffer, boolean?) -> buffer)
	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm}`, function()
			for _, Test in ipairs(Group.tests) do
				local TestId = Test.tcId
				local Comment = Test.comment or ""

				local TestName = `Test_{TestId}`
				if Comment ~= "" then
					TestName = `Test_{TestId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local Msg = FromHex(Test.msg)
					local Digest = HashFn(Msg, true)
					Testing.Expect(buffer.tostring(Digest)).ToBe(Test.digest)
				end)
			end
		end)
	end
end

local function RunShakeTests(Data: DigestData, ShakeFn: (buffer, number, boolean?) -> buffer)
	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm}`, function()
			for _, Test in ipairs(Group.tests) do
				local TestId = Test.tcId
				local Comment = Test.comment or ""

				local TestName = `Test_{TestId}`
				if Comment ~= "" then
					TestName = `Test_{TestId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local Msg = FromHex(Test.msg)
					local Digest = ShakeFn(Msg, Test.outputLen :: number, true)
					Testing.Expect(buffer.tostring(Digest)).ToBe(Test.digest)
				end)
			end
		end)
	end
end

for _, Entry in ipairs(SHA3_VECTORS) do
	Testing.Describe(`{Entry.Name} Tadashi Tests`, function()
		RunSha3Tests(Entry.Vectors, Entry.Fn)
	end)
end

for _, Entry in ipairs(SHAKE_VECTORS) do
	Testing.Describe(`{Entry.Name} Tadashi Tests`, function()
		RunShakeTests(Entry.Vectors, Entry.Fn)
	end)
end

return 0
