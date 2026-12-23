--[=[
	BLAKE3 Tadashi Test Suite

	Test Vector Source:
		tests/tadashi/blake3_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local Blake3 = require("../../src/Hashing/Blake3")
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type Blake3Test = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	key: string,
	context: string,
	msg: string?,
	msgPattern: { pattern: string, length: number }?,
	outputLen: number?,
	digest: string,
	result: string,
}

type Blake3Group = {
	type: string,
	tests: { Blake3Test },
}

type Blake3Data = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { Blake3Group },
}

local BLAKE3_VECTORS = require("../tadashi/blake3_test") :: any

local function VectorDigest(Test: Blake3Test): string
	local Msg = if Test.msgPattern
		then Testing.ExpandPattern(Test.msgPattern.pattern, Test.msgPattern.length)
		else FromHex(Test.msg :: string)

	if Test.context and #Test.context > 0 then
		local Deriver = Blake3.NewDeriver(FromHex(Test.context))
		local Out = ToHex(Deriver.Derive(Msg, Test.outputLen))
		Deriver.Clear()
		return Out
	elseif Test.key and #Test.key > 0 then
		local Keyed = Blake3.NewKeyed(FromHex(Test.key))
		local Out = ToHex(Keyed.Digest(Msg, Test.outputLen))
		Keyed.Clear()
		return Out
	end
	return ToHex(Blake3.Digest(Msg, Test.outputLen))
end

Testing.Describe("BLAKE3 Tadashi Tests", function()
	local Data: Blake3Data = BLAKE3_VECTORS

	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm}`, function()
			for _, Test in ipairs(Group.tests) do
				local Comment = Test.comment or ""
				local TestName = `Test_{Test.tcId}`
				if Comment ~= "" then
					TestName = `Test_{Test.tcId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					Testing.Expect(VectorDigest(Test)).ToBe(Test.digest)
				end)
			end
		end)
	end
end)

Testing.Describe("BLAKE3 after a call that fills the block scratch", function()
	local Data: Blake3Data = BLAKE3_VECTORS
	local Filler = buffer.create(63)
	buffer.fill(Filler, 0, 0xFF)

	for GroupIndex, Group in ipairs(Data.testGroups) do
		for _, Test in ipairs(Group.tests) do
			Testing.Test(`Group_{GroupIndex}_Test_{Test.tcId}`, function()
				Blake3.Digest(Filler)
				Testing.Expect(VectorDigest(Test)).ToBe(Test.digest)
			end)
		end
	end
end)

return 0
