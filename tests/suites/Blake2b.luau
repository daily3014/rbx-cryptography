--[=[
	BLAKE2b Tadashi Test Suite

	Test Vector Source:
		tests/tadashi/blake2b_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local Blake2b = require("../../src/Hashing/Blake2b")
local Caches = require("../../src/Caches")
local FromHex = Testing.FromHex

type Blake2bTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	key: string,
	msg: string,
	outputLen: number,
	digest: string,
	result: string,
}

type Blake2bGroup = {
	type: string,
	tests: { Blake2bTest },
}

type Blake2bData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { Blake2bGroup },
}

local BLAKE2B_VECTORS = require("../tadashi/blake2b_test") :: any

Testing.Describe("BLAKE2b Tadashi Tests", function()
	local Data: Blake2bData = BLAKE2B_VECTORS

	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm}`, function()
			for _, Test in ipairs(Group.tests) do
				local Comment = Test.comment or ""
				local TestName = `Test_{Test.tcId}`
				if Comment ~= "" then
					TestName = `Test_{Test.tcId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					local KeyBytes = FromHex(Test.key)
					local Key: buffer? = if buffer.len(KeyBytes) > 0 then KeyBytes else nil
					local Digest = Blake2b.Digest(FromHex(Test.msg), Test.outputLen, Key, true)
					Testing.Expect(buffer.tostring(Digest)).ToBe(Test.digest)
				end)
			end
		end)
	end
end)

local function KeyedVectorsWithMessage(Data: Blake2bData): { Blake2bTest }
	local Vectors: { Blake2bTest } = {}
	for _, Group in Data.testGroups do
		for _, Test in Group.tests do
			if Test.key ~= "" and Test.msg ~= "" then
				table.insert(Vectors, Test)
			end
		end
	end
	return Vectors
end

local function RelatedKeys(Key: buffer): { buffer }
	local KeyLength = buffer.len(Key)
	local Keys: { buffer } = { Key }
	for Index = 0, KeyLength - 1 do
		local OneBitOff = buffer.create(KeyLength)
		buffer.copy(OneBitOff, 0, Key)
		buffer.writeu8(OneBitOff, Index, bit32.bxor(buffer.readu8(Key, Index), 1))
		table.insert(Keys, OneBitOff)
	end
	for _, Width in { 4, 8 } do
		for Start = 0, KeyLength - 1, Width do
			local PartZeroed = buffer.create(KeyLength)
			buffer.copy(PartZeroed, 0, Key)
			buffer.fill(PartZeroed, Start, 0, math.min(Width, KeyLength - Start))
			table.insert(Keys, PartZeroed)
		end
	end
	if KeyLength < 64 then
		local ZeroExtended = buffer.create(KeyLength + 1)
		buffer.copy(ZeroExtended, 0, Key)
		table.insert(Keys, ZeroExtended)
	end
	return Keys
end

Testing.Describe("BLAKE2b keyed state reuse", function()
	for _, Test in KeyedVectorsWithMessage(BLAKE2B_VECTORS) do
		local Key = FromHex(Test.key)
		local Message = FromHex(Test.msg)
		local OtherOutputLength = if Test.outputLen == 64 then 32 else 64

		local function ExpectVectorDigest()
			local Digest = Blake2b.Digest(Message, Test.outputLen, Key, true)
			Testing.Expect(buffer.tostring(Digest)).ToBe(Test.digest)
		end

		Testing.Test(`Test_{Test.tcId}_After_Same_Key`, function()
			Caches.ClearAll()
			Blake2b.Digest(buffer.fromstring("another message"), Test.outputLen, Key)
			ExpectVectorDigest()
			ExpectVectorDigest()
		end)

		Testing.Test(`Test_{Test.tcId}_After_Other_Output_Length`, function()
			Caches.ClearAll()
			Blake2b.Digest(Message, OtherOutputLength, Key)
			ExpectVectorDigest()
		end)

		Testing.Test(`Test_{Test.tcId}_After_Each_Related_Key`, function()
			for _, Related in RelatedKeys(Key) do
				Caches.ClearAll()
				Blake2b.Digest(Message, Test.outputLen, Related)
				ExpectVectorDigest()
			end
		end)

		Testing.Test(`Test_{Test.tcId}_Each_Related_Key_After_Vector_Key`, function()
			for _, Related in RelatedKeys(Key) do
				Caches.ClearAll()
				local Alone = buffer.tostring(Blake2b.Digest(Message, Test.outputLen, Related))
				Caches.ClearAll()
				Blake2b.Digest(Message, Test.outputLen, Key)
				Testing.Expect(buffer.tostring(Blake2b.Digest(Message, Test.outputLen, Related))).ToBe(Alone)
			end
		end)

		Testing.Test(`Test_{Test.tcId}_After_Cleared_Caches`, function()
			ExpectVectorDigest()
			Caches.ClearAll()
			ExpectVectorDigest()
		end)
	end
end)

return 0
