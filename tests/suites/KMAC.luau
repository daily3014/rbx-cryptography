--[=[
	KMAC Tadashi Test Suite

	Test Vector Sources:
		tests/tadashi/kmac128_test.luau
		tests/tadashi/kmac256_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local KMAC = require("../../src/Hashing/KMAC")
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type KmacTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	key: string,
	msg: string,
	custom: string?,
	outputLen: number,
	tag: string,
	result: string,
}

type KmacGroup = {
	type: string,
	rate: number,
	tests: { KmacTest },
}

type KmacData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { KmacGroup },
}

local KMAC_VARIANTS = {
	{
		Name = "KMAC128",
		Vectors = require("../tadashi/kmac128_test") :: any,
		NewFn = KMAC.NewKMAC128,
	},
	{
		Name = "KMAC256",
		Vectors = require("../tadashi/kmac256_test") :: any,
		NewFn = KMAC.NewKMAC256,
	},
}

local function RunKmacTests(Data: KmacData, NewFn: any)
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
					local Key = FromHex(Test.key)
					local Msg = FromHex(Test.msg)
					local Custom = if Test.custom ~= nil then FromHex(Test.custom) else nil
					local Mac = NewFn(Key, Custom)
					local Tag = Mac.Compute(Msg, Test.outputLen)
					Testing.Expect(ToHex(Tag)).ToBe(Test.tag)
					local Output = buffer.create(Test.outputLen)
					Mac.ComputeInto(Msg, Output)
					Testing.Expect(ToHex(Output)).ToBe(Test.tag)
					Mac.Clear()
				end)
			end
		end)
	end
end

for _, Variant in ipairs(KMAC_VARIANTS) do
	Testing.Describe(`{Variant.Name} Tadashi Tests`, function()
		RunKmacTests(Variant.Vectors, Variant.NewFn)
	end)
end

return 0
