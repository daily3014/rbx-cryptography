--!strict
--!optimize 2
--!native
local Testing = require("../")
type TestVector = {
	Description: string,
	Expected: string,
	Algorithm: "Encode" | "Decode",
}

type TestVectors = { [string]: TestVector }

local Algorithm = require("../../src/Utilities/Base64")
local TestVectors: TestVectors = {
	["VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZy4="] = {
		Algorithm = "Decode",
		Description = "Pangramm Example [Decode]",
		Expected = "The quick brown fox jumps over the lazy dog.",
	},
	["0J/RgNC40LLQtdGCLCDQvNC40YAh"] = {
		Algorithm = "Decode",
		Description = "UTF-8 Example [Decode]",
		Expected = "Привет, мир!",
	},
	["YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ=="] = {
		Algorithm = "Decode",
		Description = "Block of Characters [Decode]",
		Expected = string.rep("a", 55),
	},
	["The quick brown fox jumps over the lazy dog."] = {
		Algorithm = "Encode",
		Description = "Pangramm Example [Encode]",
		Expected = "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZy4=",
	},
	["Привет, мир!"] = {
		Algorithm = "Encode",
		Description = "UTF-8 Example [Encode]",
		Expected = "0J/RgNC40LLQtdGCLCDQvNC40YAh",
	},
	[string.rep("a", 55)] = {
		Algorithm = "Encode",
		Description = "Block of Characters [Encode]",
		Expected = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ==",
	},
	["SGVsbG8gV29ybGQ="] = { Algorithm = "Decode", Description = "Hello World [Decode]", Expected = "Hello World" },
	["Hello World"] = { Algorithm = "Encode", Description = "Hello World [Encode]", Expected = "SGVsbG8gV29ybGQ=" },
}

Testing.Describe("Base64 Algorithm Tests", function()
	for TestString, Info in TestVectors do
		Testing.Test(Info.Description, function()
			local Result
			if Info.Algorithm == "Decode" then
				local Decoded = Algorithm.Decode(buffer.fromstring(TestString))
				assert(Decoded, "Base64.Decode gave nil for a valid vector")
				Result = buffer.tostring(Decoded)
			elseif Info.Algorithm == "Encode" then
				Result = buffer.tostring(Algorithm.Encode(buffer.fromstring(TestString)))
			end
			Testing.Expect(Result).ToBe(Info.Expected)
		end)
	end

	Testing.Test("Round-trip across short and large block boundaries", function()
		for _, Length in { 0, 1, 2, 3, 4, 15, 16, 48, 95, 96, 97, 127, 128, 129, 256, 1024 } do
			local Data = buffer.create(Length)
			for Index = 0, Length - 1 do
				buffer.writeu8(Data, Index, (Index * 53 + 17) % 256)
			end
			local Encoded = Algorithm.Encode(Data)
			local Decoded = Algorithm.Decode(Encoded)
			assert(Decoded, `Base64.Decode gave nil at length {Length}`)
			Testing.Expect(buffer.tostring(Decoded)).ToBe(buffer.tostring(Data))
		end
	end)

	Testing.Test("Rejects high-bit and invalid bytes on both short and large decode paths", function()
		for _, PrefixLen in { 8, 136 } do
			for _, BadQuad in { "\xff\x7fAA", "\x7f\xffAA", "AA\xff\x7f", "AA\x7f\xff", "A\x80AA", "AA!A" } do
				local Payload = string.rep("AAAA", PrefixLen // 4) .. BadQuad .. "AAAA"
				Testing.Expect(Algorithm.Decode(buffer.fromstring(Payload))).ToBeNil()
			end
		end
	end)
end)

return 0
