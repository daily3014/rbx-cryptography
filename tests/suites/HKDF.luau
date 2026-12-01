--[=[
	HKDF Tadashi Test Suite

	Test Vector Sources:
		tests/tadashi/hkdf_sha256_test.luau
		tests/tadashi/hkdf_sha512_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local Hashing = require("../../src/Hashing")

type Derive = (IKM: buffer, Salt: buffer?, Info: buffer?, Length: number) -> buffer
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type HkdfTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	ikm: string,
	salt: string,
	info: string,
	outputLen: number,
	okm: string,
	result: string,
}

type HkdfGroup = {
	type: string,
	hashLen: number,
	blockSize: number,
	tests: { HkdfTest },
}

type HkdfData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { HkdfGroup },
}

local HKDF_VARIANTS = {
	{
		Name = "HKDF-SHA256",
		Vectors = require("../tadashi/hkdf_sha256_test") :: any,
		Derive = Hashing.SHA2.HKDF.SHA256,
	},
	{
		Name = "HKDF-SHA512",
		Vectors = require("../tadashi/hkdf_sha512_test") :: any,
		Derive = Hashing.SHA2.HKDF.SHA512,
	},
}

local function RunHkdfTests(Data: HkdfData, Derive: Derive)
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
					local Ikm = FromHex(Test.ikm)
					local SaltBuf = FromHex(Test.salt)
					local InfoBuf = FromHex(Test.info)
					local Salt: buffer? = if buffer.len(SaltBuf) > 0 then SaltBuf else nil
					local Info: buffer? = if buffer.len(InfoBuf) > 0 then InfoBuf else nil

					if Test.result == "invalid" then
						local Ok = pcall(Derive, Ikm, Salt, Info, Test.outputLen)
						Testing.Expect(Ok).ToBe(false)
					else
						local Okm = Derive(Ikm, Salt, Info, Test.outputLen)
						Testing.Expect(ToHex(Okm)).ToBe(Test.okm)
					end
				end)
			end
		end)
	end
end

for _, Variant in ipairs(HKDF_VARIANTS) do
	Testing.Describe(`{Variant.Name} Tadashi Tests`, function()
		RunHkdfTests(Variant.Vectors, Variant.Derive)
	end)
end


Testing.Describe("HKDF with no salt (RFC 5869 test case 3)", function()
	Testing.Test("nil and empty salt give the RFC output", function()
		local IKM = FromHex(string.rep("0b", 22))
		local Expected = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
		local Derive = Hashing.SHA2.HKDF.SHA256
		Testing.Expect(ToHex(Derive(IKM, nil, nil, 42))).ToBe(Expected)
		Testing.Expect(ToHex(Derive(IKM, buffer.create(0), buffer.create(0), 42))).ToBe(Expected)
		Testing.Expect(ToHex(Derive(IKM, buffer.create(32), nil, 42))).ToBe(Expected)
	end)
end)

Testing.Describe("Family HKDF argument checks", function()
	Testing.Test("bad arguments error", function()
		local Derive = Hashing.SHA2.HKDF.SHA256
		Testing.Expect((pcall(Derive, nil :: any, nil, nil, 32))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), "salt" :: any, nil, 32))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, 5 :: any, 32))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, -1))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 1.5))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 0 / 0))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, "32" :: any))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 255 * 32))).ToBe(true)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 255 * 32 + 1))).ToBe(false)
		Testing.Expect((pcall(Hashing.SHA3.HKDF.SHA3_512, buffer.create(4), nil, nil, 255 * 64 + 1))).ToBe(false)
	end)

	Testing.Test("the error names the caller", function()
		local Derive = Hashing.MD5.HKDF.MD5
		local _, Problem = pcall(function() Derive(buffer.create(4), nil, nil, -1) end)
		Testing.Expect(string.find(tostring(Problem), "suites/HKDF.luau:", 1, true) ~= nil).ToBe(true)
	end)
end)

return 0
