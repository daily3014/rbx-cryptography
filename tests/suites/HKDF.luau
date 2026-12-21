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
		Derive = Hashing.SHA2.SHA256.HKDF,
	},
	{
		Name = "HKDF-SHA512",
		Vectors = require("../tadashi/hkdf_sha512_test") :: any,
		Derive = Hashing.SHA2.SHA512.HKDF,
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
		local Derive = Hashing.SHA2.SHA256.HKDF
		Testing.Expect(ToHex(Derive(IKM, nil, nil, 42))).ToBe(Expected)
		Testing.Expect(ToHex(Derive(IKM, buffer.create(0), buffer.create(0), 42))).ToBe(Expected)
		Testing.Expect(ToHex(Derive(IKM, buffer.create(32), nil, 42))).ToBe(Expected)
	end)
end)

local SHA3_HKDF_CASES: { { Name: string, Derive: Derive, SaltedLen: number, SaltedOkm: string, UnsaltedLen: number, UnsaltedOkm: string } } = {
	{ Name = "HKDF-SHA3-224", Derive = Hashing.SHA3.SHA3_224.HKDF, SaltedLen = 45, SaltedOkm = "5058867fc7bdb118ce6a703add6edbf8e2ce21f5766cfc2e662e1a36ff6922fa96fc149517cf1e451fe6325794", UnsaltedLen = 28, UnsaltedOkm = "6b761c8491972d1a7f85178a5a833ceb90bf501e3ff0d9c94ac88488" },
	{ Name = "HKDF-SHA3-256", Derive = Hashing.SHA3.SHA3_256.HKDF, SaltedLen = 49, SaltedOkm = "0c5160501d65021deaf2c14f5abce04c5bd2635abceeba61c2edb6e8ed72674900557728f2c9f2c4c179d6076659d9e578", UnsaltedLen = 32, UnsaltedOkm = "bc1342cdd75c05e8b0c3ae609ce4410684d197232875073499b30cdfe2de2853" },
	{ Name = "HKDF-SHA3-384", Derive = Hashing.SHA3.SHA3_384.HKDF, SaltedLen = 65, SaltedOkm = "138d8521e5a346a9cb770f762b9c04d9ca317409fb6a3ef9cb905228385589ae883bbe8b07b009f0e08b5dfe5922f645757f5c7485723581b353f9cfabd6757d8c", UnsaltedLen = 48, UnsaltedOkm = "9d1cb657955fb4f2ddf1a416ba946427495d1fa052d279d02628faf40854707916e255415c91ebdc4a1b621fe69abf29" },
	{ Name = "HKDF-SHA3-512", Derive = Hashing.SHA3.SHA3_512.HKDF, SaltedLen = 81, SaltedOkm = "40e9f17e9bf2ef99425c2b23ccdf20a018ea5513f9ae68e1ea8c626deb57dfa4d56c27ccf2a2a24488a51e93231829f776f8b8830647d925b8eebe08d63fb711699b200c1ad5c7a40baeef2df7157f3c5e", UnsaltedLen = 64, UnsaltedOkm = "38bd71e45b397b775b563365a33258a6fd83abc1e86acf042f0723c2b68ebf073a75c34c69328835ee4c2036241b2db555b45cde51d722a865dec3bfb298412c" },
}

Testing.Describe("HKDF over SHA-3 family", function()
	local IKM = FromHex(string.rep("0b", 22))
	local Salt = FromHex("000102030405060708090a0b0c")
	local Info = FromHex("f0f1f2f3f4f5f6f7f8f9")
	for _, Case in SHA3_HKDF_CASES do
		Testing.Test(`{Case.Name} salted and unsalted`, function()
			Testing.Expect(ToHex(Case.Derive(IKM, Salt, Info, Case.SaltedLen))).ToBe(Case.SaltedOkm)
			Testing.Expect(ToHex(Case.Derive(IKM, nil, nil, Case.UnsaltedLen))).ToBe(Case.UnsaltedOkm)
			Testing.Expect(ToHex(Case.Derive(IKM, buffer.create(0), buffer.create(0), Case.UnsaltedLen))).ToBe(Case.UnsaltedOkm)
		end)
	end
end)

Testing.Describe("Family HKDF argument checks", function()
	Testing.Test("bad arguments error", function()
		local Derive = Hashing.SHA2.SHA256.HKDF
		Testing.Expect((pcall(Derive, nil :: any, nil, nil, 32))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), "salt" :: any, nil, 32))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, 5 :: any, 32))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, -1))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 1.5))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 0 / 0))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, "32" :: any))).ToBe(false)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 255 * 32))).ToBe(true)
		Testing.Expect((pcall(Derive, buffer.create(4), nil, nil, 255 * 32 + 1))).ToBe(false)
		Testing.Expect((pcall(Hashing.SHA3.SHA3_512.HKDF, buffer.create(4), nil, nil, 255 * 64 + 1))).ToBe(false)
	end)

	Testing.Test("the error names the caller", function()
		local Derive = Hashing.MD5.HKDF
		local _, Problem = pcall(function() Derive(buffer.create(4), nil, nil, -1) end)
		Testing.Expect(string.find(tostring(Problem), "suites/HKDF.luau:", 1, true) ~= nil).ToBe(true)
	end)
end)

return 0
