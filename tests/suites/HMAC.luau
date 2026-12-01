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

local Hashing = require("../../src/Hashing")
local FromHex = Testing.FromHex

type Mac = (Message: buffer, Key: buffer, AsHex: boolean?) -> buffer
type KeyedMac = (Key: buffer) -> (Message: buffer, AsHex: boolean?) -> buffer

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
		Mac = Hashing.SHA2.HMAC.SHA256,
		Keyed = Hashing.SHA2.KeyedHMAC.SHA256,
	},
	{
		Name = "HMAC-SHA512",
		Vectors = require("../tadashi/hmac_sha512_test") :: any,
		Mac = Hashing.SHA2.HMAC.SHA512,
		Keyed = Hashing.SHA2.KeyedHMAC.SHA512,
	},
}

local function RunHmacTests(Data: HmacData, Mac: Mac, Keyed: KeyedMac)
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
					local Tag = Mac(Msg, Key, true)
					Testing.Expect(buffer.tostring(Tag)).ToBe(Test.tag)
					local KeyedTag = Keyed(Key)(Msg, true)
					Testing.Expect(buffer.tostring(KeyedTag)).ToBe(Test.tag)
				end)
			end
		end)
	end
end

for _, Variant in ipairs(HMAC_VARIANTS) do
	Testing.Describe(`{Variant.Name} Tadashi Tests`, function()
		RunHmacTests(Variant.Vectors, Variant.Mac, Variant.Keyed)
	end)
end


local RFC2202: { { Mac: Mac, Keyed: KeyedMac, Name: string, Key: string, Data: string, Tag: string } } = {
	{ Mac = Hashing.MD5.HMAC.MD5, Keyed = Hashing.MD5.KeyedHMAC.MD5, Name = "HMAC-MD5", Key = string.rep("0b", 16), Data = "Hi There", Tag = "9294727a3638bb1c13f48ef8158bfc9d" },
	{ Mac = Hashing.MD5.HMAC.MD5, Keyed = Hashing.MD5.KeyedHMAC.MD5, Name = "HMAC-MD5", Key = "4a656665", Data = "what do ya want for nothing?", Tag = "750c783e6ab0b503eaa86e310a5db738" },
	{ Mac = Hashing.MD5.HMAC.MD5, Keyed = Hashing.MD5.KeyedHMAC.MD5, Name = "HMAC-MD5", Key = string.rep("aa", 80), Data = "Test Using Larger Than Block-Size Key - Hash Key First", Tag = "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd" },
	{ Mac = Hashing.SHA1.HMAC.SHA1, Keyed = Hashing.SHA1.KeyedHMAC.SHA1, Name = "HMAC-SHA1", Key = string.rep("0b", 20), Data = "Hi There", Tag = "b617318655057264e28bc0b6fb378c8ef146be00" },
	{ Mac = Hashing.SHA1.HMAC.SHA1, Keyed = Hashing.SHA1.KeyedHMAC.SHA1, Name = "HMAC-SHA1", Key = "4a656665", Data = "what do ya want for nothing?", Tag = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79" },
	{ Mac = Hashing.SHA1.HMAC.SHA1, Keyed = Hashing.SHA1.KeyedHMAC.SHA1, Name = "HMAC-SHA1", Key = string.rep("aa", 80), Data = "Test Using Larger Than Block-Size Key - Hash Key First", Tag = "aa4ae5e15272d00e95705637ce8a3b55ed402112" },
}

Testing.Describe("HMAC over hashes with no state-level path (RFC 2202)", function()
	for Index, Case in RFC2202 do
		Testing.Test(`{Case.Name} case {Index}`, function()
			local Key = FromHex(Case.Key)
			local Data = buffer.fromstring(Case.Data)
			Testing.Expect(buffer.tostring(Case.Mac(Data, Key, true))).ToBe(Case.Tag)
			Testing.Expect(buffer.tostring(Case.Keyed(Key)(Data, true))).ToBe(Case.Tag)
		end)
	end
end)

Testing.Describe("Family HMAC argument checks", function()
	Testing.Test("a bad message or key errors", function()
		local Mac = Hashing.SHA2.HMAC.SHA256
		local Keyed = Hashing.SHA3.KeyedHMAC.SHA3_256
		Testing.Expect((pcall(Mac, nil :: any, buffer.create(1)))).ToBe(false)
		Testing.Expect((pcall(Mac, buffer.create(1), "key" :: any))).ToBe(false)
		Testing.Expect((pcall(Hashing.MD5.HMAC.MD5, buffer.create(1), 5 :: any))).ToBe(false)
		Testing.Expect((pcall(Keyed, nil :: any))).ToBe(false)
		Testing.Expect((pcall(Keyed(buffer.create(4)), 5 :: any))).ToBe(false)
	end)

	Testing.Test("the error names the caller", function()
		local Mac = Hashing.SHA2.HMAC.SHA256
		local TwoPass = Hashing.SHA1.HMAC.SHA1
		local Keyed = Hashing.SHA2.KeyedHMAC.SHA512(buffer.create(4))
		local _, First = pcall(function() Mac(nil :: any, buffer.create(1)) end)
		local _, Second = pcall(function() TwoPass(nil :: any, buffer.create(1)) end)
		local _, Third = pcall(function() Keyed(nil :: any) end)
		Testing.Expect(string.find(tostring(First), "suites/HMAC.luau:", 1, true) ~= nil).ToBe(true)
		Testing.Expect(string.find(tostring(Second), "suites/HMAC.luau:", 1, true) ~= nil).ToBe(true)
		Testing.Expect(string.find(tostring(Third), "suites/HMAC.luau:", 1, true) ~= nil).ToBe(true)
	end)
end)

return 0
