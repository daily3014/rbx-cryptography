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
		Mac = Hashing.SHA2.SHA256.HMAC,
		Keyed = Hashing.SHA2.SHA256.KeyedHMAC,
	},
	{
		Name = "HMAC-SHA512",
		Vectors = require("../tadashi/hmac_sha512_test") :: any,
		Mac = Hashing.SHA2.SHA512.HMAC,
		Keyed = Hashing.SHA2.SHA512.KeyedHMAC,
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
	{ Mac = Hashing.MD5.HMAC, Keyed = Hashing.MD5.KeyedHMAC, Name = "HMAC-MD5", Key = string.rep("0b", 16), Data = "Hi There", Tag = "9294727a3638bb1c13f48ef8158bfc9d" },
	{ Mac = Hashing.MD5.HMAC, Keyed = Hashing.MD5.KeyedHMAC, Name = "HMAC-MD5", Key = "4a656665", Data = "what do ya want for nothing?", Tag = "750c783e6ab0b503eaa86e310a5db738" },
	{ Mac = Hashing.MD5.HMAC, Keyed = Hashing.MD5.KeyedHMAC, Name = "HMAC-MD5", Key = string.rep("aa", 80), Data = "Test Using Larger Than Block-Size Key - Hash Key First", Tag = "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd" },
	{ Mac = Hashing.SHA1.HMAC, Keyed = Hashing.SHA1.KeyedHMAC, Name = "HMAC-SHA1", Key = string.rep("0b", 20), Data = "Hi There", Tag = "b617318655057264e28bc0b6fb378c8ef146be00" },
	{ Mac = Hashing.SHA1.HMAC, Keyed = Hashing.SHA1.KeyedHMAC, Name = "HMAC-SHA1", Key = "4a656665", Data = "what do ya want for nothing?", Tag = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79" },
	{ Mac = Hashing.SHA1.HMAC, Keyed = Hashing.SHA1.KeyedHMAC, Name = "HMAC-SHA1", Key = string.rep("aa", 80), Data = "Test Using Larger Than Block-Size Key - Hash Key First", Tag = "aa4ae5e15272d00e95705637ce8a3b55ed402112" },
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

local function PatternBytes(Length: number): buffer
	local Out = buffer.create(Length)
	for Index = 0, Length - 1 do
		buffer.writeu8(Out, Index, (Index * 17 + 3) % 256)
	end
	return Out
end

local SHA3_HMAC_CASES: { { Name: string, Mac: Mac, Keyed: KeyedMac, Key: buffer, Data: buffer, Tag: string } } = {
	{ Name = "HMAC-SHA3-224 short", Mac = Hashing.SHA3.SHA3_224.HMAC, Keyed = Hashing.SHA3.SHA3_224.KeyedHMAC, Key = FromHex("0102030405060708090a0b0c0d0e0f1011121314"), Data = buffer.fromstring("Hi There"), Tag = "04a30eb3f1f7bb14f60b82c74eaa587bac621baf11ff3327f0ecd187" },
	{ Name = "HMAC-SHA3-224 empty", Mac = Hashing.SHA3.SHA3_224.HMAC, Keyed = Hashing.SHA3.SHA3_224.KeyedHMAC, Key = FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), Data = buffer.create(0), Tag = "2e37c6fd64fd8a04653d260323bc726482d8cb6b4d9e59e02bd58cd9" },
	{ Name = "HMAC-SHA3-224 rate-1", Mac = Hashing.SHA3.SHA3_224.HMAC, Keyed = Hashing.SHA3.SHA3_224.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(143), Tag = "9305b3ca26d8d5283e459ad84799aa39492bc54a8d95c55f694d70be" },
	{ Name = "HMAC-SHA3-224 exact rate", Mac = Hashing.SHA3.SHA3_224.HMAC, Keyed = Hashing.SHA3.SHA3_224.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(144), Tag = "3fbb707a8cbcd3f4c7b233f071ef265a0f19ce82a331d357a2cf7e2e" },
	{ Name = "HMAC-SHA3-224 over-rate key", Mac = Hashing.SHA3.SHA3_224.HMAC, Keyed = Hashing.SHA3.SHA3_224.KeyedHMAC, Key = buffer.fromstring(string.rep("\xaa", 154)), Data = buffer.fromstring("Test Using Larger Than Block-Size Key"), Tag = "5592a771c0c145af0ee436ece9a3b336abaa5842e84322590ba6dd39" },
	{ Name = "HMAC-SHA3-256 short", Mac = Hashing.SHA3.SHA3_256.HMAC, Keyed = Hashing.SHA3.SHA3_256.KeyedHMAC, Key = FromHex("0102030405060708090a0b0c0d0e0f1011121314"), Data = buffer.fromstring("Hi There"), Tag = "7932d91d1c851109fc582f05a42ddb2f8b5a32fd623d944836b165c320249449" },
	{ Name = "HMAC-SHA3-256 empty", Mac = Hashing.SHA3.SHA3_256.HMAC, Keyed = Hashing.SHA3.SHA3_256.KeyedHMAC, Key = FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), Data = buffer.create(0), Tag = "50ab1606034383fe4b3b4bc0a341a82e40ac85e455cdfeed4cac902a7b8ccfc1" },
	{ Name = "HMAC-SHA3-256 rate-1", Mac = Hashing.SHA3.SHA3_256.HMAC, Keyed = Hashing.SHA3.SHA3_256.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(135), Tag = "913a150f0a0cabeed7c027c4a07b13141f0c9edab43a0bdba56d12f815b33bd2" },
	{ Name = "HMAC-SHA3-256 exact rate", Mac = Hashing.SHA3.SHA3_256.HMAC, Keyed = Hashing.SHA3.SHA3_256.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(136), Tag = "e0bca116a8bd6cb4c17c27a955b8273bd5e80b0a2a2b4125a7ac7df78285d00c" },
	{ Name = "HMAC-SHA3-256 over-rate key", Mac = Hashing.SHA3.SHA3_256.HMAC, Keyed = Hashing.SHA3.SHA3_256.KeyedHMAC, Key = buffer.fromstring(string.rep("\xaa", 146)), Data = buffer.fromstring("Test Using Larger Than Block-Size Key"), Tag = "085d9135a7bebdb06a49d59fc8ca5b24361b9247e056596b45c0b99b243b1815" },
	{ Name = "HMAC-SHA3-384 short", Mac = Hashing.SHA3.SHA3_384.HMAC, Keyed = Hashing.SHA3.SHA3_384.KeyedHMAC, Key = FromHex("0102030405060708090a0b0c0d0e0f1011121314"), Data = buffer.fromstring("Hi There"), Tag = "d60afdb3955a5870fa43b9976c3276dcb20407202b111ab324c43d36227c0d225db39a41f5e2671160df2c4f2a9e8655" },
	{ Name = "HMAC-SHA3-384 empty", Mac = Hashing.SHA3.SHA3_384.HMAC, Keyed = Hashing.SHA3.SHA3_384.KeyedHMAC, Key = FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), Data = buffer.create(0), Tag = "10665a70f23d126caa6cbbc64bf5448ccf09db83a0a5396c973c0cce17b8ebcb55bae393c262b69cb58758b2012a6a15" },
	{ Name = "HMAC-SHA3-384 rate-1", Mac = Hashing.SHA3.SHA3_384.HMAC, Keyed = Hashing.SHA3.SHA3_384.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(103), Tag = "1caa82cf8e2a7de86d9fde454b5fd0fcc76b0a26f55735938cfcd4586e429c96192266df4f587dc7b59ff025cdc4ec8a" },
	{ Name = "HMAC-SHA3-384 exact rate", Mac = Hashing.SHA3.SHA3_384.HMAC, Keyed = Hashing.SHA3.SHA3_384.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(104), Tag = "54cab5772cd9d06d1017c234ca27bcfb5dec825104c5561354d12319f46daa4842c24872e3d45d4b8ec51046829f3d43" },
	{ Name = "HMAC-SHA3-384 over-rate key", Mac = Hashing.SHA3.SHA3_384.HMAC, Keyed = Hashing.SHA3.SHA3_384.KeyedHMAC, Key = buffer.fromstring(string.rep("\xaa", 114)), Data = buffer.fromstring("Test Using Larger Than Block-Size Key"), Tag = "feb5a583b9731f84b1aa552a2a68bc3faf82e122f291f32c889ac8b3fe58ef277b5423e25cd0978a256f6f589dc4076d" },
	{ Name = "HMAC-SHA3-512 short", Mac = Hashing.SHA3.SHA3_512.HMAC, Keyed = Hashing.SHA3.SHA3_512.KeyedHMAC, Key = FromHex("0102030405060708090a0b0c0d0e0f1011121314"), Data = buffer.fromstring("Hi There"), Tag = "b377c21e7bf55adf7119e87b8f1bd050ab2fc713b9409b2803903da2c9a032920118184814aa02466bc50b30ceca3d3d479b3d8c2c5e8bf75b98321b11b7cdf2" },
	{ Name = "HMAC-SHA3-512 empty", Mac = Hashing.SHA3.SHA3_512.HMAC, Keyed = Hashing.SHA3.SHA3_512.KeyedHMAC, Key = FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), Data = buffer.create(0), Tag = "1ffa8c8132bf8ef20396e3d0328d7874299b260bbbfc470f3d9bd29a76cc9d1e5fecd32d1da0fb2c260f2c207b6b4862535d9cfc9adb5daa6f31a22cef386d4f" },
	{ Name = "HMAC-SHA3-512 rate-1", Mac = Hashing.SHA3.SHA3_512.HMAC, Keyed = Hashing.SHA3.SHA3_512.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(71), Tag = "53849b38bc522e818c00c590142cecf1bc16975078c1c4c692fead0af81d60e2ef7590cb71a5324a2286156138d269f814025b48da080cee4dbc9393ac686ba6" },
	{ Name = "HMAC-SHA3-512 exact rate", Mac = Hashing.SHA3.SHA3_512.HMAC, Keyed = Hashing.SHA3.SHA3_512.KeyedHMAC, Key = buffer.fromstring("key"), Data = PatternBytes(72), Tag = "0f7803ae904ef0880bd27c69c88f90ef6100178ca9663ccd048e7da5537014604113b969dfe9fb7ce80974b3e5d3b42290686bcf7f1f8476aea0d839f4a92336" },
	{ Name = "HMAC-SHA3-512 over-rate key", Mac = Hashing.SHA3.SHA3_512.HMAC, Keyed = Hashing.SHA3.SHA3_512.KeyedHMAC, Key = buffer.fromstring(string.rep("\xaa", 82)), Data = buffer.fromstring("Test Using Larger Than Block-Size Key"), Tag = "1fd0f411510e29ea329011ce83600223fb3e4611f58ad3a330b6211301385daa9c9f37f3e8dd52ce26be0fb98af252ebe233c7541819994bf46a9d5b7f3d225b" },
}

Testing.Describe("HMAC and KeyedHMAC over SHA-3 family", function()
	for _, Case in SHA3_HMAC_CASES do
		Testing.Test(Case.Name, function()
			Testing.Expect(buffer.tostring(Case.Mac(Case.Data, Case.Key, true))).ToBe(Case.Tag)
			local Prepared = Case.Keyed(Case.Key)
			Testing.Expect(buffer.tostring(Prepared(Case.Data, true))).ToBe(Case.Tag)
			Testing.Expect(buffer.tostring(Prepared(Case.Data, true))).ToBe(Case.Tag)
		end)
	end
end)

Testing.Describe("Family HMAC argument checks", function()
	Testing.Test("a bad message or key errors", function()
		local Mac = Hashing.SHA2.SHA256.HMAC
		local Keyed = Hashing.SHA3.SHA3_256.KeyedHMAC
		Testing.Expect((pcall(Mac, nil :: any, buffer.create(1)))).ToBe(false)
		Testing.Expect((pcall(Mac, buffer.create(1), "key" :: any))).ToBe(false)
		Testing.Expect((pcall(Hashing.MD5.HMAC, buffer.create(1), 5 :: any))).ToBe(false)
		Testing.Expect((pcall(Keyed, nil :: any))).ToBe(false)
		Testing.Expect((pcall(Keyed(buffer.create(4)), 5 :: any))).ToBe(false)
	end)

	Testing.Test("the error names the caller", function()
		local Mac = Hashing.SHA2.SHA256.HMAC
		local TwoPass = Hashing.SHA1.HMAC
		local Keyed = Hashing.SHA2.SHA512.KeyedHMAC(buffer.create(4))
		local _, First = pcall(function() Mac(nil :: any, buffer.create(1)) end)
		local _, Second = pcall(function() TwoPass(nil :: any, buffer.create(1)) end)
		local _, Third = pcall(function() Keyed(nil :: any) end)
		Testing.Expect(string.find(tostring(First), "suites/HMAC.luau:", 1, true) ~= nil).ToBe(true)
		Testing.Expect(string.find(tostring(Second), "suites/HMAC.luau:", 1, true) ~= nil).ToBe(true)
		Testing.Expect(string.find(tostring(Third), "suites/HMAC.luau:", 1, true) ~= nil).ToBe(true)
	end)
end)

return 0
