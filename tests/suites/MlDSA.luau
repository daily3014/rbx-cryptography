--[=[
	ML-DSA Tadashi Test Suite

	Test Vector Sources:
		tests/tadashi/mldsa_44_test.luau
		tests/tadashi/mldsa_65_test.luau
		tests/tadashi/mldsa_87_test.luau

	Groups are MlDsaKeyGen, MlDsaSign and MlDsaVerify.
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local MlDsa = require("../../src/Verification/MlDSA")
local SHA3 = require("../../src/Hashing/SHA3")
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type MlDsaTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	seed: string?,
	pkSha3_256: string?,
	skSha3_256: string?,
	rnd: string?,
	ctx: string?,
	msg: string?,
	mu: string?,
	pk: string?,
	sig: string?,
	result: string?,
}

type MlDsaGroup = {
	type: string,
	publicKey: string?,
	privateKey: string?,
	privateSeed: string?,
	tests: { MlDsaTest },
}

local DETERMINISTIC_RND = string.rep("00", 32)

type MlDsaData = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { MlDsaGroup },
}

local MLDSA_VARIANTS = {
	{
		Name = "ML-DSA-44",
		Vectors = require("../tadashi/mldsa_44_test") :: any,
		Params = MlDsa.ML_DSA_44,
	},
	{
		Name = "ML-DSA-65",
		Vectors = require("../tadashi/mldsa_65_test") :: any,
		Params = MlDsa.ML_DSA_65,
	},
	{
		Name = "ML-DSA-87",
		Vectors = require("../tadashi/mldsa_87_test") :: any,
		Params = MlDsa.ML_DSA_87,
	},
}

local function Sha3_256Hex(Data: buffer): string
	return buffer.tostring(SHA3.SHA3_256.Digest(Data, true))
end

local function SecretKeyFor(Group: MlDsaGroup, Test: MlDsaTest, Params: any): buffer
	if Group.privateKey then
		return FromHex(Group.privateKey)
	end

	local Seed = FromHex((Test.seed or Group.privateSeed) :: string)
	local Pk = buffer.create(Params.PubKeyByteLen)
	local Sk = buffer.create(Params.SecKeyByteLen)
	Params.KeyGen(Seed, Pk, Sk)
	return Sk
end

local function Sign(Group: MlDsaGroup, Test: MlDsaTest, Params: any, Sig: buffer): boolean
	local Sk = SecretKeyFor(Group, Test, Params)
	local Rnd = FromHex(Test.rnd or DETERMINISTIC_RND)
	if Test.msg then
		return Params.Sign(FromHex(Test.msg), Rnd, Sk, FromHex(Test.ctx or ""), Sig)
	end
	return Params.SignMu(FromHex(Test.mu :: string), Rnd, Sk, Sig)
end

local function RunMlDsaTests(Data: MlDsaData, Params: any)
	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm} ({Group.type})`, function()
			for _, Test in ipairs(Group.tests) do
				local TestId = Test.tcId
				local Comment = Test.comment or ""

				local TestName = `Test_{TestId}`
				if Comment ~= "" then
					TestName = `Test_{TestId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					if Group.type == "MlDsaKeyGen" then
						local Seed = FromHex(Test.seed :: string)
						local Pk = buffer.create(Params.PubKeyByteLen)
						local Sk = buffer.create(Params.SecKeyByteLen)
						Params.KeyGen(Seed, Pk, Sk)
						Testing.Expect(Sha3_256Hex(Pk)).ToBe(Test.pkSha3_256 :: string)
						Testing.Expect(Sha3_256Hex(Sk)).ToBe(Test.skSha3_256 :: string)
					elseif Group.type == "MlDsaSign" then
						local Sig = buffer.create(Params.SigByteLen)
						local SignOk, Ok = pcall(Sign, Group, Test, Params, Sig)
						if Test.result == "invalid" then
							Testing.Expect(SignOk == false or Ok == false).ToBe(true)
						else
							Testing.Expect(SignOk and Ok == true).ToBe(true)
							Testing.Expect(ToHex(Sig)).ToBe(Test.sig :: string)
						end
					elseif Group.type == "MlDsaVerify" then
						local Pk = FromHex((Test.pk or Group.publicKey) :: string)
						local Ctx = FromHex(Test.ctx or "")
						local Msg = FromHex(Test.msg :: string)
						local Sig = FromHex(Test.sig :: string)
						local Verified = Params.Verify(Msg, Pk, Ctx, Sig)
						Testing.Expect(Verified).ToBe(Test.result == "valid")
					end
				end)
			end
		end)
	end
end

for _, Variant in ipairs(MLDSA_VARIANTS) do
	Testing.Describe(`{Variant.Name} Tadashi Tests`, function()
		RunMlDsaTests(Variant.Vectors, Variant.Params)
	end)
end

return 0
