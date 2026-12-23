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

local MlDsa = require("../../src/Verification/MLDSA")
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
		Params = MlDsa.MLDSA44,
	},
	{
		Name = "ML-DSA-65",
		Vectors = require("../tadashi/mldsa_65_test") :: any,
		Params = MlDsa.MLDSA65,
	},
	{
		Name = "ML-DSA-87",
		Vectors = require("../tadashi/mldsa_87_test") :: any,
		Params = MlDsa.MLDSA87,
	},
}

local function Sha3_256Hex(Data: buffer): string
	return ToHex(SHA3.SHA3_256.Digest(Data))
end

local function SecretKeyFor(Group: MlDsaGroup, Test: MlDsaTest, Params: any): buffer
	if Group.privateKey then
		return FromHex(Group.privateKey)
	end

	local Seed = FromHex((Test.seed or Group.privateSeed) :: string)
	local _, Sk = Params.KeyGen(Seed)
	return Sk
end

local function Sign(Group: MlDsaGroup, Test: MlDsaTest, Params: any, Sig: buffer): buffer?
	local Sk = SecretKeyFor(Group, Test, Params)
	local Signer = Params.NewSigner(Sk)
	if not Signer then
		return nil
	end
	local Result: buffer?
	if Test.msg then
		local Msg = FromHex(Test.msg)
		local Ctx: buffer? = if Test.ctx ~= nil then FromHex(Test.ctx) else nil
		if Test.rnd then
			Result = Signer.SignWithRandom(Msg, FromHex(Test.rnd), Ctx, Sig)
		else
			Result = Signer.SignDeterministic(Msg, Ctx, Sig)
		end
	else
		local Rnd = FromHex(Test.rnd or DETERMINISTIC_RND)
		Result = Signer.SignPreHashed(FromHex(Test.mu :: string), Rnd, Sig)
	end
	Signer.Clear()
	return Result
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
						local Pk, Sk = Params.KeyGen(Seed)
						Testing.Expect(Sha3_256Hex(Pk)).ToBe(Test.pkSha3_256 :: string)
						Testing.Expect(Sha3_256Hex(Sk)).ToBe(Test.skSha3_256 :: string)
					elseif Group.type == "MlDsaSign" then
						local Sig = buffer.create(Params.SignatureSize)
						local SignOk, Result = pcall(Sign, Group, Test, Params, Sig)
						if Test.result == "invalid" then
							Testing.Expect(SignOk == false or Result == nil).ToBe(true)
						else
							Testing.Expect(SignOk and Result == Sig).ToBe(true)
							Testing.Expect(ToHex(Sig)).ToBe(Test.sig :: string)
						end
					elseif Group.type == "MlDsaVerify" then
						local Pk = FromHex((Test.pk or Group.publicKey) :: string)
						local Ctx: buffer? = if Test.ctx ~= nil and #Test.ctx > 0 then FromHex(Test.ctx) else nil
						local Msg = FromHex(Test.msg :: string)
						local Sig = FromHex(Test.sig :: string)
						local Verifier = Params.NewVerifier(Pk)
						local Verified = Verifier ~= nil and Verifier.Verify(Msg, Sig, Ctx)
						if Verifier then
							Verifier.Clear()
						end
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

Testing.Describe("ML-DSA Sign draws randomness and defaults Context and Output", function()
	for _, Variant in ipairs(MLDSA_VARIANTS) do
		Testing.Test(Variant.Name, function()
			local Scheme = Variant.Params
			local PublicKey, SecretKey = Scheme.GenerateKeys()
			local Message = buffer.fromstring("post-quantum signature")
			local Signer = assert(Scheme.NewSigner(SecretKey))
			local Verifier = assert(Scheme.NewVerifier(PublicKey))

			local First = Signer.Sign(Message)
			local Second = Signer.Sign(Message)
			Testing.Expect(First).ToBeDefined()
			Testing.Expect(Second).ToBeDefined()
			Testing.Expect(ToHex(First :: buffer)).Never.ToBe(ToHex(Second :: buffer))
			Testing.Expect(Verifier.Verify(Message, First :: buffer)).ToBe(true)
			Testing.Expect(Verifier.Verify(Message, Second :: buffer)).ToBe(true)

			local Det1 = Signer.SignDeterministic(Message)
			local Det2 = Signer.SignDeterministic(Message)
			Testing.Expect(Det1).ToBeDefined()
			Testing.Expect(ToHex(Det1 :: buffer)).ToBe(ToHex(Det2 :: buffer))
			Testing.Expect(Verifier.Verify(Message, Det1 :: buffer)).ToBe(true)

			local Context = buffer.fromstring("trade-v1")
			local WithCtx = Signer.Sign(Message, Context)
			Testing.Expect(WithCtx).ToBeDefined()
			Testing.Expect(Verifier.Verify(Message, WithCtx :: buffer, Context)).ToBe(true)
			Testing.Expect(Verifier.Verify(Message, WithCtx :: buffer)).ToBe(false)

			Signer.Clear()
			Verifier.Clear()
		end)
	end
end)

return 0
