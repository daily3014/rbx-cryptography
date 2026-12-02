--[=[
	ML-KEM Tadashi Test Suite

	Test Vector Sources:
		tests/tadashi/mlkem_512_test.luau
		tests/tadashi/mlkem_768_test.luau
		tests/tadashi/mlkem_1024_test.luau

	Groups are MlKemKeyGen, MlKemEncapsulate and MlKemDecapsulate. Tests store seeds, as D and Z
	or as one 64 byte seed (D then Z, the Wycheproof form), so runners regenerate the keys. KeyGen
	tests give SHA3-256 hashes of the keys or the full keys. An invalid result must fail, by error
	or by nil
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local MlKem = require("../../src/Verification/MlKEM")
local SHA3 = require("../../src/Hashing/SHA3")
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type MlKemTest = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	d: string?,
	z: string?,
	seed: string?,
	ek: string?,
	dk: string?,
	ekSha3_256: string?,
	dkSha3_256: string?,
	msg: string?,
	ekOverride: string?,
	dkOverride: string?,
	ct: string?,
	shared: string?,
	result: string?,
}

type MlKemGroup = {
	type: string,
	tests: { MlKemTest },
}

type MlKemData = {
	algorithm: string,
	numberOfTests: number,
	params: {
		k: number,
		eta1: number,
		eta2: number,
		du: number,
		dv: number,
	},
	testGroups: { MlKemGroup },
}

local MLKEM_VARIANTS = {
	{
		Name = "ML-KEM-512",
		Vectors = require("../tadashi/mlkem_512_test") :: any,
	},
	{
		Name = "ML-KEM-768",
		Vectors = require("../tadashi/mlkem_768_test") :: any,
	},
	{
		Name = "ML-KEM-1024",
		Vectors = require("../tadashi/mlkem_1024_test") :: any,
	},
}

local function Sha3_256Hex(Data: buffer): string
	return buffer.tostring(SHA3.SHA3_256.Digest(Data, true))
end

local function KeysFor(Test: MlKemTest, K: number, Eta1: number): (buffer, buffer)
	if not Test.seed then
		return MlKem.KeyGen(K, Eta1, FromHex(Test.d :: string), FromHex(Test.z :: string))
	end

	local Seed = FromHex(Test.seed)
	if buffer.len(Seed) ~= 64 then
		error(`seed must be 64 bytes, D then Z, got {buffer.len(Seed)}`)
	end

	local D = buffer.create(32)
	local Z = buffer.create(32)
	buffer.copy(D, 0, Seed, 0, 32)
	buffer.copy(Z, 0, Seed, 32, 32)
	return MlKem.KeyGen(K, Eta1, D, Z)
end

local function RunMlKemTests(Data: MlKemData)
	local K = Data.params.k
	local Eta1 = Data.params.eta1
	local Eta2 = Data.params.eta2
	local Du = Data.params.du
	local Dv = Data.params.dv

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
					if Group.type == "MlKemKeyGen" then
						local Ek, Dk = KeysFor(Test, K, Eta1)
						if Test.ek then
							Testing.Expect(ToHex(Ek)).ToBe(Test.ek)
							Testing.Expect(ToHex(Dk)).ToBe(Test.dk :: string)
						else
							Testing.Expect(Sha3_256Hex(Ek)).ToBe(Test.ekSha3_256 :: string)
							Testing.Expect(Sha3_256Hex(Dk)).ToBe(Test.dkSha3_256 :: string)
						end
					elseif Group.type == "MlKemEncapsulate" then
						local Ek: buffer
						if Test.ekOverride and #Test.ekOverride > 0 then
							Ek = FromHex(Test.ekOverride)
						else
							Ek = (KeysFor(Test, K, Eta1))
						end

						local Msg = FromHex(Test.msg :: string)

						if Test.result == "invalid" then
							local Ct, Shared = MlKem.Encapsulate_Internal(Msg, K, Eta1, Eta2, Du, Dv, Ek)
							Testing.Expect(Ct).ToBeNil()
							Testing.Expect(Shared).ToBeNil()
						else
							local Ct, Shared = MlKem.Encapsulate_Internal(Msg, K, Eta1, Eta2, Du, Dv, Ek)
							Testing.Expect(Ct).ToBeDefined()
							Testing.Expect(Shared).ToBeDefined()
							if Ct and Shared then
								Testing.Expect(ToHex(Ct)).ToBe(Test.ct :: string)
								Testing.Expect(ToHex(Shared)).ToBe(Test.shared :: string)
							end
						end
					elseif Group.type == "MlKemDecapsulate" then
						local Dk: buffer? = nil
						if Test.dkOverride and #Test.dkOverride > 0 then
							Dk = FromHex(Test.dkOverride)
						else
							local KeysMade, Ek, DkFresh = pcall(KeysFor, Test, K, Eta1)
							if KeysMade then
								if Test.ek then
									Testing.Expect(ToHex(Ek)).ToBe(Test.ek)
								end
								Dk = DkFresh
							end
						end

						local Shared: buffer? = nil
						if Dk then
							local Ct = FromHex(Test.ct :: string)
							local Success, Result = pcall(MlKem.Decapsulate, Ct, K, Eta1, Eta2, Du, Dv, Dk)
							if Success then
								Shared = Result
							end
						end

						if not Shared then
							Testing.Expect(Test.result == "acceptable" or Test.result == "invalid").ToBe(true)
							return
						end

						Testing.Expect(Test.result).Never.ToBe("invalid")
						Testing.Expect(ToHex(Shared)).ToBe(Test.shared :: string)
					end
				end)
			end
		end)
	end
end

for _, Variant in ipairs(MLKEM_VARIANTS) do
	Testing.Describe(`{Variant.Name} Tadashi Tests`, function()
		RunMlKemTests(Variant.Vectors)
	end)
end

local SCHEMES: { [string]: typeof(MlKem.ML_KEM_512) } = {
	ML_KEM_512 = MlKem.ML_KEM_512,
	ML_KEM_768 = MlKem.ML_KEM_768,
	ML_KEM_1024 = MlKem.ML_KEM_1024,
}

Testing.Describe("ML-KEM Encapsulate draws its own randomness", function()
	for Name, Scheme in SCHEMES do
		Testing.Test(Name, function()
			local PublicKey, SecretKey = Scheme.GenerateKeys()
			local FirstCiphertext, FirstShared = Scheme.Encapsulate(PublicKey)
			local SecondCiphertext, SecondShared = Scheme.Encapsulate(PublicKey)

			Testing.Expect(ToHex(FirstCiphertext :: buffer)).Never.ToBe(ToHex(SecondCiphertext :: buffer))
			Testing.Expect(ToHex(FirstShared :: buffer)).Never.ToBe(ToHex(SecondShared :: buffer))
			Testing.Expect(ToHex(Scheme.Decapsulate(FirstCiphertext :: buffer, SecretKey) :: buffer)).ToBe(ToHex(FirstShared :: buffer))
			Testing.Expect(ToHex(Scheme.Decapsulate(SecondCiphertext :: buffer, SecretKey) :: buffer)).ToBe(ToHex(SecondShared :: buffer))
		end)
	end
end)

return 0
