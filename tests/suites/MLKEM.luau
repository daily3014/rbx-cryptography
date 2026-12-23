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

local MlKem = require("../../src/Verification/MLKEM")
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

type MlKemScheme = typeof(MlKem.MLKEM512)

local MLKEM_VARIANTS: { { Name: string, Vectors: any, Scheme: MlKemScheme } } = {
	{
		Name = "ML-KEM-512",
		Vectors = require("../tadashi/mlkem_512_test") :: any,
		Scheme = MlKem.MLKEM512,
	},
	{
		Name = "ML-KEM-768",
		Vectors = require("../tadashi/mlkem_768_test") :: any,
		Scheme = MlKem.MLKEM768,
	},
	{
		Name = "ML-KEM-1024",
		Vectors = require("../tadashi/mlkem_1024_test") :: any,
		Scheme = MlKem.MLKEM1024,
	},
}

local function Sha3_256Hex(Data: buffer): string
	return ToHex(SHA3.SHA3_256.Digest(Data))
end

local function KeysFor(Test: MlKemTest, Scheme: MlKemScheme): (buffer, buffer)
	if not Test.seed then
		return Scheme.KeyGen(FromHex(Test.d :: string), FromHex(Test.z :: string))
	end

	local Seed = FromHex(Test.seed)
	if buffer.len(Seed) ~= 64 then
		error(`seed must be 64 bytes, D then Z, got {buffer.len(Seed)}`)
	end

	local D = buffer.create(32)
	local Z = buffer.create(32)
	buffer.copy(D, 0, Seed, 0, 32)
	buffer.copy(Z, 0, Seed, 32, 32)
	return Scheme.KeyGen(D, Z)
end

local function RunMlKemTests(Data: MlKemData, Scheme: MlKemScheme)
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
						local Ek, Dk = KeysFor(Test, Scheme)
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
							Ek = (KeysFor(Test, Scheme))
						end

						local Msg = FromHex(Test.msg :: string)

						if Test.result == "invalid" then
							local Encap = Scheme.NewEncapsulationKey(Ek)
							Testing.Expect(Encap).ToBeNil()
						else
							local Encap = Scheme.NewEncapsulationKey(Ek)
							Testing.Expect(Encap).ToBeDefined()
							if Encap then
								local Ct, Shared = Encap.EncapsulateWithSeed(Msg)
								Testing.Expect(ToHex(Ct)).ToBe(Test.ct :: string)
								Testing.Expect(ToHex(Shared)).ToBe(Test.shared :: string)
								Encap.Clear()
							end
						end
					elseif Group.type == "MlKemDecapsulate" then
						local Dk: buffer? = nil
						if Test.dkOverride and #Test.dkOverride > 0 then
							Dk = FromHex(Test.dkOverride)
						else
							local KeysMade, Ek, DkFresh = pcall(KeysFor, Test, Scheme)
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
							local Success, Result = pcall(function()
								local Decap = Scheme.NewDecapsulationKey(Dk :: buffer)
								local Out = Decap.Decapsulate(Ct)
								Decap.Clear()
								return Out
							end)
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
		RunMlKemTests(Variant.Vectors, Variant.Scheme)
	end)
end

local SCHEMES: { [string]: MlKemScheme } = {
	MLKEM512 = MlKem.MLKEM512,
	MLKEM768 = MlKem.MLKEM768,
	MLKEM1024 = MlKem.MLKEM1024,
}

Testing.Describe("ML-KEM Encapsulate draws its own randomness", function()
	for Name, Scheme in SCHEMES do
		Testing.Test(Name, function()
			local PublicKey, SecretKey = Scheme.GenerateKeys()
			local Encap = assert(Scheme.NewEncapsulationKey(PublicKey))
			local Decap = Scheme.NewDecapsulationKey(SecretKey)
			local FirstCiphertext, FirstShared = Encap.Encapsulate()
			local SecondCiphertext, SecondShared = Encap.Encapsulate()

			Testing.Expect(ToHex(FirstCiphertext)).Never.ToBe(ToHex(SecondCiphertext))
			Testing.Expect(ToHex(FirstShared)).Never.ToBe(ToHex(SecondShared))
			Testing.Expect(ToHex(Decap.Decapsulate(FirstCiphertext) :: buffer)).ToBe(ToHex(FirstShared))
			Testing.Expect(ToHex(Decap.Decapsulate(SecondCiphertext) :: buffer)).ToBe(ToHex(SecondShared))
			Encap.Clear()
			Decap.Clear()
		end)
	end
end)

return 0
