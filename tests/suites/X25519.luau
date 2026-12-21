--[=[
	X25519 Tadashi Test Suite

	Test Vector Source:
		tests/tadashi/x25519_test.luau
--]=]

--!strict
--!optimize 2
--!native

local Testing = require("../")

local X25519 = require("../../src/Verification/EdDSA/X25519")
local FromHex = Testing.FromHex
local ToHex = Testing.ToHex

type X25519Test = {
	tcId: number,
	comment: string?,
	targets: { string }?,
	flags: { string }?,
	sk: string,
	pk: string,
	iterations: number?,
	shared: string,
	result: string,
}

type X25519Group = {
	type: string,
	keySize: number?,
	tests: { X25519Test },
}

type X25519Data = {
	algorithm: string,
	numberOfTests: number,
	testGroups: { X25519Group },
}

local ZERO_SHARED = string.rep("00", 32)
local X25519_VECTORS = require("../tadashi/x25519_test") :: any

Testing.Describe("X25519 Tadashi Tests", function()
	local Data: X25519Data = X25519_VECTORS

	for GroupIndex, Group in ipairs(Data.testGroups) do
		Testing.Describe(`Group_{GroupIndex}: {Data.algorithm}`, function()
			for _, Test in ipairs(Group.tests) do
				local Comment = Test.comment or ""
				local TestName = `Test_{Test.tcId}`
				if Comment ~= "" then
					TestName = `Test_{Test.tcId}_{Comment:sub(1, 25):gsub(" ", "_")}`
				end

				Testing.Test(TestName, function()
					if Test.shared == ZERO_SHARED then
						Testing.Expect(X25519.Exchange(FromHex(Test.sk), FromHex(Test.pk))).ToBeNil()
					elseif Test.iterations then
						local K = FromHex(Test.sk)
						local U = FromHex(Test.pk)
						for _ = 1, Test.iterations do
							local Out = X25519.Exchange(K, U)
							assert(Out, "X25519.Exchange gave nil inside the iterated vector")
							K, U = Out, K
						end
						Testing.Expect(ToHex(K)).ToBe(Test.shared)
					else
						local Shared = X25519.Exchange(FromHex(Test.sk), FromHex(Test.pk))
						assert(Shared, "X25519.Exchange gave nil for a valid vector")
						Testing.Expect(ToHex(Shared)).ToBe(Test.shared)
					end
				end)
			end
		end)
	end

	Testing.Test("Cached peer 6x4 comb matches ladder on repeated keys, twist points, and small-order points", function()
		local Sk1 = FromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
		local Sk2 = FromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
		local Peer = X25519.PublicKey(Sk2)

		local First = X25519.Exchange(Sk1, Peer)
		local Second = X25519.Exchange(Sk1, Peer)
		local Third = X25519.Exchange(Sk1, Peer)
		assert(First and Second and Third, "Expected valid shared secrets")
		Testing.Expect(ToHex(Second)).ToBe(ToHex(First))
		Testing.Expect(ToHex(Third)).ToBe(ToHex(First))

		local Twist = buffer.create(32)
		buffer.writeu8(Twist, 0, 2)
		local Twist1 = X25519.Exchange(Sk1, Twist)
		local Twist2 = X25519.Exchange(Sk1, Twist)
		assert(Twist1 and Twist2, "Expected twist fallback shared secrets")
		Testing.Expect(ToHex(Twist2)).ToBe(ToHex(Twist1))

		local Zero = buffer.create(32)
		Testing.Expect(X25519.Exchange(Sk1, Zero)).ToBeNil()
		Testing.Expect(X25519.Exchange(Sk1, Zero)).ToBeNil()
	end)
end)

return 0
