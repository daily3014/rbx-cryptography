--[=[
	Cryptography library: SHA2 Family
--]=]

--!strict

local Lazy = require("../Lazy")

local Algorithms = Lazy.Group("SHA2", {
	SHA224 = function()
		return require("@self/SHA224")
	end,
	SHA256 = function()
		return require("@self/SHA256")
	end,
	SHA384 = function()
		return require("@self/SHA384")
	end,
	SHA512 = function()
		return require("@self/SHA512")
	end,
})

return Algorithms
