--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Verification", {
	EdDSA = function()
		return require("@self/EdDSA")
	end,
	MlDSA = function()
		return require("@self/MlDSA")
	end,
	MlKEM = function()
		return require("@self/MlKEM")
	end,
})

return Algorithms
