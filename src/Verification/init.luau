--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Verification", {
	Ed25519 = function()
		return require("@self/EdDSA")
	end,
	X25519 = function()
		return require("@self/EdDSA/X25519")
	end,
	MLKEM512 = function()
		return require("@self/MlKEM").MLKEM512
	end,
	MLKEM768 = function()
		return require("@self/MlKEM").MLKEM768
	end,
	MLKEM1024 = function()
		return require("@self/MlKEM").MLKEM1024
	end,
	MLDSA44 = function()
		return require("@self/MlDSA").MLDSA44
	end,
	MLDSA65 = function()
		return require("@self/MlDSA").MLDSA65
	end,
	MLDSA87 = function()
		return require("@self/MlDSA").MLDSA87
	end,
})

return Algorithms
