--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Verification", {
	Ed25519 = function()
		return require("@self/Ed25519")
	end,
	X25519 = function()
		return require("@self/X25519")
	end,
	MLKEM512 = function()
		return require("@self/MLKEM").MLKEM512
	end,
	MLKEM768 = function()
		return require("@self/MLKEM").MLKEM768
	end,
	MLKEM1024 = function()
		return require("@self/MLKEM").MLKEM1024
	end,
	MLDSA44 = function()
		return require("@self/MLDSA").MLDSA44
	end,
	MLDSA65 = function()
		return require("@self/MLDSA").MLDSA65
	end,
	MLDSA87 = function()
		return require("@self/MLDSA").MLDSA87
	end,
})

return Algorithms
