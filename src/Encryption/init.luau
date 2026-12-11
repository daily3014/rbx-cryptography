--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Encryption", {
	AEAD = function()
		return require("@self/AEAD")
	end,
	AES = function()
		return require("@self/AES")
	end,
})

return Algorithms
