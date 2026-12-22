--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Encryption", {
	ChaCha20Poly1305 = function()
		return require("@self/AEAD").ChaCha20Poly1305
	end,
	XChaCha20Poly1305 = function()
		return require("@self/AEAD").XChaCha20Poly1305
	end,
	AES = function()
		return require("@self/AES")
	end,
})

return Algorithms
