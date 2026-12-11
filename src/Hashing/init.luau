--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Hashing", {
	KMAC = function()
		return require("@self/KMAC")
	end,
	MD5 = function()
		return require("@self/MD5")
	end,
	SHA1 = function()
		return require("@self/SHA1")
	end,
	SHA2 = function()
		return require("@self/SHA2")
	end,
	SHA3 = function()
		return require("@self/SHA3")
	end,
	Blake2b = function()
		return require("@self/Blake2b")
	end,
	Blake3 = function()
		return require("@self/Blake3")
	end,
})

return Algorithms
