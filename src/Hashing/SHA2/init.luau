--[=[
	Cryptography library: SHA2 Family
--]=]

--!strict

local Lazy = require("../Lazy")
local Caches = require("../Caches")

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
	ClearCaches = function()
		return function(): ()
			Caches.Clear("SHA256")
			Caches.Clear("SHA512")
		end
	end,
})

return Algorithms
