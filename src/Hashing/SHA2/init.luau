--[[
	Cryptography library: SHA2 Family
--]]

--!strict

local Lazy = require("../Lazy")
local Caches = require("../Caches")

local Algorithms = Lazy.Group("SHA2", {
	SHA224 = function() return require("@self/SHA224").SHA224 end,
	SHA256 = function() return require("@self/SHA256").SHA256 end,
	SHA384 = function() return require("@self/SHA384").SHA384 end,
	SHA512 = function() return require("@self/SHA512").SHA512 end,
	HMAC = function()
		return Lazy.Group("SHA2.HMAC", {
			SHA224 = function() return require("@self/SHA224").HMAC end,
			SHA256 = function() return require("@self/SHA256").HMAC end,
			SHA384 = function() return require("@self/SHA384").HMAC end,
			SHA512 = function() return require("@self/SHA512").HMAC end,
		})
	end,
	KeyedHMAC = function()
		return Lazy.Group("SHA2.KeyedHMAC", {
			SHA224 = function() return require("@self/SHA224").KeyedHMAC end,
			SHA256 = function() return require("@self/SHA256").KeyedHMAC end,
			SHA384 = function() return require("@self/SHA384").KeyedHMAC end,
			SHA512 = function() return require("@self/SHA512").KeyedHMAC end,
		})
	end,
	HKDF = function()
		return Lazy.Group("SHA2.HKDF", {
			SHA224 = function() return require("@self/SHA224").HKDF end,
			SHA256 = function() return require("@self/SHA256").HKDF end,
			SHA384 = function() return require("@self/SHA384").HKDF end,
			SHA512 = function() return require("@self/SHA512").HKDF end,
		})
	end,
	ClearCaches = function()
		return function(): ()
			Caches.Clear("SHA256")
			Caches.Clear("SHA512")
		end
	end,
})

return Algorithms
