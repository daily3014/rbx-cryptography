--!strict

local Lazy = require("@self/Lazy")
local Caches = require("@self/Caches")

local Preload: (...string) -> ()

local Cryptography = Lazy.Group("Cryptography", {
	Hashing = function()
		return require("@self/Hashing")
	end,
	Utilities = function()
		return require("@self/Utilities")
	end,
	Encryption = function()
		return require("@self/Encryption")
	end,
	Verification = function()
		return require("@self/Verification")
	end,

	Preload = function()
		return Preload
	end,
	ClearCaches = function()
		return Caches.ClearAll
	end,
})

function Preload(...: string)
	if select("#", ...) == 0 then
		Lazy.LoadAll(Cryptography)
		return
	end

	for Index = 1, select("#", ...) do
		local Path = select(Index, ...)
		if type(Path) ~= "string" then
			error(`Preload paths must be strings like "Hashing/SHA3", got {typeof(Path)}`, 2)
		end

		local Current: any = Cryptography
		local Depth = 0

		for Part in string.gmatch(Path, "[^/]+") do
			if not Lazy.Has(Current, Part) then
				error(`Cannot preload "{Path}", {Part} does not exist`, 2)
			end

			Current = Current[Part]
			Depth += 1
		end

		if Depth == 0 then
			error(`Cannot preload "{Path}", path does not exist`, 2)
		end

		Lazy.LoadAll(Current)
	end
end

return Cryptography
