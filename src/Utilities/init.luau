--!strict

local Lazy = require("./Lazy")

local Algorithms = Lazy.Group("Utilities", {
	Conversions = function()
		return require("@self/Conversions")
	end,
	Base64 = function()
		return require("@self/Base64")
	end,
	CSPRNG = function()
		return require("@self/CSPRNG")
	end,
	XOR = function()
		return require("@self/XOR")
	end,

	CtCompare = function()
		return require("@self/Functions").CtCompare
	end,
	CtCompareMask = function()
		return require("@self/Functions").CtCompareMask
	end,
	CtNonZeroMask = function()
		return require("@self/Functions").CtNonZeroMask
	end,
	CtIsAllZero = function()
		return require("@self/Functions").CtIsAllZero
	end,
	CtSwapBuffers = function()
		return require("@self/Functions").CtSwapBuffers
	end,
	CtCopyIf = function()
		return require("@self/Functions").CtCopyIf
	end,
	CtIsZeroMask = function()
		return require("@self/Functions").CtIsZeroMask
	end,
	CtEqMask = function()
		return require("@self/Functions").CtEqMask
	end,
	CtLtMask = function()
		return require("@self/Functions").CtLtMask
	end,
	CtSelect = function()
		return require("@self/Functions").CtSelect
	end,
	CtSwap = function()
		return require("@self/Functions").CtSwap
	end,
	CtSelectBuffer = function()
		return require("@self/Functions").CtSelectBuffer
	end,
	Concatenate = function()
		return require("@self/Functions").Concatenate
	end,
})

return Algorithms
