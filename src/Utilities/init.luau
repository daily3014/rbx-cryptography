--!strict

local Lazy = require("./Lazy")

export type Algorithms = {
	Conversions: typeof(require("@self/Conversions")),
	Base64: typeof(require("@self/Base64")),
	CSPRNG: typeof(require("@self/CSPRNG")),
	XOR: typeof(require("@self/XOR")),

	CtCompare: typeof(require("@self/Functions").CtCompare),
	CtCompareMask: typeof(require("@self/Functions").CtCompareMask),
	CtNonZeroMask: typeof(require("@self/Functions").CtNonZeroMask),
	CtIsAllZero: typeof(require("@self/Functions").CtIsAllZero),
	CtSwapBuffers: typeof(require("@self/Functions").CtSwapBuffers),
	CtCopyIf: typeof(require("@self/Functions").CtCopyIf),
	CtIsZeroMask: typeof(require("@self/Functions").CtIsZeroMask),
	CtEqMask: typeof(require("@self/Functions").CtEqMask),
	CtLtMask: typeof(require("@self/Functions").CtLtMask),
	CtSelect: typeof(require("@self/Functions").CtSelect),
	CtSwap: typeof(require("@self/Functions").CtSwap),
	CtSelectBuffer: typeof(require("@self/Functions").CtSelectBuffer),
	Concatenate: typeof(require("@self/Functions").Concatenate),
}

local Algorithms: Algorithms = Lazy.Group("Utilities", {
	Conversions = function() return require("@self/Conversions") end,
	Base64 = function() return require("@self/Base64") end,
	CSPRNG = function() return require("@self/CSPRNG") end,
	XOR = function() return require("@self/XOR") end,

	CtCompare = function() return require("@self/Functions").CtCompare end,
	CtCompareMask = function() return require("@self/Functions").CtCompareMask end,
	CtNonZeroMask = function() return require("@self/Functions").CtNonZeroMask end,
	CtIsAllZero = function() return require("@self/Functions").CtIsAllZero end,
	CtSwapBuffers = function() return require("@self/Functions").CtSwapBuffers end,
	CtCopyIf = function() return require("@self/Functions").CtCopyIf end,
	CtIsZeroMask = function() return require("@self/Functions").CtIsZeroMask end,
	CtEqMask = function() return require("@self/Functions").CtEqMask end,
	CtLtMask = function() return require("@self/Functions").CtLtMask end,
	CtSelect = function() return require("@self/Functions").CtSelect end,
	CtSwap = function() return require("@self/Functions").CtSwap end,
	CtSelectBuffer = function() return require("@self/Functions").CtSelectBuffer end,
	Concatenate = function() return require("@self/Functions").Concatenate end,
})

return Algorithms
