--[=[
	Cryptography library: Cryptographically Secure RNG

	Usage:
		local RandomFloat = CSPRNG.Random()
		local RandomInt = CSPRNG.RandomInt(1, 100)
		local RandomNumber = CSPRNG.RandomNumber(0.5, 10.5)
		local RandomBytes = CSPRNG.RandomBytes(32)
		local RandomHex = CSPRNG.RandomHex(16)
		local FastString = CSPRNG.RandomString(16, false)
		local FastBuffer = CSPRNG.RandomString(32, true)

		CSPRNG.AddEntropy(SomeBuffer)
		CSPRNG.AddEntropy()

	Key generation just uses RandomBytes(32): X25519 clamps the scalar internally
	and Ed25519 hashes the seed, so neither wants pre-clamped bytes.

	AddEntropy folds the given bytes into the internal state and regenerates the
	keystream pool. The buffer may be any length, and passing nothing simply
	refreshes from the built-in sources. Entropy is only ever mixed in, never
	replaced, so injecting weak bytes can never lower the existing strength.
--]=]

--!strict
--!optimize 2

local Blake3 = require("../Hashing/Blake3")
local Blake3Internal = require("../Hashing/Blake3/Internal")
local Conversions = require("./Conversions")
local Caches = require("../Caches")
local ToHex = Conversions.ToHex

type RandomStringSig =
	& ((Length: number, AsBuffer: false?) -> string)
	& ((Length: number, AsBuffer: true) -> buffer)
	& ((Length: number, AsBuffer: boolean) -> string | buffer)

type CSPRNGModule = {
	AddEntropy: (Entropy: buffer?) -> (),

	Random: () -> number,
	RandomInt: (Min: number, Max: number?) -> number,
	RandomNumber: (Min: number, Max: number?) -> number,
	RandomBytes: (Count: number) -> buffer,
	RandomHex: (Length: number) -> string,
	RandomString: RandomStringSig,
	MakeRandomString: (CharacterSet: string | buffer) -> RandomStringSig,
}

local KEY_SIZE = 32
local MAX_UINT32 = 0xFFFFFFFF
local TWO_POW_32 = 4294967296.0
local INV_2_32 = 2 ^ -32
local MAX_SAFE_INTEGER = 2 ^ 53
local LEMIRE_MAX_RANGE = 2097152
local DEFAULT_BATCH4 = 87 ^ 4
local DEFAULT_BATCH4_THRESHOLD = TWO_POW_32 % DEFAULT_BATCH4

local POOL_BLOCKS = 64
local POOL_SIZE = POOL_BLOCKS * 64
local POS_OFFSET = POOL_SIZE
local FLOAT_POOL_BLOCKS = 256
local FLOAT_POOL_COUNT = FLOAT_POOL_BLOCKS * 8
local REKEY_BLOCKS = 1024 * POOL_BLOCKS
local GUID_COUNT = 3
local JITTER_SAMPLES = 512
local SOURCE_LIMIT = 1024

local CSPRNG = {} :: CSPRNGModule

local KeystreamInto = Blake3Internal.KeystreamInto
local KeystreamFloatsInto = Blake3Internal.KeystreamFloatsInto

local STREAM: buffer = buffer.create(POOL_SIZE + 4)
local FLOAT_POOL: { number } = table.create(FLOAT_POOL_COUNT, 0)
local FloatIndex = 0
local Key: buffer = buffer.create(KEY_SIZE)
local HasKey = false
local BlocksGenerated = 0

local function GatherEntropy(UserEntropy: buffer?): ()
	local Sources = buffer.create(SOURCE_LIMIT)
	local Offset = 0

	local function WriteToBuffer(Source: buffer): ()
		local Size: number = buffer.len(Source)
		if Offset + Size > SOURCE_LIMIT then
			error("Exceeded the size of Sources, this is a bug!", 2)
		end

		buffer.copy(Sources, Offset, Source, 0, Size)
		Offset += Size
	end

	local HttpService = if game then game:GetService("HttpService") else nil
	if HttpService then
		for _ = 1, GUID_COUNT do
			WriteToBuffer(buffer.fromstring(HttpService:GenerateGUID(false)))
		end
	else
		local ClockBuffer = buffer.create(16)
		buffer.writef64(ClockBuffer, 0, os.clock())
		buffer.writef64(ClockBuffer, 8, os.time())
		WriteToBuffer(ClockBuffer)

		local JitterSamples = buffer.create(JITTER_SAMPLES)
		local JitterMix = 0
		local LongestRun = 0
		local CurrentRun = 0
		local PreviousSample = -1
		for Index = 0, JITTER_SAMPLES - 1 do
			local StartTime = os.clock()
			local Scratch = buffer.create(64 + JitterMix % 4096)
			buffer.writeu32(Scratch, 0, Index)
			local Sample = math.floor((os.clock() - StartTime) * 1000000000) % 256

			JitterMix += Sample
			buffer.writeu8(JitterSamples, Index, Sample)

			CurrentRun = if Sample == PreviousSample then CurrentRun + 1 else 0
			PreviousSample = Sample
			if CurrentRun > LongestRun then
				LongestRun = CurrentRun
			end
		end

		if LongestRun > JITTER_SAMPLES // 8 then
			if warn then
				warn("CSPRNG: timing jitter appears degenerate (low-resolution clock); entropy may be weak")
			else
				print("CSPRNG: timing jitter appears degenerate (low-resolution clock); entropy may be weak")
			end
		end

		WriteToBuffer(JitterSamples)

		local Pointers = tostring(newproxy())
		if coroutine then
			Pointers ..= tostring(coroutine.running())
		end
		WriteToBuffer(buffer.fromstring(Pointers))
	end

	local PreviousLength = if HasKey then KEY_SIZE else 0
	local UserLength = if UserEntropy then buffer.len(UserEntropy) else 0
	local Material = buffer.create(PreviousLength + Offset + UserLength)

	if HasKey then
		buffer.copy(Material, 0, Key, 0, KEY_SIZE)
	end
	buffer.copy(Material, PreviousLength, Sources, 0, Offset)
	if UserEntropy then
		buffer.copy(Material, PreviousLength + Offset, UserEntropy, 0, UserLength)
	end

	local KeyMaterial = Blake3.Digest(Material, KEY_SIZE)
	buffer.copy(Key, 0, KeyMaterial, 0, KEY_SIZE)
	HasKey = true

	buffer.fill(KeyMaterial, 0, 0)
	buffer.fill(Material, 0, 0)
	buffer.fill(Sources, 0, 0)

	BlocksGenerated = 0
end

local function GenerateBlock(): ()
	if BlocksGenerated >= REKEY_BLOCKS then
		GatherEntropy()
	end

	KeystreamInto(Key, STREAM, POOL_BLOCKS)
	buffer.writeu32(STREAM, POS_OFFSET, 0)
	BlocksGenerated += POOL_BLOCKS
end

local function RefillFloats(): number
	if BlocksGenerated >= REKEY_BLOCKS then
		GatherEntropy()
	end

	KeystreamFloatsInto(Key, FLOAT_POOL, FLOAT_POOL_BLOCKS)
	BlocksGenerated += FLOAT_POOL_BLOCKS
	return FLOAT_POOL_COUNT
end

local function ArgumentError(Name: string, Value: any, Integer: boolean, Optional: boolean): string?
	if Value == nil then
		return if Optional then nil else `{Name} must be a number`
	end

	if type(Value) ~= "number" then
		return `{Name} must be a number, got {typeof(Value)}`
	end

	if not math.isfinite(Value) then
		local Type = if math.isnan(Value) then "NaN" else "inf"
		return `{Name} must be a finite number, got {Type}`
	end

	if Integer and Value % 1 ~= 0 then
		return `{Name} must be an integer, got {Value}`
	end

	return nil
end

local function RandomIntError(Min: any, Max: any): string
	if Max ~= nil then
		local Problem = ArgumentError("Min", Min, true, false) or ArgumentError("Max", Max, true, true)
		if Problem then
			return Problem
		end
		if Min < -MAX_SAFE_INTEGER or Min > MAX_SAFE_INTEGER or Max < -MAX_SAFE_INTEGER or Max > MAX_SAFE_INTEGER then
			return "Min and Max must be between -2^53 and 2^53"
		end
		if Max < Min then
			return `Max ({Max}) can't be less than Min ({Min})`
		end
		if Max == Min then
			return `Max ({Max}) can't be equal to Min ({Min})`
		end
		return "Invalid RandomInt arguments"
	end

	local Problem = ArgumentError("Min", Min, true, false)
	if Problem then
		return Problem
	end
	if Min < -MAX_SAFE_INTEGER or Min > MAX_SAFE_INTEGER then
		return "Min and Max must be between -2^53 and 2^53"
	end
	if Min < 1 then
		return `When passing one argument, Min must be at least 1, got {Min}`
	end
	return "Invalid RandomInt arguments"
end

local function RandomNumberError(Min: any, Max: any): string
	if Max ~= nil then
		local Problem = ArgumentError("Min", Min, false, false) or ArgumentError("Max", Max, false, true)
		if Problem then
			return Problem
		end
		if Max < Min then
			return `Max ({Max}) must be bigger than Min ({Min})`
		end
		if Max == Min then
			return `Max ({Max}) can't be equal to Min ({Min})`
		end
		return "Invalid RandomNumber arguments"
	end

	local Problem = ArgumentError("Min", Min, false, false)
	if Problem then
		return Problem
	end
	if Min <= 0 then
		return `When passing one argument, Min must be more than 0, got {Min}`
	end
	return "Invalid RandomNumber arguments"
end

local function RandomBytesError(Count: any): string
	local Problem = ArgumentError("Count", Count, true, false)
	if Problem then
		return Problem
	end
	if Count <= 0 then
		return `Count must be bigger than 0, got {Count}`
	end
	return `Count must be at most 2^53, got {Count}`
end

local function RandomStringError(Length: any, AsBuffer: any): string
	local Problem = ArgumentError("Length", Length, true, false)
	if Problem then
		return Problem
	end
	if Length <= 0 then
		return `Length must be bigger than 0, got {Length}`
	end
	if Length > MAX_SAFE_INTEGER then
		return `Length must be at most 2^53, got {Length}`
	end
	if AsBuffer ~= nil and type(AsBuffer) ~= "boolean" then
		return `AsBuffer must be a boolean or nil, got {typeof(AsBuffer)}`
	end
	return "Invalid RandomString arguments"
end

local function RandomHexError(Length: any): string
	local Problem = ArgumentError("Length", Length, true, false)
	if Problem then
		return Problem
	end
	if Length <= 0 then
		return `Length must be bigger than 0, got {Length}`
	end
	if Length > MAX_SAFE_INTEGER then
		return `Length must be at most 2^53, got {Length}`
	end
	return `Length must be even, got {Length}`
end

local function WideRangeError(Min: number, Max: number): string
	return `Max - Min must be less than 2^53, got Min {Min} and Max {Max}`
end

@native
local function GetBytes(Count: number): buffer
	local Result = buffer.create(Count)
	local ResultPosition = 0
	local Pos = buffer.readu32(STREAM, POS_OFFSET)

	while ResultPosition < Count do
		if Pos >= POOL_SIZE then
			GenerateBlock()
			Pos = 0
		end

		local BytesToCopy = math.min(Count - ResultPosition, POOL_SIZE - Pos)
		buffer.copy(Result, ResultPosition, STREAM, Pos, BytesToCopy)
		ResultPosition += BytesToCopy
		Pos += BytesToCopy
	end

	buffer.writeu32(STREAM, POS_OFFSET, Pos)
	return Result
end

@native
local function GetFloat(): number
	local Index = FloatIndex
	if Index == 0 then
		Index = RefillFloats()
	end
	FloatIndex = Index - 1
	return FLOAT_POOL[Index]
end

@native
local function GetLargeIntRange(Min: number, Range: number): number
	local Pos = buffer.readu32(STREAM, POS_OFFSET)
	if Pos > POOL_SIZE - 4 then
		GenerateBlock()
		Pos = 0
	end

	local Value = buffer.readu32(STREAM, Pos)
	Pos += 4

	if Range == TWO_POW_32 then
		buffer.writeu32(STREAM, POS_OFFSET, Pos)
		return Min + Value
	end

	if not bit32.btest(Range, Range - 1) then
		buffer.writeu32(STREAM, POS_OFFSET, Pos)
		return Min + bit32.band(Value, Range - 1)
	end

	local Limit = MAX_UINT32 - (MAX_UINT32 % Range)
	while Value >= Limit do
		if Pos > POOL_SIZE - 4 then
			GenerateBlock()
			Pos = 0
		end
		Value = buffer.readu32(STREAM, Pos)
		Pos += 4
	end

	buffer.writeu32(STREAM, POS_OFFSET, Pos)
	return Min + (Value % Range)
end

@native
local function GetWideIntRange(Min: number, Range: number): number
	local Pos = buffer.readu32(STREAM, POS_OFFSET)
	local Value: number
	local Remainder: number

	repeat
		if Pos > POOL_SIZE - 8 then
			GenerateBlock()
			Pos = 0
		end
		Value = bit32.rshift(buffer.readu32(STREAM, Pos), 11) * TWO_POW_32 + buffer.readu32(STREAM, Pos + 4)
		Remainder = Value % Range
		Pos += 8
	until Value - Remainder + (Range - 1) < MAX_SAFE_INTEGER

	buffer.writeu32(STREAM, POS_OFFSET, Pos)
	return Min + Remainder
end

local function RetryNumberRange(Min: number, Max: number, Range: number): number
	local Value: number

	if Range == math.huge then
		local HalfMin = Min * 0.5
		local HalfRange = Max * 0.5 - HalfMin
		repeat
			Value = (HalfMin + GetFloat() * HalfRange) * 2
		until Value < Max
	else
		repeat
			Value = Min + (GetFloat() * Range)
		until Value < Max
	end

	return Value
end

@native
local function GetRandomString(Length: number, CharacterSet: buffer?, AsBuffer: boolean?): string | buffer
	local Characters = buffer.create(Length)
	local Pos = buffer.readu32(STREAM, POS_OFFSET)

	if CharacterSet then
		local SetLen: number = buffer.len(CharacterSet)
		if SetLen == 1 then
			buffer.fill(Characters, 0, buffer.readu8(CharacterSet, 0), Length)
			return if AsBuffer then Characters else buffer.tostring(Characters)
		end

		if SetLen <= 65535 then
			local Start = 0
			if SetLen <= 128 and Length >= 4 then
				local BatchMod = SetLen * SetLen * SetLen * SetLen
				local BatchThreshold = TWO_POW_32 % BatchMod
				local MainEnd = Length - Length % 4
				for Index = 0, MainEnd - 4, 4 do
					local C1, C2, C3, C4
					repeat
						if Pos > POOL_SIZE - 4 then
							GenerateBlock()
							Pos = 0
						end
						local Word = buffer.readu32(STREAM, Pos)
						Pos += 4
						local P1 = Word * SetLen
						C1 = math.floor(P1 * INV_2_32)
						local P2 = (P1 - C1 * TWO_POW_32) * SetLen
						C2 = math.floor(P2 * INV_2_32)
						local P3 = (P2 - C2 * TWO_POW_32) * SetLen
						C3 = math.floor(P3 * INV_2_32)
						local P4 = (P3 - C3 * TWO_POW_32) * SetLen
						C4 = math.floor(P4 * INV_2_32)
					until P4 - C4 * TWO_POW_32 >= BatchThreshold
					-- stylua: ignore
					buffer.writeu32(Characters, Index, bit32.bor( buffer.readu8(CharacterSet, C1), bit32.lshift(buffer.readu8(CharacterSet, C2), 8), bit32.lshift(buffer.readu8(CharacterSet, C3), 16), bit32.lshift(buffer.readu8(CharacterSet, C4), 24))
					)
				end
				Start = MainEnd
			end

			if Start < Length then
				local Threshold = 65536 % SetLen
				for Index = Start, Length - 1 do
					local Prod
					repeat
						if Pos > POOL_SIZE - 2 then
							GenerateBlock()
							Pos = 0
						end
						Prod = buffer.readu16(STREAM, Pos) * SetLen
						Pos += 2
					until bit32.band(Prod, 0xFFFF) >= Threshold
					buffer.writeu8(Characters, Index, buffer.readu8(CharacterSet, bit32.rshift(Prod, 16)))
				end
			end
		else
			for Index = 0, Length - 1 do
				buffer.writeu32(STREAM, POS_OFFSET, Pos)
				local Pick = GetLargeIntRange(0, SetLen)
				Pos = buffer.readu32(STREAM, POS_OFFSET)
				buffer.writeu8(Characters, Index, buffer.readu8(CharacterSet, Pick))
			end
		end
	else
		local MainEnd = Length - Length % 4
		for Index = 0, MainEnd - 4, 4 do
			local C1, C2, C3, C4
			repeat
				if Pos > POOL_SIZE - 4 then
					GenerateBlock()
					Pos = 0
				end
				local Word = buffer.readu32(STREAM, Pos)
				Pos += 4
				local P1 = Word * 87
				C1 = math.floor(P1 * INV_2_32)
				local P2 = (P1 - C1 * TWO_POW_32) * 87
				C2 = math.floor(P2 * INV_2_32)
				local P3 = (P2 - C2 * TWO_POW_32) * 87
				C3 = math.floor(P3 * INV_2_32)
				local P4 = (P3 - C3 * TWO_POW_32) * 87
				C4 = math.floor(P4 * INV_2_32)
			until P4 - C4 * TWO_POW_32 >= DEFAULT_BATCH4_THRESHOLD
			-- stylua: ignore
			buffer.writeu32(Characters, Index, bit32.bor(36 + C1, bit32.lshift(36 + C2, 8), bit32.lshift(36 + C3, 16), bit32.lshift(36 + C4, 24)))
		end

		for Index = MainEnd, Length - 1 do
			local Prod
			repeat
				if Pos > POOL_SIZE - 2 then
					GenerateBlock()
					Pos = 0
				end
				Prod = buffer.readu16(STREAM, Pos) * 87
				Pos += 2
			until bit32.band(Prod, 0xFFFF) >= 25
			buffer.writeu8(Characters, Index, 36 + bit32.rshift(Prod, 16))
		end
	end

	buffer.writeu32(STREAM, POS_OFFSET, Pos)
	return if AsBuffer then Characters else buffer.tostring(Characters)
end

CSPRNG.Random = GetFloat

@native
function CSPRNG.RandomInt(Min: number, Max: number?): number
	local ActualMin: number
	local Range: number

	if Max ~= nil then
		-- stylua: ignore
		if not (type(Min) == "number" and type(Max) == "number" and Min >= -MAX_SAFE_INTEGER and Max <= MAX_SAFE_INTEGER and Max > Min and math.floor(Min) == Min and math.floor(Max) == Max) then
			error(RandomIntError(Min, Max), 2)
		end

		ActualMin = Min
		Range = Max - Min + 1
	else
		if not (type(Min) == "number" and Min >= 1 and Min <= MAX_SAFE_INTEGER and math.floor(Min) == Min) then
			error(RandomIntError(Min, nil), 2)
		end

		ActualMin = 1
		Range = Min
	end

	if Range > LEMIRE_MAX_RANGE then
		if Range > TWO_POW_32 then
			if Max and Max - Min >= MAX_SAFE_INTEGER then
				error(WideRangeError(Min, Max), 2)
			end
			return GetWideIntRange(ActualMin, Range)
		end
		return GetLargeIntRange(ActualMin, Range)
	end

	local Pos = buffer.readu32(STREAM, POS_OFFSET)
	if Pos > POOL_SIZE - 4 then
		GenerateBlock()
		Pos = 0
	end

	local Prod = buffer.readu32(STREAM, Pos) * Range
	Pos += 4
	local Result = math.floor(Prod * INV_2_32)
	local Low = Prod - Result * TWO_POW_32

	if Low < Range then
		local Threshold = TWO_POW_32 % Range
		while Low < Threshold do
			if Pos > POOL_SIZE - 4 then
				GenerateBlock()
				Pos = 0
			end
			Prod = buffer.readu32(STREAM, Pos) * Range
			Pos += 4
			Result = math.floor(Prod * INV_2_32)
			Low = Prod - Result * TWO_POW_32
		end
	end

	buffer.writeu32(STREAM, POS_OFFSET, Pos)
	return ActualMin + Result
end

@native
function CSPRNG.RandomNumber(Min: number, Max: number?): number
	local ActualMin: number
	local ActualMax: number

	if Max ~= nil then
		if
			not (type(Min) == "number" and type(Max) == "number" and Min > -math.huge and Max < math.huge and Max > Min)
		then
			error(RandomNumberError(Min, Max), 2)
		end

		ActualMin = Min
		ActualMax = Max
	else
		if not (type(Min) == "number" and Min > 0 and Min < math.huge) then
			error(RandomNumberError(Min, nil), 2)
		end

		ActualMin = 0
		ActualMax = Min
	end

	local Float = GetFloat()
	local Range = ActualMax - ActualMin
	if Range < math.huge then
		local Value = ActualMin + Float * Range
		if Value < ActualMax then
			return Value
		end
	end

	return RetryNumberRange(ActualMin, ActualMax, Range)
end

@native
function CSPRNG.RandomBytes(Count: number): buffer
	if type(Count) ~= "number" or Count <= 0 or math.floor(Count) ~= Count or Count > MAX_SAFE_INTEGER then
		error(RandomBytesError(Count), 2)
	end

	return GetBytes(Count)
end

@native
local function RandomString(Length: number, AsBuffer: boolean?): string | buffer
	-- stylua: ignore
	if type(Length) ~= "number" or Length <= 0 or Length > MAX_SAFE_INTEGER or math.floor(Length) ~= Length or (AsBuffer ~= nil and type(AsBuffer) ~= "boolean") then
		error(RandomStringError(Length, AsBuffer), 2)
	end

	return GetRandomString(Length, nil, AsBuffer)
end

CSPRNG.RandomString = (RandomString :: unknown) :: RandomStringSig

function CSPRNG.MakeRandomString(CharacterSet: string | buffer): RandomStringSig
	if type(CharacterSet) ~= "string" and typeof(CharacterSet) ~= "buffer" then
		error(`CharacterSet must be a string or buffer, got {typeof(CharacterSet)}`, 2)
	end

	local Set = if type(CharacterSet) == "buffer" then CharacterSet else buffer.fromstring(CharacterSet)
	if buffer.len(Set) == 0 then
		error("CharacterSet cannot be empty", 2)
	end

	return (
		(
			@native function(Length: number, AsBuffer: boolean?): string | buffer
				-- stylua: ignore
				if type(Length) ~= "number" or Length <= 0 or Length > MAX_SAFE_INTEGER or math.floor(Length) ~= Length or (AsBuffer ~= nil and type(AsBuffer) ~= "boolean") then
					error(RandomStringError(Length, AsBuffer), 2)
				end

				return GetRandomString(Length, Set, AsBuffer)
			end
		) :: unknown
	) :: RandomStringSig
end

@native
function CSPRNG.RandomHex(Length: number): string
	if type(Length) ~= "number" or Length <= 0 or Length > MAX_SAFE_INTEGER or Length % 2 ~= 0 then
		error(RandomHexError(Length), 2)
	end

	return ToHex(GetBytes(Length / 2))
end

function CSPRNG.AddEntropy(Entropy: buffer?): ()
	if Entropy ~= nil and type(Entropy) ~= "buffer" then
		error(`Entropy must be a buffer or nil, got {typeof(Entropy)}`, 2)
	end

	GatherEntropy(Entropy)
	GenerateBlock()
	FloatIndex = 0
end

local function ClearCaches(): ()
	buffer.fill(Key, 0, 0)
	buffer.fill(STREAM, 0, 0)
	buffer.writeu32(STREAM, POS_OFFSET, POOL_SIZE)
	for Index = 1, FLOAT_POOL_COUNT do
		FLOAT_POOL[Index] = 0
	end
	FloatIndex = 0
	HasKey = false
	BlocksGenerated = REKEY_BLOCKS
end

GatherEntropy()
GenerateBlock()

Caches.Register(ClearCaches)

return table.freeze(CSPRNG)
