--[=[
	Cryptography library: AES-GCM (AES-128, AES-192, AES-256)

	Sizes:
		Init Vector: at least 8 bytes (12 recommended)
		Key Size: 16 / 24 / 32 bytes
		Tag: 16 bytes

	Return type: Encrypt (buffer, buffer), Decrypt buffer?
	Decrypt returns nil when authentication fails, including tags
	that are not 16 bytes long and IVs shorter than 8 bytes.

	Layout notes:
		SUBSTITUTION_BOX, RCON, and REDUCE4 are baked as static literals so
		require() executes zero initialization loops. TTABLE (4 KB) and PAIR01
		(256 KB, Te0[Low] xor Te1[High]; Te2 xor Te3 via lrotate 16) are built
		lazily on the first Encrypt/Decrypt call. CtrWithP precomputes rounds 1
		and 2 per 256-block counter page; CtrPage runs the remaining rounds two
		blocks at a time for all key sizes. STATE_AND_KEYS holds the block state
		followed by round keys 3 to 14 so rounds touch one buffer; the writeu8
		at Barrier is a forget-barrier keeping register pressure under the spill
		limit. GHASH selects lazily among three tiers sharing one
		(Table, Data, Offset, Length) signature: a 256 B 4-bit Shoup table for
		short fresh-key calls (< 192 B), an 8 KB nibble table for medium
		fresh-key calls, and a 64 KB byte table on cached keys or >= 16 KB
		inputs.

	Example usage:
		local Key = CSPRNG.RandomBytes(32)
		local IV = CSPRNG.RandomBytes(12)

		local Message = "This is a secret message"
		local Plaintext = buffer.fromstring(Message)

		local AAD = buffer.fromstring("user:john,timestamp:456745683")
		local Ciphertext, Tag = AES.Encrypt(Plaintext, Key, IV, AAD)
		local Decrypted = AES.Decrypt(Ciphertext, Key, IV, Tag, AAD)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local MIN_IV_LENGTH = 8
local NIBBLE_THRESHOLD = 192
local BYTE_TABLE_THRESHOLD = 16384

-- stylua: ignore start
local SUBSTITUTION_BOX: buffer = buffer.fromstring(
	"\99\124\119\123\242\107\111\197\48\1\103\43\254\215\171\118\202\130\201\125\250\89\71\240\173\212\162\175\156\164\114\192" ..
	"\183\253\147\38\54\63\247\204\52\165\229\241\113\216\49\21\4\199\35\195\24\150\5\154\7\18\128\226\235\39\178\117" ..
	"\9\131\44\26\27\110\90\160\82\59\214\179\41\227\47\132\83\209\0\237\32\252\177\91\106\203\190\57\74\76\88\207" ..
	"\208\239\170\251\67\77\51\133\69\249\2\127\80\60\159\168\81\163\64\143\146\157\56\245\188\182\218\33\16\255\243\210" ..
	"\205\12\19\236\95\151\68\23\196\167\126\61\100\93\25\115\96\129\79\220\34\42\144\136\70\238\184\20\222\94\11\219" ..
	"\224\50\58\10\73\6\36\92\194\211\172\98\145\149\228\121\231\200\55\109\141\213\78\169\108\86\244\234\101\122\174\8" ..
	"\186\120\37\46\28\166\180\198\232\221\116\31\75\189\139\138\112\62\181\102\72\3\246\14\97\53\87\185\134\193\29\158" ..
	"\225\248\152\17\105\217\142\148\155\30\135\233\206\85\40\223\140\161\137\13\191\230\66\104\65\153\45\15\176\84\187\22"
)

local RCON: buffer = buffer.fromstring(
	"\1\2\4\8\16\32\64\128\27\54"
)

local REDUCE4: buffer = buffer.fromstring(
	"\0\0\32\28\64\56\96\36\128\112\160\108\192\72\224\84\0\225\32\253\64\217\96\197\128\145\160\141\192\169\224\181"
)
-- stylua: ignore end

local TTABLE: buffer = buffer.create(4096)
local ROUND_KEYS: buffer = buffer.create(240)
local CACHE_KEY: buffer = buffer.create(32)
local HASH_KEY: buffer = buffer.create(16)
local SHOUP4_TABLE: buffer = buffer.create(256)
local GHASH_STATE: buffer = buffer.create(16)
local GHASH_BLOCK: buffer = buffer.create(32)
local STATE_AND_KEYS: buffer = buffer.create(264)
local PAGE_CTX: buffer = buffer.create(40)
local KEYSTREAM: buffer = buffer.create(16)
local ZERO_BLOCK: buffer = buffer.create(16)

local Pair01Table: buffer? = nil
local NibbleTables: buffer? = nil
local ByteTables: buffer? = nil

local CacheLength = 0
local CacheRounds = 0
local Shoup4Ready = false
local NibbleTablesReady = false
local ByteTablesReady = false

type GhashBlockFn = (buffer, buffer, number, number) -> ()

local AES = {}

local FormatEncryptTypeError: (unknown, unknown, unknown, unknown) -> string
FormatEncryptTypeError = function(Plaintext: unknown, Key: unknown, IV: unknown, AAD: unknown): string
	if typeof(Key) ~= "buffer" then
		return `Key must be a buffer, got {typeof(Key)}`
	end
	if typeof(IV) ~= "buffer" then
		return `IV must be a buffer, got {typeof(IV)}`
	end
	if typeof(Plaintext) ~= "buffer" then
		return `Plaintext must be a buffer, got {typeof(Plaintext)}`
	end
	return `AAD must be a buffer or nil, got {typeof(AAD)}`
end

local FormatEncryptLengthError: (number, number) -> string
FormatEncryptLengthError = function(KeyLength: number, IVLength: number): string
	if KeyLength ~= 16 and KeyLength ~= 24 and KeyLength ~= 32 then
		return `Key must be 16, 24 or 32 bytes long, got {KeyLength} bytes`
	end
	return `IV must be at least {MIN_IV_LENGTH} bytes long (12 recommended), got {IVLength} bytes`
end

local FormatKeyError: (unknown) -> string
FormatKeyError = function(Key: unknown): string
	if typeof(Key) ~= "buffer" then
		return `Key must be a buffer, got {typeof(Key)}`
	end
	return `Key must be 16, 24 or 32 bytes long, got {buffer.len(Key :: buffer)} bytes`
end

@native
local function BuildPair01(): buffer
	local Box: buffer = SUBSTITUTION_BOX
	local T: buffer = TTABLE
	for B = 0, 255 do
		local S = buffer.readu8(Box, B)
		local S2 =
			bit32.band(bit32.bxor(bit32.lshift(S, 1), bit32.band(bit32.arshift(bit32.lshift(S, 24), 31), 27)), 255)
		local S3 = bit32.bxor(S2, S)
		local Base = bit32.lshift(B, 4)
		buffer.writeu32(T, Base, bit32.bor(S2, bit32.lshift(S, 8), bit32.lshift(S, 16), bit32.lshift(S3, 24)))
		buffer.writeu32(
			T,
			bit32.bor(Base + 4, 0),
			bit32.bor(S3, bit32.lshift(S2, 8), bit32.lshift(S, 16), bit32.lshift(S, 24))
		)
		buffer.writeu32(
			T,
			bit32.bor(Base + 8, 0),
			bit32.bor(S, bit32.lshift(S3, 8), bit32.lshift(S2, 16), bit32.lshift(S, 24))
		)
		buffer.writeu32(
			T,
			bit32.bor(Base + 12, 0),
			bit32.bor(S, bit32.lshift(S, 8), bit32.lshift(S3, 16), bit32.lshift(S2, 24))
		)
	end

	local Pair01: buffer = buffer.create(262144)
	for High = 0, 255 do
		local Te1 = buffer.readu32(T, bit32.bor(bit32.lshift(High, 4) + 4, 0))
		local RowOffset = bit32.lshift(High, 10)
		for Low = 0, 252, 4 do
			local LowBase = bit32.lshift(Low, 4)
			local Out = bit32.bor(RowOffset + bit32.lshift(Low, 2), 0)
			buffer.writeu32(Pair01, Out, bit32.bxor(buffer.readu32(T, LowBase), Te1))
			buffer.writeu32(
				Pair01,
				bit32.bor(Out + 4, 0),
				bit32.bxor(buffer.readu32(T, bit32.bor(LowBase + 16, 0)), Te1)
			)
			buffer.writeu32(
				Pair01,
				bit32.bor(Out + 8, 0),
				bit32.bxor(buffer.readu32(T, bit32.bor(LowBase + 32, 0)), Te1)
			)
			buffer.writeu32(
				Pair01,
				bit32.bor(Out + 12, 0),
				bit32.bxor(buffer.readu32(T, bit32.bor(LowBase + 48, 0)), Te1)
			)
		end
	end
	Pair01Table = Pair01
	return Pair01
end

@native
local function ZeroBlock(Block: buffer): ()
	buffer.writeu32(Block, 0, 0)
	buffer.writeu32(Block, 4, 0)
	buffer.writeu32(Block, 8, 0)
	buffer.writeu32(Block, 12, 0)
end

@native
local function SubWord(Box: buffer, Word: number): number
	return bit32.bor(
		buffer.readu8(Box, bit32.band(Word, 0xff)),
		bit32.lshift(buffer.readu8(Box, bit32.extract(Word, 8, 8)), 8),
		bit32.lshift(buffer.readu8(Box, bit32.extract(Word, 16, 8)), 16),
		bit32.lshift(buffer.readu8(Box, bit32.rshift(Word, 24)), 24)
	)
end

@native
local function ExpandKeySchedule(Key: buffer, KeyLength: number, OutputBuffer: buffer): ()
	local Box: buffer = SUBSTITUTION_BOX
	local RoundConstants: buffer = RCON
	buffer.copy(OutputBuffer, 0, Key, 0, KeyLength)

	local Word = bit32.rrotate(buffer.readu32(OutputBuffer, KeyLength - 4), 8)
	local Step = 0

	if KeyLength == 32 then
		for KeyOffset = 32, 192, 32 do
			Word = bit32.bxor(
				buffer.readu32(OutputBuffer, KeyOffset - 32),
				SubWord(Box, Word),
				buffer.readu8(RoundConstants, Step)
			)
			Step += 1
			buffer.writeu32(OutputBuffer, KeyOffset, Word)

			local W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 28), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 4, W1)
			local W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 24), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 8, W2)
			local W3 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 20), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 12, W3)

			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 16), SubWord(Box, W3))
			buffer.writeu32(OutputBuffer, KeyOffset + 16, Word)

			W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 12), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 20, W1)
			W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 8), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 24, W2)
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 4), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 28, Word)
			Word = bit32.rrotate(Word, 8)
		end

		Word = bit32.bxor(buffer.readu32(OutputBuffer, 192), SubWord(Box, Word), 64)
		buffer.writeu32(OutputBuffer, 224, Word)

		local W1 = bit32.bxor(buffer.readu32(OutputBuffer, 196), Word)
		buffer.writeu32(OutputBuffer, 228, W1)
		local W2 = bit32.bxor(buffer.readu32(OutputBuffer, 200), W1)
		buffer.writeu32(OutputBuffer, 232, W2)
		buffer.writeu32(OutputBuffer, 236, bit32.bxor(buffer.readu32(OutputBuffer, 204), W2))
	elseif KeyLength == 24 then
		for KeyOffset = 24, 168, 24 do
			Word = bit32.bxor(
				buffer.readu32(OutputBuffer, KeyOffset - 24),
				SubWord(Box, Word),
				buffer.readu8(RoundConstants, Step)
			)
			Step += 1
			buffer.writeu32(OutputBuffer, KeyOffset, Word)

			local W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 20), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 4, W1)
			local W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 16), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 8, W2)
			local W3 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 12), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 12, W3)
			local W4 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 8), W3)
			buffer.writeu32(OutputBuffer, KeyOffset + 16, W4)
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 4), W4)
			buffer.writeu32(OutputBuffer, KeyOffset + 20, Word)
			Word = bit32.rrotate(Word, 8)
		end

		Word = bit32.bxor(buffer.readu32(OutputBuffer, 168), SubWord(Box, Word), 128)
		buffer.writeu32(OutputBuffer, 192, Word)

		local W1 = bit32.bxor(buffer.readu32(OutputBuffer, 172), Word)
		buffer.writeu32(OutputBuffer, 196, W1)
		local W2 = bit32.bxor(buffer.readu32(OutputBuffer, 176), W1)
		buffer.writeu32(OutputBuffer, 200, W2)
		buffer.writeu32(OutputBuffer, 204, bit32.bxor(buffer.readu32(OutputBuffer, 180), W2))
	else
		for KeyOffset = 16, 144, 16 do
			Word = bit32.bxor(
				buffer.readu32(OutputBuffer, KeyOffset - 16),
				SubWord(Box, Word),
				buffer.readu8(RoundConstants, Step)
			)
			Step += 1
			buffer.writeu32(OutputBuffer, KeyOffset, Word)

			local W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 12), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 4, W1)
			local W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 8), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 8, W2)
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 4), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 12, Word)
			Word = bit32.rrotate(Word, 8)
		end

		Word = bit32.bxor(buffer.readu32(OutputBuffer, 144), SubWord(Box, Word), 54)
		buffer.writeu32(OutputBuffer, 160, Word)

		local W1 = bit32.bxor(buffer.readu32(OutputBuffer, 148), Word)
		buffer.writeu32(OutputBuffer, 164, W1)
		local W2 = bit32.bxor(buffer.readu32(OutputBuffer, 152), W1)
		buffer.writeu32(OutputBuffer, 168, W2)
		buffer.writeu32(OutputBuffer, 172, bit32.bxor(buffer.readu32(OutputBuffer, 156), W2))
	end
end

@native
local function PrepareRound1(J0: number, J1: number, J2: number): ()
	local T: buffer = TTABLE
	local RK: buffer = ROUND_KEYS
	local Ctx: buffer = PAGE_CTX
	local S0 = bit32.bxor(J0, buffer.readu32(RK, 0))
	local S1 = bit32.bxor(J1, buffer.readu32(RK, 4))
	local S2 = bit32.bxor(J2, buffer.readu32(RK, 8))
	local K3 = buffer.readu32(RK, 12)
	buffer.writeu32(
		Ctx,
		16,
		bit32.bxor(
			buffer.readu32(T, bit32.band(bit32.lshift(S0, 4), 0xff0)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S1, 4), 0xff0), 4)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S2, 12), 0xff0), 8)),
			buffer.readu32(RK, 16)
		)
	)
	buffer.writeu32(
		Ctx,
		20,
		bit32.bxor(
			buffer.readu32(T, bit32.band(bit32.lshift(S1, 4), 0xff0)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S2, 4), 0xff0), 4)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S0, 20), 0xff0), 12)),
			buffer.readu32(RK, 20)
		)
	)
	buffer.writeu32(
		Ctx,
		24,
		bit32.bxor(
			buffer.readu32(T, bit32.band(bit32.lshift(S2, 4), 0xff0)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S0, 12), 0xff0), 8)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S1, 20), 0xff0), 12)),
			buffer.readu32(RK, 24)
		)
	)
	buffer.writeu32(
		Ctx,
		28,
		bit32.bxor(
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S0, 4), 0xff0), 4)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S1, 12), 0xff0), 8)),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S2, 20), 0xff0), 12)),
			buffer.readu32(RK, 28)
		)
	)
	buffer.writeu32(Ctx, 32, K3)
	buffer.writeu32(Ctx, 36, bit32.rshift(K3, 24))
end

@native
local function XorBlockWithP(
	Rounds: number,
	T01: buffer,
	Input: buffer,
	Output: buffer,
	Position: number,
	Counter: number
): ()
	local T: buffer = TTABLE
	local Box: buffer = SUBSTITUTION_BOX
	local RK: buffer = ROUND_KEYS
	local W: buffer = STATE_AND_KEYS
	local Ctx: buffer = PAGE_CTX
	local Last = Rounds * 16

	local VA = bit32.bxor(bit32.byteswap(Counter), buffer.readu32(Ctx, 32))
	buffer.writeu32(
		W,
		0,
		bit32.bxor(buffer.readu32(Ctx, 16), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VA, 20), 0xff0), 12)))
	)
	buffer.writeu32(
		W,
		4,
		bit32.bxor(buffer.readu32(Ctx, 20), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VA, 12), 0xff0), 8)))
	)
	buffer.writeu32(
		W,
		8,
		bit32.bxor(buffer.readu32(Ctx, 24), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VA, 4), 0xff0), 4)))
	)
	buffer.writeu32(
		W,
		12,
		bit32.bxor(buffer.readu32(Ctx, 28), buffer.readu32(T, bit32.band(bit32.lshift(VA, 4), 0xff0)))
	)
	-- stylua: ignore start
	for RoundOffset = 32, Last - 32, 32 do
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 0), 2), bit32.lshift(buffer.readu8(W, 5), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 10), 2), bit32.lshift(buffer.readu8(W, 15), 10))), 16)), buffer.readu32(RK, RoundOffset)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 4), 2), bit32.lshift(buffer.readu8(W, 9), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 14), 2), bit32.lshift(buffer.readu8(W, 3), 10))), 16)), buffer.readu32(RK, RoundOffset + 4)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 8), 2), bit32.lshift(buffer.readu8(W, 13), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 2), 2), bit32.lshift(buffer.readu8(W, 7), 10))), 16)), buffer.readu32(RK, RoundOffset + 8)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 12), 2), bit32.lshift(buffer.readu8(W, 1), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 6), 2), bit32.lshift(buffer.readu8(W, 11), 10))), 16)), buffer.readu32(RK, RoundOffset + 12)))
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 16), 2), bit32.lshift(buffer.readu8(W, 21), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 26), 2), bit32.lshift(buffer.readu8(W, 31), 10))), 16)), buffer.readu32(RK, RoundOffset + 16)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 20), 2), bit32.lshift(buffer.readu8(W, 25), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 30), 2), bit32.lshift(buffer.readu8(W, 19), 10))), 16)), buffer.readu32(RK, RoundOffset + 20)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 24), 2), bit32.lshift(buffer.readu8(W, 29), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 18), 2), bit32.lshift(buffer.readu8(W, 23), 10))), 16)), buffer.readu32(RK, RoundOffset + 24)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 28), 2), bit32.lshift(buffer.readu8(W, 17), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 22), 2), bit32.lshift(buffer.readu8(W, 27), 10))), 16)), buffer.readu32(RK, RoundOffset + 28)))
	end
	buffer.writeu32(Output, Position, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 0)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 5)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 10)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 15)), 24)), buffer.readu32(RK, Last)), buffer.readu32(Input, Position)))
	buffer.writeu32(Output, Position + 4, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 4)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 9)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 14)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 3)), 24)), buffer.readu32(RK, Last + 4)), buffer.readu32(Input, Position + 4)))
	buffer.writeu32(Output, Position + 8, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 8)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 13)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 2)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 7)), 24)), buffer.readu32(RK, Last + 8)), buffer.readu32(Input, Position + 8)))
	buffer.writeu32(Output, Position + 12, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 12)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 1)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 6)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 11)), 24)), buffer.readu32(RK, Last + 12)), buffer.readu32(Input, Position + 12)))
	-- stylua: ignore end
end

@native
local function CtrPage(
	Rounds: number,
	T01: buffer,
	Input: buffer,
	Output: buffer,
	Offset: number,
	LowStart: number,
	LowEnd: number
): ()
	local T: buffer = TTABLE
	local Box: buffer = SUBSTITUTION_BOX
	local W: buffer = STATE_AND_KEYS
	local Ctx: buffer = PAGE_CTX
	local Last = Rounds * 16 + 16
	-- stylua: ignore start
	for Low = LowStart, LowEnd, 2 do
		local Barrier = 256 + bit32.band(Low, 1) -- variable-offset forget-barrier
		do
			local LowU = bit32.bor(Low, 0)
			local K3Top = buffer.readu32(Ctx, 36)
			local A0 = bit32.bxor(buffer.readu32(Ctx, 16), buffer.readu32(T, bit32.bor(bit32.lshift(bit32.bxor(LowU, K3Top), 4), 12)))
			local B0 = bit32.bxor(buffer.readu32(Ctx, 16), buffer.readu32(T, bit32.bor(bit32.lshift(bit32.bxor(bit32.bor(LowU + 1, 0), K3Top), 4), 12)))
			local Q = buffer.readu32(Ctx, 0)
			buffer.writeu32(W, 32, bit32.bxor(Q, buffer.readu32(T, bit32.band(bit32.lshift(A0, 4), 0xff0))))
			buffer.writeu32(W, 48, bit32.bxor(Q, buffer.readu32(T, bit32.band(bit32.lshift(B0, 4), 0xff0))))
			Q = buffer.readu32(Ctx, 4)
			buffer.writeu32(W, 36, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A0, 20), 0xff0), 12))))
			buffer.writeu32(W, 52, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(B0, 20), 0xff0), 12))))
			Q = buffer.readu32(Ctx, 8)
			buffer.writeu32(W, 40, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A0, 12), 0xff0), 8))))
			buffer.writeu32(W, 56, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(B0, 12), 0xff0), 8))))
			Q = buffer.readu32(Ctx, 12)
			buffer.writeu32(W, 44, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A0, 4), 0xff0), 4))))
			buffer.writeu32(W, 60, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(B0, 4), 0xff0), 4))))
		end
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 64)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 68)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 72)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 76)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 64)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 68)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 72)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 76)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 80)))
		buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 84)))
		buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 88)))
		buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 92)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 80)))
		buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 84)))
		buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 88)))
		buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 92)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 96)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 100)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 104)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 108)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 96)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 100)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 104)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 108)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 112)))
		buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 116)))
		buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 120)))
		buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 124)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 112)))
		buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 116)))
		buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 120)))
		buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 124)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 128)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 132)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 136)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 140)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 128)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 132)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 136)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 140)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 144)))
		buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 148)))
		buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 152)))
		buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 156)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 144)))
		buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 148)))
		buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 152)))
		buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 156)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 160)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 164)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 168)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 172)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 160)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 164)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 168)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 172)))
		if Rounds > 10 then
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 176)))
			buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 180)))
			buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 184)))
			buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 188)))
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 176)))
			buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 180)))
			buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 184)))
			buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 188)))
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 192)))
			buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 196)))
			buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 200)))
			buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 204)))
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 192)))
			buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 196)))
			buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 200)))
			buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 204)))
			if Rounds > 12 then
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 208)))
				buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 212)))
				buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 216)))
				buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 220)))
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 208)))
				buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 212)))
				buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 216)))
				buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 220)))
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 224)))
				buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 228)))
				buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 232)))
				buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 236)))
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 224)))
				buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 228)))
				buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 232)))
				buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 236)))
			end
		end
		buffer.writeu8(W, Barrier, 0) -- forget-barrier before final S-box round
		do
			local K = buffer.readu32(W, Last)
			buffer.writeu32(Output, Offset, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 0)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 5)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 10)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 15)), 24)), K), buffer.readu32(Input, Offset)))
			buffer.writeu32(Output, Offset + 16, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 16)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 21)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 26)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 31)), 24)), K), buffer.readu32(Input, Offset + 16)))
			K = buffer.readu32(W, Last + 4)
			buffer.writeu32(Output, Offset + 4, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 4)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 9)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 14)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 3)), 24)), K), buffer.readu32(Input, Offset + 4)))
			buffer.writeu32(Output, Offset + 20, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 20)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 25)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 30)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 19)), 24)), K), buffer.readu32(Input, Offset + 20)))
			K = buffer.readu32(W, Last + 8)
			buffer.writeu32(Output, Offset + 8, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 8)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 13)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 2)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 7)), 24)), K), buffer.readu32(Input, Offset + 8)))
			buffer.writeu32(Output, Offset + 24, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 24)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 29)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 18)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 23)), 24)), K), buffer.readu32(Input, Offset + 24)))
			K = buffer.readu32(W, Last + 12)
			buffer.writeu32(Output, Offset + 12, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 12)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 1)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 6)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 11)), 24)), K), buffer.readu32(Input, Offset + 12)))
			buffer.writeu32(Output, Offset + 28, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 28)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 17)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 22)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 27)), 24)), K), buffer.readu32(Input, Offset + 28)))
		end
		Offset += 32
	end
	-- stylua: ignore end
end

@native
local function CtrWithP(Rounds: number, T01: buffer, Input: buffer, Output: buffer, Length: number, Counter: number): ()
	local T: buffer = TTABLE
	local RK: buffer = ROUND_KEYS
	local Ctx: buffer = PAGE_CTX
	local Offset = 0
	local C = Counter
	while Offset + 32 <= Length do
		local LowStart = bit32.band(C, 0xff)
		if LowStart == 255 then
			XorBlockWithP(Rounds, T01, Input, Output, Offset, C)
			Offset += 16
			C = bit32.bor(C + 1, 0)
			continue
		end

		local VBase = bit32.bxor(bit32.byteswap(bit32.band(C, 0xffffff00)), buffer.readu32(Ctx, 32))
		local A1 = bit32.bxor(
			buffer.readu32(Ctx, 20),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VBase, 12), 0xff0), 8))
		)
		local A2 = bit32.bxor(
			buffer.readu32(Ctx, 24),
			buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VBase, 4), 0xff0), 4))
		)
		local A3 = bit32.bxor(buffer.readu32(Ctx, 28), buffer.readu32(T, bit32.band(bit32.lshift(VBase, 4), 0xff0)))

		buffer.writeu32(
			Ctx,
			0,
			bit32.bxor(
				buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A1, 4), 0xff0), 4)),
				bit32.lrotate(
					buffer.readu32(
						T01,
						bit32.rshift(bit32.bor(bit32.band(A2, 0xff0000), bit32.band(A3, 0xff000000)), 14)
					),
					16
				),
				buffer.readu32(RK, 32)
			)
		)
		buffer.writeu32(
			Ctx,
			4,
			bit32.bxor(
				buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(A1, 0xff), bit32.band(A2, 0xff00)), 2)),
				buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A3, 12), 0xff0), 8)),
				buffer.readu32(RK, 36)
			)
		)
		buffer.writeu32(
			Ctx,
			8,
			bit32.bxor(
				buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(A2, 0xff), bit32.band(A3, 0xff00)), 2)),
				buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A1, 20), 0xff0), 12)),
				buffer.readu32(RK, 40)
			)
		)
		buffer.writeu32(
			Ctx,
			12,
			bit32.bxor(
				buffer.readu32(T, bit32.band(bit32.lshift(A3, 4), 0xff0)),
				bit32.lrotate(
					buffer.readu32(
						T01,
						bit32.rshift(bit32.bor(bit32.band(A1, 0xff0000), bit32.band(A2, 0xff000000)), 14)
					),
					16
				),
				buffer.readu32(RK, 44)
			)
		)

		local MaxPairs = bit32.rshift(256 - LowStart, 1)
		local RemPairs = bit32.rshift(Length - Offset, 5)
		local Pairs = if MaxPairs < RemPairs then MaxPairs else RemPairs
		CtrPage(Rounds, T01, Input, Output, Offset, LowStart, LowStart + Pairs * 2 - 2)
		Offset += Pairs * 32
		C = bit32.bor(C + Pairs * 2, 0)
	end

	while Offset < Length do
		local Remaining = Length - Offset
		if Remaining < 16 then
			local Block: buffer = KEYSTREAM
			ZeroBlock(Block)
			buffer.copy(Block, 0, Input, Offset, Remaining)
			XorBlockWithP(Rounds, T01, Block, Block, 0, C)
			buffer.copy(Output, Offset, Block, 0, Remaining)
		else
			XorBlockWithP(Rounds, T01, Input, Output, Offset, C)
		end
		Offset += 16
		C = bit32.bor(C + 1, 0)
	end
end

@native
local function BuildShoup4(): buffer
	local M: buffer = SHOUP4_TABLE
	local HashKey: buffer = HASH_KEY
	local V0 = bit32.byteswap(buffer.readu32(HashKey, 0))
	local V1 = bit32.byteswap(buffer.readu32(HashKey, 4))
	local V2 = bit32.byteswap(buffer.readu32(HashKey, 8))
	local V3 = bit32.byteswap(buffer.readu32(HashKey, 12))
	buffer.writeu32(M, 0, 0)
	buffer.writeu32(M, 4, 0)
	buffer.writeu32(M, 8, 0)
	buffer.writeu32(M, 12, 0)
	buffer.writeu32(M, 128, V0)
	buffer.writeu32(M, 132, V1)
	buffer.writeu32(M, 136, V2)
	buffer.writeu32(M, 140, V3)
	local Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
	V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
	V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
	V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
	V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
	buffer.writeu32(M, 64, V0)
	buffer.writeu32(M, 68, V1)
	buffer.writeu32(M, 72, V2)
	buffer.writeu32(M, 76, V3)
	Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
	V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
	V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
	V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
	V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
	buffer.writeu32(M, 32, V0)
	buffer.writeu32(M, 36, V1)
	buffer.writeu32(M, 40, V2)
	buffer.writeu32(M, 44, V3)
	Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
	V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
	V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
	V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
	V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
	buffer.writeu32(M, 16, V0)
	buffer.writeu32(M, 20, V1)
	buffer.writeu32(M, 24, V2)
	buffer.writeu32(M, 28, V3)
	for WOff = 0, 12, 4 do
		local A = buffer.readu32(M, WOff + 128)
		local B = buffer.readu32(M, WOff + 64)
		local C = buffer.readu32(M, WOff + 32)
		local D = buffer.readu32(M, WOff + 16)
		buffer.writeu32(M, WOff + 144, bit32.bxor(A, D))
		buffer.writeu32(M, WOff + 160, bit32.bxor(A, C))
		buffer.writeu32(M, WOff + 192, bit32.bxor(A, B))
		local X = bit32.bxor(C, D)
		buffer.writeu32(M, WOff + 48, X)
		buffer.writeu32(M, WOff + 176, bit32.bxor(A, X))
		X = bit32.bxor(B, X)
		buffer.writeu32(M, WOff + 112, X)
		buffer.writeu32(M, WOff + 240, bit32.bxor(A, X))
		X = bit32.bxor(B, D)
		buffer.writeu32(M, WOff + 80, X)
		buffer.writeu32(M, WOff + 208, bit32.bxor(A, X))
		X = bit32.bxor(B, C)
		buffer.writeu32(M, WOff + 96, X)
		buffer.writeu32(M, WOff + 224, bit32.bxor(A, X))
	end
	Shoup4Ready = true
	return M
end

@native
local function BuildNibbleTables(): buffer
	local Tables = NibbleTables
	if not Tables then
		Tables = buffer.create(8192)
		NibbleTables = Tables
	end
	local Target: buffer = Tables :: buffer
	local HashKey: buffer = HASH_KEY
	local V0 = bit32.byteswap(buffer.readu32(HashKey, 0))
	local V1 = bit32.byteswap(buffer.readu32(HashKey, 4))
	local V2 = bit32.byteswap(buffer.readu32(HashKey, 8))
	local V3 = bit32.byteswap(buffer.readu32(HashKey, 12))

	-- stylua: ignore start
	for Base = 0, 8191, 256 do
		buffer.writeu32(Target, Base, 0); buffer.writeu32(Target, Base + 4, 0); buffer.writeu32(Target, Base + 8, 0); buffer.writeu32(Target, Base + 12, 0)
		buffer.writeu32(Target, Base + 128, bit32.byteswap(V0)); buffer.writeu32(Target, Base + 132, bit32.byteswap(V1)); buffer.writeu32(Target, Base + 136, bit32.byteswap(V2)); buffer.writeu32(Target, Base + 140, bit32.byteswap(V3))
		local Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31)); V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31)); V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31)); V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
		buffer.writeu32(Target, Base + 64, bit32.byteswap(V0)); buffer.writeu32(Target, Base + 68, bit32.byteswap(V1)); buffer.writeu32(Target, Base + 72, bit32.byteswap(V2)); buffer.writeu32(Target, Base + 76, bit32.byteswap(V3))
		Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31)); V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31)); V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31)); V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
		buffer.writeu32(Target, Base + 32, bit32.byteswap(V0)); buffer.writeu32(Target, Base + 36, bit32.byteswap(V1)); buffer.writeu32(Target, Base + 40, bit32.byteswap(V2)); buffer.writeu32(Target, Base + 44, bit32.byteswap(V3))
		Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31)); V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31)); V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31)); V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
		buffer.writeu32(Target, Base + 16, bit32.byteswap(V0)); buffer.writeu32(Target, Base + 20, bit32.byteswap(V1)); buffer.writeu32(Target, Base + 24, bit32.byteswap(V2)); buffer.writeu32(Target, Base + 28, bit32.byteswap(V3))
		Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31)); V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31)); V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31)); V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
	end

	for Base = 0, 8191, 256 do
		do local A = buffer.readu32(Target, Base + 128); local B = buffer.readu32(Target, Base + 64); local C = buffer.readu32(Target, Base + 32); local D = buffer.readu32(Target, Base + 16); buffer.writeu32(Target, Base + 144, bit32.bxor(A, D)); buffer.writeu32(Target, Base + 160, bit32.bxor(A, C)); buffer.writeu32(Target, Base + 192, bit32.bxor(A, B)); local X = bit32.bxor(C, D); buffer.writeu32(Target, Base + 48, X); buffer.writeu32(Target, Base + 176, bit32.bxor(A, X)); X = bit32.bxor(B, X); buffer.writeu32(Target, Base + 112, X); buffer.writeu32(Target, Base + 240, bit32.bxor(A, X)); X = bit32.bxor(B, D); buffer.writeu32(Target, Base + 80, X); buffer.writeu32(Target, Base + 208, bit32.bxor(A, X)); X = bit32.bxor(B, C); buffer.writeu32(Target, Base + 96, X); buffer.writeu32(Target, Base + 224, bit32.bxor(A, X)) end
		do local A = buffer.readu32(Target, Base + 132); local B = buffer.readu32(Target, Base + 68); local C = buffer.readu32(Target, Base + 36); local D = buffer.readu32(Target, Base + 20); buffer.writeu32(Target, Base + 148, bit32.bxor(A, D)); buffer.writeu32(Target, Base + 164, bit32.bxor(A, C)); buffer.writeu32(Target, Base + 196, bit32.bxor(A, B)); local X = bit32.bxor(C, D); buffer.writeu32(Target, Base + 52, X); buffer.writeu32(Target, Base + 180, bit32.bxor(A, X)); X = bit32.bxor(B, X); buffer.writeu32(Target, Base + 116, X); buffer.writeu32(Target, Base + 244, bit32.bxor(A, X)); X = bit32.bxor(B, D); buffer.writeu32(Target, Base + 84, X); buffer.writeu32(Target, Base + 212, bit32.bxor(A, X)); X = bit32.bxor(B, C); buffer.writeu32(Target, Base + 100, X); buffer.writeu32(Target, Base + 228, bit32.bxor(A, X)) end
		do local A = buffer.readu32(Target, Base + 136); local B = buffer.readu32(Target, Base + 72); local C = buffer.readu32(Target, Base + 40); local D = buffer.readu32(Target, Base + 24); buffer.writeu32(Target, Base + 152, bit32.bxor(A, D)); buffer.writeu32(Target, Base + 168, bit32.bxor(A, C)); buffer.writeu32(Target, Base + 200, bit32.bxor(A, B)); local X = bit32.bxor(C, D); buffer.writeu32(Target, Base + 56, X); buffer.writeu32(Target, Base + 184, bit32.bxor(A, X)); X = bit32.bxor(B, X); buffer.writeu32(Target, Base + 120, X); buffer.writeu32(Target, Base + 248, bit32.bxor(A, X)); X = bit32.bxor(B, D); buffer.writeu32(Target, Base + 88, X); buffer.writeu32(Target, Base + 216, bit32.bxor(A, X)); X = bit32.bxor(B, C); buffer.writeu32(Target, Base + 104, X); buffer.writeu32(Target, Base + 232, bit32.bxor(A, X)) end
		do local A = buffer.readu32(Target, Base + 140); local B = buffer.readu32(Target, Base + 76); local C = buffer.readu32(Target, Base + 44); local D = buffer.readu32(Target, Base + 28); buffer.writeu32(Target, Base + 156, bit32.bxor(A, D)); buffer.writeu32(Target, Base + 172, bit32.bxor(A, C)); buffer.writeu32(Target, Base + 204, bit32.bxor(A, B)); local X = bit32.bxor(C, D); buffer.writeu32(Target, Base + 60, X); buffer.writeu32(Target, Base + 188, bit32.bxor(A, X)); X = bit32.bxor(B, X); buffer.writeu32(Target, Base + 124, X); buffer.writeu32(Target, Base + 252, bit32.bxor(A, X)); X = bit32.bxor(B, D); buffer.writeu32(Target, Base + 92, X); buffer.writeu32(Target, Base + 220, bit32.bxor(A, X)); X = bit32.bxor(B, C); buffer.writeu32(Target, Base + 108, X); buffer.writeu32(Target, Base + 236, bit32.bxor(A, X)) end
	end
	-- stylua: ignore end
	NibbleTablesReady = true
	return Target
end

@native
local function BuildByteTables(): buffer
	local Nibbles: buffer = if NibbleTablesReady then NibbleTables :: buffer else BuildNibbleTables()
	local Bytes = ByteTables
	if not Bytes then
		Bytes = buffer.create(65536)
		ByteTables = Bytes
	end
	local TargetBytes: buffer = Bytes :: buffer
	-- stylua: ignore start
	for Position = 0, 15 do
		local HighBase = bit32.lshift(Position, 9)
		local LowBase = bit32.bor(HighBase + 256, 0)
		local OutBase = bit32.lshift(Position, 12)
		buffer.copy(TargetBytes, OutBase, Nibbles, LowBase, 256)
		for High = 1, 15 do
			local HighOffset = bit32.bor(HighBase + bit32.lshift(High, 4), 0)
			local A0 = buffer.readu32(Nibbles, HighOffset)
			local A1 = buffer.readu32(Nibbles, bit32.bor(HighOffset + 4, 0))
			local A2 = buffer.readu32(Nibbles, bit32.bor(HighOffset + 8, 0))
			local A3 = buffer.readu32(Nibbles, bit32.bor(HighOffset + 12, 0))
			local Target = bit32.bor(OutBase + bit32.lshift(High, 8), 0)
			for Low = 0, 128, 128 do
				local LowOffset = bit32.bor(LowBase + Low, 0)
				local Entry = bit32.bor(Target + Low, 0)
				buffer.writeu32(TargetBytes, Entry, bit32.bxor(A0, buffer.readu32(Nibbles, LowOffset))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 4, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 4, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 8, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 8, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 12, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 12, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 16, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 16, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 20, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 20, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 24, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 24, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 28, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 28, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 32, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 32, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 36, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 36, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 40, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 40, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 44, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 44, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 48, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 48, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 52, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 52, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 56, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 56, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 60, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 60, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 64, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 64, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 68, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 68, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 72, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 72, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 76, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 76, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 80, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 80, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 84, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 84, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 88, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 88, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 92, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 92, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 96, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 96, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 100, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 100, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 104, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 104, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 108, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 108, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 112, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 112, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 116, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 116, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 120, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 120, 0)))); buffer.writeu32(TargetBytes, bit32.bor(Entry + 124, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 124, 0))))
			end
		end
	end
	-- stylua: ignore end
	ByteTablesReady = true
	return TargetBytes
end

@native
local function GhashShoup4(M: buffer, Data: buffer, Offset: number, Length: number): ()
	local State: buffer = GHASH_STATE
	local R4: buffer = REDUCE4
	-- stylua: ignore start
	for Position = Offset, Offset + Length - 16, 16 do
		buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Data, Position)))
		buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Data, Position + 4)))
		buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Data, Position + 8)))
		buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Data, Position + 12)))
		local Z0, Z1, Z2, Z3 = 0, 0, 0, 0
		for I = 14, 0, -2 do
			do
				local B = buffer.readu8(State, I + 1); local R = buffer.readu16(R4, bit32.lshift(bit32.band(Z3, 0xf), 1))
				Z3 = bit32.bor(bit32.rshift(Z3, 4), bit32.lshift(Z2, 28)); Z2 = bit32.bor(bit32.rshift(Z2, 4), bit32.lshift(Z1, 28)); Z1 = bit32.bor(bit32.rshift(Z1, 4), bit32.lshift(Z0, 28)); Z0 = bit32.bxor(bit32.rshift(Z0, 4), bit32.lshift(R, 16))
				local Off = bit32.lshift(bit32.band(B, 0xf), 4); Z0 = bit32.bxor(Z0, buffer.readu32(M, Off)); Z1 = bit32.bxor(Z1, buffer.readu32(M, bit32.bor(Off + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(M, bit32.bor(Off + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(M, bit32.bor(Off + 12, 0)))
				R = buffer.readu16(R4, bit32.lshift(bit32.band(Z3, 0xf), 1))
				Z3 = bit32.bor(bit32.rshift(Z3, 4), bit32.lshift(Z2, 28)); Z2 = bit32.bor(bit32.rshift(Z2, 4), bit32.lshift(Z1, 28)); Z1 = bit32.bor(bit32.rshift(Z1, 4), bit32.lshift(Z0, 28)); Z0 = bit32.bxor(bit32.rshift(Z0, 4), bit32.lshift(R, 16))
				Off = bit32.band(B, 0xf0); Z0 = bit32.bxor(Z0, buffer.readu32(M, Off)); Z1 = bit32.bxor(Z1, buffer.readu32(M, bit32.bor(Off + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(M, bit32.bor(Off + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(M, bit32.bor(Off + 12, 0)))
			end
			do
				local B = buffer.readu8(State, I); local R = buffer.readu16(R4, bit32.lshift(bit32.band(Z3, 0xf), 1))
				Z3 = bit32.bor(bit32.rshift(Z3, 4), bit32.lshift(Z2, 28)); Z2 = bit32.bor(bit32.rshift(Z2, 4), bit32.lshift(Z1, 28)); Z1 = bit32.bor(bit32.rshift(Z1, 4), bit32.lshift(Z0, 28)); Z0 = bit32.bxor(bit32.rshift(Z0, 4), bit32.lshift(R, 16))
				local Off = bit32.lshift(bit32.band(B, 0xf), 4); Z0 = bit32.bxor(Z0, buffer.readu32(M, Off)); Z1 = bit32.bxor(Z1, buffer.readu32(M, bit32.bor(Off + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(M, bit32.bor(Off + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(M, bit32.bor(Off + 12, 0)))
				R = buffer.readu16(R4, bit32.lshift(bit32.band(Z3, 0xf), 1))
				Z3 = bit32.bor(bit32.rshift(Z3, 4), bit32.lshift(Z2, 28)); Z2 = bit32.bor(bit32.rshift(Z2, 4), bit32.lshift(Z1, 28)); Z1 = bit32.bor(bit32.rshift(Z1, 4), bit32.lshift(Z0, 28)); Z0 = bit32.bxor(bit32.rshift(Z0, 4), bit32.lshift(R, 16))
				Off = bit32.band(B, 0xf0); Z0 = bit32.bxor(Z0, buffer.readu32(M, Off)); Z1 = bit32.bxor(Z1, buffer.readu32(M, bit32.bor(Off + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(M, bit32.bor(Off + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(M, bit32.bor(Off + 12, 0)))
			end
		end
		buffer.writeu32(State, 0, bit32.byteswap(Z0))
		buffer.writeu32(State, 4, bit32.byteswap(Z1))
		buffer.writeu32(State, 8, bit32.byteswap(Z2))
		buffer.writeu32(State, 12, bit32.byteswap(Z3))
	end
	-- stylua: ignore end
end

@native
local function GhashNibbles(T: buffer, Data: buffer, Offset: number, Length: number): ()
	local State: buffer = GHASH_STATE
	-- stylua: ignore start
	for Position = Offset, Offset + Length - 16, 16 do
		buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Data, Position)))
		buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Data, Position + 4)))
		buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Data, Position + 8)))
		buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Data, Position + 12)))
		local B = buffer.readu8(State, 0); local H = bit32.band(B, 0xf0)
		local Z0 = buffer.readu32(T, H); local Z1 = buffer.readu32(T, bit32.bor(H + 4, 0)); local Z2 = buffer.readu32(T, bit32.bor(H + 8, 0)); local Z3 = buffer.readu32(T, bit32.bor(H + 12, 0))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 256); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 1); H = bit32.bor(bit32.band(B, 0xf0), 512); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 768); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 2); H = bit32.bor(bit32.band(B, 0xf0), 1024); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 1280); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 3); H = bit32.bor(bit32.band(B, 0xf0), 1536); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 1792); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 4); H = bit32.bor(bit32.band(B, 0xf0), 2048); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 2304); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 5); H = bit32.bor(bit32.band(B, 0xf0), 2560); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 2816); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 6); H = bit32.bor(bit32.band(B, 0xf0), 3072); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 3328); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 7); H = bit32.bor(bit32.band(B, 0xf0), 3584); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 3840); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 8); H = bit32.bor(bit32.band(B, 0xf0), 4096); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 4352); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 9); H = bit32.bor(bit32.band(B, 0xf0), 4608); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 4864); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 10); H = bit32.bor(bit32.band(B, 0xf0), 5120); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 5376); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 11); H = bit32.bor(bit32.band(B, 0xf0), 5632); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 5888); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 12); H = bit32.bor(bit32.band(B, 0xf0), 6144); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 6400); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 13); H = bit32.bor(bit32.band(B, 0xf0), 6656); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 6912); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 14); H = bit32.bor(bit32.band(B, 0xf0), 7168); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 7424); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 15); H = bit32.bor(bit32.band(B, 0xf0), 7680); Z0 = bit32.bxor(Z0, buffer.readu32(T, H)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 7936)
		buffer.writeu32(State, 0, bit32.bxor(Z0, buffer.readu32(T, H))); buffer.writeu32(State, 4, bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))); buffer.writeu32(State, 8, bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))); buffer.writeu32(State, 12, bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0))))
	end
	-- stylua: ignore end
end

@native
local function GhashBytes(T: buffer, Data: buffer, Offset: number, Length: number): ()
	local State: buffer = GHASH_STATE
	local End = Offset + Length
	buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Data, Offset)))
	buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Data, Offset + 4)))
	buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Data, Offset + 8)))
	buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Data, Offset + 12)))
	-- stylua: ignore start
	for Position = Offset + 16, End - 16, 16 do
		local E = bit32.lshift(buffer.readu8(State, 0), 4)
		local Z0 = buffer.readu32(T, E); local Z1 = buffer.readu32(T, bit32.bor(E + 4, 0)); local Z2 = buffer.readu32(T, bit32.bor(E + 8, 0)); local Z3 = buffer.readu32(T, bit32.bor(E + 12, 0))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 1), 4), 4096); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 2), 4), 8192); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 3), 4), 12288); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 4), 4), 16384); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 5), 4), 20480); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 6), 4), 24576); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 7), 4), 28672); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 8), 4), 32768); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 9), 4), 36864); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 10), 4), 40960); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 11), 4), 45056); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 12), 4), 49152); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 13), 4), 53248); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 14), 4), 57344); Z0 = bit32.bxor(Z0, buffer.readu32(T, E)); Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))); Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))); Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 15), 4), 61440)
		buffer.writeu32(State, 0, bit32.bxor(bit32.bxor(Z0, buffer.readu32(T, E)), buffer.readu32(Data, Position))); buffer.writeu32(State, 4, bit32.bxor(bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))), buffer.readu32(Data, Position + 4))); buffer.writeu32(State, 8, bit32.bxor(bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))), buffer.readu32(Data, Position + 8))); buffer.writeu32(State, 12, bit32.bxor(bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0))), buffer.readu32(Data, Position + 12)))
	end
	local E = bit32.lshift(buffer.readu8(State, 0), 4)
	local Z0 = buffer.readu32(T, E)
local Z1 = buffer.readu32(T, bit32.bor(E + 4, 0))
local Z2 = buffer.readu32(T, bit32.bor(E + 8, 0))
local Z3 = buffer.readu32(T, bit32.bor(E + 12, 0))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 1), 4), 4096)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 2), 4), 8192)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 3), 4), 12288)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 4), 4), 16384)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 5), 4), 20480)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 6), 4), 24576)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 7), 4), 28672)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 8), 4), 32768)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 9), 4), 36864)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 10), 4), 40960)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 11), 4), 45056)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 12), 4), 49152)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 13), 4), 53248)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 14), 4), 57344)
Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
	E = bit32.bor(bit32.lshift(buffer.readu8(State, 15), 4), 61440)
	buffer.writeu32(State, 0, bit32.bxor(Z0, buffer.readu32(T, E)))
buffer.writeu32(State, 4, bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))))
buffer.writeu32(State, 8, bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))))
buffer.writeu32(State, 12, bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0))))
	-- stylua: ignore end
end

@native
local function KeySetup(Key: buffer, KeyLength: number): (number, boolean, buffer)
	local Pair01: buffer = Pair01Table or BuildPair01()
	local CacheKey: buffer = CACHE_KEY
	if CacheLength == KeyLength then
		local Difference = bit32.bor(
			bit32.bxor(buffer.readu32(Key, 0), buffer.readu32(CacheKey, 0)),
			bit32.bxor(buffer.readu32(Key, 4), buffer.readu32(CacheKey, 4)),
			bit32.bxor(buffer.readu32(Key, 8), buffer.readu32(CacheKey, 8)),
			bit32.bxor(buffer.readu32(Key, 12), buffer.readu32(CacheKey, 12))
		)
		if KeyLength >= 24 then
			Difference = bit32.bor(
				Difference,
				bit32.bxor(buffer.readu32(Key, 16), buffer.readu32(CacheKey, 16)),
				bit32.bxor(buffer.readu32(Key, 20), buffer.readu32(CacheKey, 20))
			)
			if KeyLength == 32 then
				Difference = bit32.bor(
					Difference,
					bit32.bxor(buffer.readu32(Key, 24), buffer.readu32(CacheKey, 24)),
					bit32.bxor(buffer.readu32(Key, 28), buffer.readu32(CacheKey, 28))
				)
			end
		end
		if Difference == 0 then
			return CacheRounds, true, Pair01
		end
	end

	local Rounds = if KeyLength == 16 then 10 elseif KeyLength == 24 then 12 else 14
	ExpandKeySchedule(Key, KeyLength, ROUND_KEYS)
	buffer.copy(STATE_AND_KEYS, 64, ROUND_KEYS, 48, 192)
	PrepareRound1(0, 0, 0)
	XorBlockWithP(Rounds, Pair01, ZERO_BLOCK, HASH_KEY, 0, 0)
	Shoup4Ready = false
	NibbleTablesReady = false
	ByteTablesReady = false
	buffer.copy(CacheKey, 0, Key, 0, KeyLength)
	CacheLength = KeyLength
	CacheRounds = Rounds

	return Rounds, false, Pair01
end

@native
local function PrepareLengthBlock(Block: buffer, Offset: number, FirstBytes: number, SecondBytes: number): ()
	local FirstBits = FirstBytes * 8
	local SecondBits = SecondBytes * 8
	buffer.writeu32(Block, Offset, bit32.byteswap(math.floor(FirstBits * 2 ^ -32)))
	buffer.writeu32(Block, Offset + 4, bit32.byteswap(bit32.bor(FirstBits, 0)))
	buffer.writeu32(Block, Offset + 8, bit32.byteswap(math.floor(SecondBits * 2 ^ -32)))
	buffer.writeu32(Block, Offset + 12, bit32.byteswap(bit32.bor(SecondBits, 0)))
end

@native
local function SelectGhash(CacheHit: boolean, TotalLength: number): (GhashBlockFn, buffer)
	if ByteTablesReady then
		return GhashBytes, ByteTables :: buffer
	end
	if CacheHit or TotalLength >= BYTE_TABLE_THRESHOLD then
		return GhashBytes, BuildByteTables()
	end
	if TotalLength >= NIBBLE_THRESHOLD then
		return GhashNibbles, if NibbleTablesReady then NibbleTables :: buffer else BuildNibbleTables()
	end
	return GhashShoup4, if Shoup4Ready then SHOUP4_TABLE else BuildShoup4()
end

@native
local function PrepareCounterSlow(IV: buffer, IVLength: number): (number, number, number, number)
	local State: buffer = GHASH_STATE
	local Block: buffer = GHASH_BLOCK
	ZeroBlock(State)
	local Tail = bit32.band(IVLength, 15)
	local Full = IVLength - Tail
	local TailLen = 16
	if Tail > 0 then
		ZeroBlock(Block)
		buffer.copy(Block, 0, IV, Full, Tail)
		PrepareLengthBlock(Block, 16, 0, IVLength)
		TailLen = 32
	else
		PrepareLengthBlock(Block, 0, 0, IVLength)
	end

	local HashBlocks, Table = SelectGhash(false, IVLength)
	if Full > 0 then
		HashBlocks(Table, IV, 0, Full)
	end
	HashBlocks(Table, Block, 0, TailLen)

	return buffer.readu32(State, 0),
		buffer.readu32(State, 4),
		buffer.readu32(State, 8),
		bit32.byteswap(buffer.readu32(State, 12))
end

@native
local function AuthenticationTagInto(
	Output: buffer,
	Rounds: number,
	Pair01: buffer,
	CacheHit: boolean,
	AAD: buffer?,
	AADLength: number,
	Ciphertext: buffer,
	CiphertextLength: number,
	Counter: number
): ()
	local State: buffer = GHASH_STATE
	local Block: buffer = GHASH_BLOCK
	ZeroBlock(State)

	local HashBlocks, Table = SelectGhash(CacheHit, AADLength + CiphertextLength)
	if AAD and AADLength > 0 then
		local AADTail = bit32.band(AADLength, 15)
		local AADFull = AADLength - AADTail
		if AADFull > 0 then
			HashBlocks(Table, AAD, 0, AADFull)
		end
		if AADTail > 0 then
			ZeroBlock(Block)
			buffer.copy(Block, 0, AAD, AADFull, AADTail)
			HashBlocks(Table, Block, 0, 16)
		end
	end

	local Tail = bit32.band(CiphertextLength, 15)
	local Full = CiphertextLength - Tail
	if Full > 0 then
		HashBlocks(Table, Ciphertext, 0, Full)
	end
	local TailLen = 16
	if Tail > 0 then
		ZeroBlock(Block)
		buffer.copy(Block, 0, Ciphertext, Full, Tail)
		PrepareLengthBlock(Block, 16, AADLength, CiphertextLength)
		TailLen = 32
	else
		PrepareLengthBlock(Block, 0, AADLength, CiphertextLength)
	end
	HashBlocks(Table, Block, 0, TailLen)

	XorBlockWithP(Rounds, Pair01, State, Output, 0, Counter)
end

@native
function AES.Encrypt(Plaintext: buffer, Key: buffer, IV: buffer, AAD: buffer?): (buffer, buffer)
	if
		typeof(Key) ~= "buffer"
		or typeof(IV) ~= "buffer"
		or typeof(Plaintext) ~= "buffer"
		or (AAD ~= nil and typeof(AAD) ~= "buffer")
	then
		error(FormatEncryptTypeError(Plaintext, Key, IV, AAD), 2)
	end

	local KeyLength: number = buffer.len(Key)
	local IVLength: number = buffer.len(IV)
	if (KeyLength ~= 16 and KeyLength ~= 24 and KeyLength ~= 32) or IVLength < MIN_IV_LENGTH then
		error(FormatEncryptLengthError(KeyLength, IVLength), 2)
	end

	local Rounds, CacheHit, Pair01 = KeySetup(Key, KeyLength)
	local J0, J1, J2, Counter
	if IVLength == 12 then
		J0 = buffer.readu32(IV, 0)
		J1 = buffer.readu32(IV, 4)
		J2 = buffer.readu32(IV, 8)
		Counter = 1
	else
		J0, J1, J2, Counter = PrepareCounterSlow(IV, IVLength)
	end
	PrepareRound1(J0, J1, J2)

	local AADLength = if AAD then buffer.len(AAD) else 0
	local PlainLength: number = buffer.len(Plaintext)
	local Ciphertext = buffer.create(PlainLength)
	if PlainLength > 0 then
		CtrWithP(Rounds, Pair01, Plaintext, Ciphertext, PlainLength, bit32.bor(Counter + 1, 0))
	end

	local Tag = buffer.create(16)
	AuthenticationTagInto(Tag, Rounds, Pair01, CacheHit, AAD, AADLength, Ciphertext, PlainLength, Counter)

	return Ciphertext, Tag
end

@native
function AES.Decrypt(Ciphertext: buffer, Key: buffer, IV: buffer, Tag: buffer, AAD: buffer?): buffer?
	local KeyLength: number = if typeof(Key) == "buffer" then buffer.len(Key) else 0
	if KeyLength ~= 16 and KeyLength ~= 24 and KeyLength ~= 32 then
		error(FormatKeyError(Key), 2)
	end

	if
		typeof(Ciphertext) ~= "buffer"
		or typeof(IV) ~= "buffer"
		or typeof(Tag) ~= "buffer"
		or (AAD ~= nil and typeof(AAD) ~= "buffer")
	then
		return nil
	end

	local IVLength: number = buffer.len(IV)
	if IVLength < MIN_IV_LENGTH or buffer.len(Tag) ~= 16 then
		return nil
	end

	local Rounds, CacheHit, Pair01 = KeySetup(Key, KeyLength)
	local J0, J1, J2, Counter
	if IVLength == 12 then
		J0 = buffer.readu32(IV, 0)
		J1 = buffer.readu32(IV, 4)
		J2 = buffer.readu32(IV, 8)
		Counter = 1
	else
		J0, J1, J2, Counter = PrepareCounterSlow(IV, IVLength)
	end
	PrepareRound1(J0, J1, J2)

	local AADLength = if AAD then buffer.len(AAD) else 0
	local CipherLength: number = buffer.len(Ciphertext)
	local ComputedTag: buffer = KEYSTREAM
	AuthenticationTagInto(ComputedTag, Rounds, Pair01, CacheHit, AAD, AADLength, Ciphertext, CipherLength, Counter)

	local Diff = bit32.bor(
		bit32.bxor(buffer.readu32(Tag, 0), buffer.readu32(ComputedTag, 0)),
		bit32.bxor(buffer.readu32(Tag, 4), buffer.readu32(ComputedTag, 4)),
		bit32.bxor(buffer.readu32(Tag, 8), buffer.readu32(ComputedTag, 8)),
		bit32.bxor(buffer.readu32(Tag, 12), buffer.readu32(ComputedTag, 12))
	)
	if Diff ~= 0 then
		return nil
	end

	local Plaintext = buffer.create(CipherLength)
	if CipherLength > 0 then
		CtrWithP(Rounds, Pair01, Ciphertext, Plaintext, CipherLength, bit32.bor(Counter + 1, 0))
	end

	return Plaintext
end

local function ClearCaches(): ()
	buffer.fill(ROUND_KEYS, 0, 0)
	buffer.fill(CACHE_KEY, 0, 0)
	buffer.fill(HASH_KEY, 0, 0)
	buffer.fill(SHOUP4_TABLE, 0, 0)
	buffer.fill(GHASH_STATE, 0, 0)
	buffer.fill(GHASH_BLOCK, 0, 0)
	buffer.fill(STATE_AND_KEYS, 0, 0)
	buffer.fill(PAGE_CTX, 0, 0)
	buffer.fill(KEYSTREAM, 0, 0)
	local Nibbles = NibbleTables
	if Nibbles then
		buffer.fill(Nibbles, 0, 0)
	end
	local Bytes = ByteTables
	if Bytes then
		buffer.fill(Bytes, 0, 0)
	end
	Shoup4Ready = false
	NibbleTablesReady = false
	ByteTablesReady = false
	CacheLength = 0
end

Caches.Register(ClearCaches)

return table.freeze(AES)
