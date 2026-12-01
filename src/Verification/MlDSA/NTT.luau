--[=[
	Number Theoretic Transform (NTT) for ML-DSA

	Implements forward and inverse NTT over Z_q[X]/(X^256 + 1) with
	q = 8380417 using precomputed signed root tables.

	Example usage:
		local Poly = buffer.create(256 * 4)
		NTT.ForwardNTTWithOffset(Poly, 0)
		NTT.InverseNTTWithOffset(Poly, 0)
--]=]

--!strict
--!optimize 2

local Q = 8380417
local INV_N = -32736
local INV_Q = 1 / Q
local BIAS = 2 ^ -24
local IZ01_SCALED = 46690
local IZ03_INVN = 3422587
local IZ02_INVN = 3357099

local NZ01 = -3572223
local NZ02 = 3765607
local NZ03 = 3761513
local NZ04 = -3201494
local NZ05 = -2883726
local NZ06 = -3145678
local NZ07 = -3201430
local NZ08 = -601683
local NZ09 = 3542485
local NZ10 = 2682288
local NZ11 = 2129892
local NZ12 = 3764867
local NZ13 = -1005239
local NZ14 = 557458
local NZ15 = -1221177
local IZ04 = 3201494
local IZ05 = 2883726
local IZ06 = 3145678
local IZ07 = 3201430
local IZ08 = 601683
local IZ09 = -3542485
local IZ10 = -2682288
local IZ11 = -2129892
local IZ12 = -3764867
local IZ13 = 1005239
local IZ14 = -557458
local IZ15 = 1221177

local ZETA_FWD_PACKED: buffer = buffer.fromstring("\147\146\204\255\042\247\054\000\030\145\048\000\241\227\046\000\z
	\185\126\019\000\047\201\215\255\239\198\058\000\217\006\000\000\z
	\196\119\226\255\059\107\215\255\238\200\233\255\056\152\040\000\z
	\253\213\228\255\244\024\255\255\120\078\042\000\198\058\231\255\z
	\198\031\032\000\113\247\224\255\002\059\036\000\109\014\008\000\z
	\141\035\214\255\255\013\247\255\221\255\017\000\179\000\194\255\z
	\063\209\041\000\114\070\201\255\076\213\063\000\233\210\206\255\z
	\224\094\208\255\116\209\251\255\035\010\018\000\168\084\001\000\z
	\255\183\009\000\134\126\195\255\247\159\195\255\179\245\220\255\z
	\077\224\205\255\174\072\199\255\023\192\007\000\211\223\237\255\z
	\226\001\228\255\068\015\011\000\062\109\030\000\121\137\022\000\z
	\067\252\217\255\007\066\021\000\210\163\040\000\094\136\208\255\z
	\162\016\032\000\180\072\038\000\086\242\030\000\162\144\029\000\z
	\211\198\197\255\092\147\255\255\013\141\012\000\213\102\015\000\z
	\127\141\218\255\151\203\225\255\150\093\024\000\048\159\195\255\z
	\151\162\198\255\055\189\060\000\051\051\039\000\093\075\026\000\z
	\170\166\024\000\078\193\017\000\199\150\204\255\218\150\230\255\z
	\250\013\225\255\137\114\230\255\247\135\056\000\195\178\017\000\z
	\155\229\042\000\155\120\210\255\244\017\239\255\136\114\063\000\z
	\095\073\230\255\120\245\203\255\006\222\040\000\140\125\198\255\z
	\226\208\201\255\052\180\009\000\178\045\252\255\175\136\218\255\z
	\186\103\040\000\212\236\045\000\142\074\046\000\244\041\005\000\z
	\245\076\063\000\117\222\039\000\247\143\244\255\222\097\061\000\z
	\166\056\202\255\164\003\006\000\237\043\014\000\002\081\023\000\z
	\089\093\007\000\186\135\017\000\168\204\210\255\168\187\192\255\z
	\212\243\228\255\042\118\033\000\144\165\229\255\057\110\036\000\z
	\154\227\200\255\088\231\251\255\088\120\207\255\132\168\222\255\z
	\050\170\047\000\065\137\222\255\155\003\220\255\230\165\044\000\z
	\253\001\250\255\020\255\045\000\078\050\026\000\051\096\249\255\z
	\044\183\016\000\052\127\202\255\157\094\247\255\216\150\002\000\z
	\236\146\037\000\017\031\205\255\178\045\057\000\035\009\035\000\z
	\103\235\018\000\241\109\197\255\028\195\048\000\036\084\040\000\z
	\046\035\019\000\127\207\255\255\020\254\028\000\205\017\244\255\z
	\214\214\244\255\242\232\239\255\221\225\053\000\157\159\004\000\z
	\085\165\060\000\035\149\057\000\238\082\010\000\021\157\031\000\z
	\211\172\194\255\231\108\192\255\129\197\202\255\230\084\030\000\z
	\192\054\207\255\203\191\045\000\011\042\002\000\043\163\254\255\z
	\122\088\038\000\116\083\235\255\118\091\009\000\203\001\236\255\z
	\029\038\222\255\214\082\051\000\096\071\003\000\119\062\244\255\z
	\160\173\247\255\153\209\255\255\209\011\195\255\149\233\020\000\z
	\151\233\209\255\128\157\235\255\244\119\049\000\018\230\032\000\z
	\121\126\026\000\143\151\003\000\022\104\206\255\089\184\049\000\z
	\012\000\249\255\054\172\226\255\004\166\061\000\059\005\203\255\z
	\104\029\031\000\186\080\227\255\183\129\243\255\107\192\222\255\z
	\241\192\007\000\010\141\247\255\234\156\208\255\240\213\016\000\z
	\036\088\052\000\016\224\242\255\044\220\253\255\168\026\023\000\z
	\028\191\206\255\029\028\052\000\115\216\026\000\203\164\216\255\z
	\039\072\027\000\207\131\219\255\121\152\221\255\198\058\231\255\z
	\198\031\032\000\254\196\219\255\113\247\224\255\001\242\008\000\z
	\035\000\238\255\109\014\008\000\141\035\214\255\092\147\255\255\z
	\013\141\012\000\127\141\218\255\043\153\240\255\048\159\195\255\z
	\151\162\198\255\105\052\030\000\106\162\231\255\119\040\026\000\z
	\128\134\243\255\062\117\201\255\094\034\053\000\125\044\192\255\z
	\208\041\236\255\049\245\219\255\135\118\233\255\062\109\030\000\z
	\189\003\038\000\249\189\234\255\023\192\007\000\211\223\237\255\z
	\188\240\244\255\226\001\228\255\226\208\201\255\052\180\009\000\z
	\175\136\218\255\078\210\003\000\120\245\203\255\161\182\025\000\z
	\250\033\215\255\116\130\057\000\223\113\037\000\246\082\057\000\z
	\073\118\226\255\210\228\235\255\203\142\037\000\076\083\046\000\z
	\108\122\009\000\114\181\209\255\012\214\250\255\186\103\040\000\z
	\212\236\045\000\139\033\216\255\245\076\063\000\009\112\011\000\z
	\034\158\194\255\056\152\040\000\253\213\228\255\120\078\042\000\z
	\012\231\000\000\196\119\226\255\039\249\255\255\197\148\040\000\z
	\018\055\022\000\238\073\022\000\004\205\229\255\027\186\195\255\z
	\032\136\059\000\091\072\237\255\248\164\044\000\170\124\051\000\z
	\055\189\060\000\051\051\039\000\086\089\231\255\093\075\026\000\z
	\038\105\025\000\006\242\030\000\078\193\017\000\199\150\204\255\z
	\255\183\009\000\134\126\195\255\221\245\237\255\088\171\254\255\z
	\179\245\220\255\009\096\060\000\179\031\050\000\082\183\056\000\z
	\188\049\246\255\094\202\211\255\034\182\048\000\160\178\020\000\z
	\053\165\213\255\134\241\040\000\092\153\213\255\047\244\060\000\z
	\153\209\255\255\107\022\235\255\105\022\046\000\214\082\051\000\z
	\096\071\003\000\096\082\008\000\119\062\244\255\178\045\057\000\z
	\035\009\035\000\241\109\197\255\153\020\237\255\046\035\019\000\z
	\127\207\255\255\228\060\207\255\220\171\215\255\182\075\201\255\z
	\056\127\008\000\109\014\059\000\111\022\203\255\134\074\035\000\z
	\037\008\246\255\101\254\248\255\022\099\047\000\016\042\239\255\z
	\241\192\007\000\010\141\247\255\240\031\013\000\036\088\052\000\z
	\212\035\002\000\088\229\232\255\042\118\033\000\144\165\229\255\z
	\088\068\063\000\044\012\027\000\154\227\200\255\199\145\219\255\z
	\168\024\004\000\168\135\048\000\151\246\042\000\218\131\044\000\z
	\110\073\028\000\140\082\005\000\088\255\250\255\023\110\015\000\z
	\217\019\220\255\132\168\222\255\050\170\047\000\101\252\035\000\z
	\065\137\222\255\236\000\210\255\178\205\229\255\230\165\044\000\z
	\253\001\250\255\116\083\235\255\118\091\009\000\029\038\222\255\z
	\053\254\019\000\011\042\002\000\053\064\210\255\213\092\001\000\z
	\134\167\217\255\213\216\034\000\043\014\051\000\112\091\028\000\z
	\125\187\197\255\051\171\226\255\202\222\221\255\123\158\026\000\z
	\099\096\251\255\221\225\053\000\171\090\195\255\221\106\198\255\z
	\020\254\028\000\205\017\244\255\014\023\016\000\214\214\244\255\z
	\004\166\061\000\059\005\203\255\244\255\006\000\202\083\029\000\z
	\186\080\227\255\152\226\224\255\073\126\012\000\149\063\033\000")

local ZETA_INV_PACKED: buffer = buffer.fromstring("\042\041\011\000\242\232\239\255\051\238\011\000\236\001\227\255\z
	\035\149\057\000\085\165\060\000\035\030\202\255\157\159\004\000\z
	\133\097\229\255\054\033\034\000\205\084\029\000\131\068\058\000\z
	\149\063\033\000\073\126\012\000\152\226\224\255\186\080\227\255\z
	\202\083\029\000\244\255\006\000\059\005\203\255\004\166\061\000\z
	\144\164\227\255\213\241\204\255\043\039\221\255\238\025\223\255\z
	\012\136\206\255\003\254\005\000\026\090\211\255\078\050\026\000\z
	\020\255\045\000\191\118\033\000\155\003\220\255\206\085\208\255\z
	\124\087\033\000\039\236\035\000\233\145\240\255\168\000\005\000\z
	\116\173\250\255\134\167\217\255\213\092\001\000\053\064\210\255\z
	\011\042\002\000\053\254\019\000\029\038\222\255\118\091\009\000\z
	\116\083\235\255\146\182\227\255\038\124\211\255\105\009\213\255\z
	\235\098\224\255\211\172\194\255\168\026\023\000\044\220\253\255\z
	\220\167\203\255\016\224\242\255\246\114\008\000\015\063\248\255\z
	\240\213\016\000\234\156\208\255\155\001\007\000\219\247\009\000\z
	\122\181\220\255\145\233\052\000\168\135\048\000\168\024\004\000\z
	\199\145\219\255\154\227\200\255\044\012\027\000\088\068\063\000\z
	\144\165\229\255\042\118\033\000\147\241\196\255\200\128\247\255\z
	\074\180\054\000\019\212\241\255\092\252\249\255\137\193\011\000\z
	\160\173\247\255\160\184\252\255\042\173\204\255\151\233\209\255\z
	\149\233\020\000\103\046\000\000\209\011\195\255\164\102\042\000\z
	\122\014\215\255\203\090\042\000\096\077\235\255\220\171\215\255\z
	\228\060\207\255\127\207\255\255\046\035\019\000\153\020\237\255\z
	\241\109\197\255\035\009\035\000\178\045\057\000\222\073\207\255\z
	\162\053\044\000\068\206\009\000\052\127\202\255\044\183\016\000\z
	\057\105\051\000\178\062\238\255\250\013\225\255\218\150\230\255\z
	\163\180\229\255\170\166\024\000\205\204\216\255\201\066\195\255\z
	\086\131\204\255\008\091\211\255\165\183\018\000\224\119\196\255\z
	\082\183\056\000\179\031\050\000\009\096\060\000\179\245\220\255\z
	\088\171\254\255\221\245\237\255\134\126\195\255\255\183\009\000\z
	\229\069\060\000\252\050\026\000\018\182\233\255\142\185\054\000\z
	\193\046\214\255\222\097\061\000\247\143\244\255\011\179\192\255\z
	\117\222\039\000\044\019\210\255\070\152\215\255\244\041\005\000\z
	\142\074\046\000\148\133\246\255\180\172\209\255\053\113\218\255\z
	\046\027\020\000\018\055\022\000\197\148\040\000\039\249\255\255\z
	\196\119\226\255\012\231\000\000\120\078\042\000\253\213\228\255\z
	\056\152\040\000\183\137\029\000\010\173\198\255\033\142\218\255\z
	\214\008\201\255\030\145\048\000\030\254\027\000\068\015\011\000\z
	\045\032\018\000\233\063\248\255\007\066\021\000\067\252\217\255\z
	\194\146\225\255\121\137\022\000\207\010\036\000\048\214\019\000\z
	\131\211\063\000\162\221\202\255\116\130\057\000\250\033\215\255\z
	\161\182\025\000\120\245\203\255\078\210\003\000\175\136\218\255\z
	\052\180\009\000\226\208\201\255\194\138\054\000\128\121\012\000\z
	\137\215\229\255\009\120\199\255\195\178\017\000\115\220\041\000\z
	\147\241\247\255\221\255\017\000\255\013\247\255\143\008\031\000\z
	\002\059\036\000\058\224\223\255\058\197\024\000\135\103\034\000\z
	\049\124\036\000\217\183\228\255\053\091\039\000\106\162\231\255\z
	\105\052\030\000\151\162\198\255\048\159\195\255\043\153\240\255\z
	\127\141\218\255\013\141\012\000\092\147\255\255\141\039\229\255\z
	\227\227\203\255\228\064\049\000\162\016\032\000\094\136\208\255\z
	\149\063\033\000\073\126\012\000\070\175\028\000\152\226\224\255\z
	\197\250\052\000\252\089\194\255\202\083\029\000\244\255\006\000\z
	\167\071\206\255\234\151\049\000\113\104\252\255\135\129\229\255\z
	\168\026\023\000\044\220\253\255\016\224\242\255\036\088\052\000\z
	\240\213\016\000\234\156\208\255\010\141\247\255\241\192\007\000\z
	\238\025\223\255\012\136\206\255\128\098\020\000\147\241\196\255\z
	\200\128\247\255\227\217\033\000\053\254\019\000\138\164\246\255\z
	\140\172\020\000\134\167\217\255\213\092\001\000\245\213\253\255\z
	\053\064\210\255\064\201\048\000\026\171\225\255\127\058\053\000\z
	\025\147\063\000\151\233\209\255\149\233\020\000\209\011\195\255\z
	\153\209\255\255\160\173\247\255\119\062\244\255\096\071\003\000\z
	\214\082\051\000\045\083\061\000\235\098\224\255\018\173\245\255\z
	\162\053\044\000\034\182\048\000\129\048\000\000\210\220\236\255\z
	\220\171\215\255\228\060\207\255\015\146\058\000\153\020\237\255\z
	\221\246\220\255\078\210\198\255\239\224\050\000\020\109\218\255\z
	\040\105\253\255\099\161\008\000\035\149\057\000\085\165\060\000\z
	\157\159\004\000\221\225\053\000\242\232\239\255\214\214\244\255\z
	\205\017\244\255\020\254\028\000\204\128\053\000\212\072\239\255\z
	\205\159\006\000\213\241\204\255\112\091\028\000\168\135\048\000\z
	\168\024\004\000\102\028\055\000\199\145\219\255\112\090\026\000\z
	\214\137\222\255\044\012\027\000\088\068\063\000\088\051\045\000\z
	\070\120\238\255\167\162\248\255\254\174\232\255\078\050\026\000\z
	\020\255\045\000\253\001\250\255\230\165\044\000\155\003\220\255\z
	\065\137\222\255\050\170\047\000\132\168\222\255\019\212\241\255\z
	\092\252\249\255\090\199\053\000\110\073\028\000\218\131\044\000\z
	\081\119\037\000\078\210\003\000\204\075\246\255\030\047\054\000\z
	\116\130\057\000\250\033\215\255\136\010\052\000\161\182\025\000\z
	\120\141\192\255\012\238\016\000\101\135\045\000\101\026\213\255\z
	\222\097\061\000\247\143\244\255\117\222\039\000\245\076\063\000\z
	\244\041\005\000\142\074\046\000\212\236\045\000\186\103\040\000\z
	\061\077\238\255\009\120\199\255\119\141\025\000\183\137\029\000\z
	\010\173\198\255\105\093\057\000\208\096\060\000\106\162\231\255\z
	\105\052\030\000\129\114\037\000\043\153\240\255\243\114\243\255\z
	\164\108\000\000\045\057\058\000\094\111\226\255\170\013\225\255\z
	\076\183\217\255\250\013\225\255\218\150\230\255\199\150\204\255\z
	\078\193\017\000\170\166\024\000\093\075\026\000\051\051\039\000\z
	\055\189\060\000\094\239\223\255\162\119\047\000\046\092\215\255\z
	\027\186\195\255\004\205\229\255\082\183\056\000\179\031\050\000\z
	\077\010\035\000\009\096\060\000\122\129\060\000\001\072\246\255\z
	\088\171\254\255\221\245\237\255\140\046\004\000\032\161\047\000\z
	\023\045\049\000\180\042\192\255\007\066\021\000\067\252\217\255\z
	\121\137\022\000\062\109\030\000\068\015\011\000\226\001\228\255\z
	\211\223\237\255\023\192\007\000\142\185\054\000\193\046\214\255\z
	\077\255\061\000\128\121\012\000\062\117\201\255\136\177\213\255\z
	\012\231\000\000\003\042\027\000\200\103\215\255\018\055\022\000\z
	\197\148\040\000\060\136\029\000\039\249\255\255\017\057\197\255\z
	\209\054\040\000\071\129\236\255\015\028\209\255\221\255\017\000\z
	\255\013\247\255\141\035\214\255\109\014\008\000\002\059\036\000\z
	\113\247\224\255\198\031\032\000\198\058\231\255\226\110\207\255\z
	\214\008\201\255\109\109\051\000\115\216\026\000\029\028\052\000")

local function ModQ(Value: number): number
	return Value - math.floor(Value * INV_Q + BIAS) * Q
end

local Ntt = {}

@native
function Ntt.ForwardNTTWithOffset(Poly: buffer, BaseOffset: number): ()
	local Zeta = ZETA_FWD_PACKED
	for Group = 0, 60, 4 do
		local Base = BaseOffset + Group
		local C00 = buffer.readu32(Poly, Base + 0); local C01 = buffer.readu32(Poly, Base + 64); local C02 = buffer.readu32(Poly, Base + 128); local C03 = buffer.readu32(Poly, Base + 192)
		local C04 = buffer.readu32(Poly, Base + 256); local C05 = buffer.readu32(Poly, Base + 320); local C06 = buffer.readu32(Poly, Base + 384); local C07 = buffer.readu32(Poly, Base + 448)
		local C08 = buffer.readu32(Poly, Base + 512); local C09 = buffer.readu32(Poly, Base + 576); local C10 = buffer.readu32(Poly, Base + 640); local C11 = buffer.readu32(Poly, Base + 704)
		local C12 = buffer.readu32(Poly, Base + 768); local C13 = buffer.readu32(Poly, Base + 832); local C14 = buffer.readu32(Poly, Base + 896); local C15 = buffer.readu32(Poly, Base + 960)
		do local Tmp = ModQ(C08 * NZ01); C08 = C00 - Tmp; C00 += Tmp end
		do local Tmp = ModQ(C09 * NZ01); C09 = C01 - Tmp; C01 += Tmp end
		do local Tmp = ModQ(C10 * NZ01); C10 = C02 - Tmp; C02 += Tmp end
		do local Tmp = ModQ(C11 * NZ01); C11 = C03 - Tmp; C03 += Tmp end
		do local Tmp = ModQ(C12 * NZ01); C12 = C04 - Tmp; C04 += Tmp end
		do local Tmp = ModQ(C13 * NZ01); C13 = C05 - Tmp; C05 += Tmp end
		do local Tmp = ModQ(C14 * NZ01); C14 = C06 - Tmp; C06 += Tmp end
		do local Tmp = ModQ(C15 * NZ01); C15 = C07 - Tmp; C07 += Tmp end
		do local Tmp = ModQ(C04 * NZ02); C04 = C00 - Tmp; C00 += Tmp end
		do local Tmp = ModQ(C05 * NZ02); C05 = C01 - Tmp; C01 += Tmp end
		do local Tmp = ModQ(C06 * NZ02); C06 = C02 - Tmp; C02 += Tmp end
		do local Tmp = ModQ(C07 * NZ02); C07 = C03 - Tmp; C03 += Tmp end
		do local Tmp = ModQ(C12 * NZ03); C12 = C08 - Tmp; C08 += Tmp end
		do local Tmp = ModQ(C13 * NZ03); C13 = C09 - Tmp; C09 += Tmp end
		do local Tmp = ModQ(C14 * NZ03); C14 = C10 - Tmp; C10 += Tmp end
		do local Tmp = ModQ(C15 * NZ03); C15 = C11 - Tmp; C11 += Tmp end
		do local Tmp = ModQ(C02 * NZ04); C02 = C00 - Tmp; C00 += Tmp end
		do local Tmp = ModQ(C03 * NZ04); C03 = C01 - Tmp; C01 += Tmp end
		do local Tmp = ModQ(C06 * NZ05); C06 = C04 - Tmp; C04 += Tmp end
		do local Tmp = ModQ(C07 * NZ05); C07 = C05 - Tmp; C05 += Tmp end
		do local Tmp = ModQ(C10 * NZ06); C10 = C08 - Tmp; C08 += Tmp end
		do local Tmp = ModQ(C11 * NZ06); C11 = C09 - Tmp; C09 += Tmp end
		do local Tmp = ModQ(C14 * NZ07); C14 = C12 - Tmp; C12 += Tmp end
		do local Tmp = ModQ(C15 * NZ07); C15 = C13 - Tmp; C13 += Tmp end
		do local Tmp = ModQ(C01 * NZ08); C01 = C00 - Tmp; C00 += Tmp end
		do local Tmp = ModQ(C03 * NZ09); C03 = C02 - Tmp; C02 += Tmp end
		do local Tmp = ModQ(C05 * NZ10); C05 = C04 - Tmp; C04 += Tmp end
		do local Tmp = ModQ(C07 * NZ11); C07 = C06 - Tmp; C06 += Tmp end
		do local Tmp = ModQ(C09 * NZ12); C09 = C08 - Tmp; C08 += Tmp end
		do local Tmp = ModQ(C11 * NZ13); C11 = C10 - Tmp; C10 += Tmp end
		do local Tmp = ModQ(C13 * NZ14); C13 = C12 - Tmp; C12 += Tmp end
		do local Tmp = ModQ(C15 * NZ15); C15 = C14 - Tmp; C14 += Tmp end
		buffer.writei32(Poly, Base + 0, C00); buffer.writei32(Poly, Base + 64, C01); buffer.writei32(Poly, Base + 128, C02); buffer.writei32(Poly, Base + 192, C03)
		buffer.writei32(Poly, Base + 256, C04); buffer.writei32(Poly, Base + 320, C05); buffer.writei32(Poly, Base + 384, C06); buffer.writei32(Poly, Base + 448, C07)
		buffer.writei32(Poly, Base + 512, C08); buffer.writei32(Poly, Base + 576, C09); buffer.writei32(Poly, Base + 640, C10); buffer.writei32(Poly, Base + 704, C11)
		buffer.writei32(Poly, Base + 768, C12); buffer.writei32(Poly, Base + 832, C13); buffer.writei32(Poly, Base + 896, C14); buffer.writei32(Poly, Base + 960, C15)
	end
	for Block = 0, 15 do
		local Base = BaseOffset + Block * 64
		local ZBase = Block * 92
		local Y0 = buffer.readi32(Zeta, ZBase + 0); local Y1 = buffer.readi32(Zeta, ZBase + 4); local Y2 = buffer.readi32(Zeta, ZBase + 8)
		local C00 = buffer.readi32(Poly, Base + 0); local C01 = buffer.readi32(Poly, Base + 4); local C02 = buffer.readi32(Poly, Base + 8); local C03 = buffer.readi32(Poly, Base + 12)
		local C04 = buffer.readi32(Poly, Base + 16); local C05 = buffer.readi32(Poly, Base + 20); local C06 = buffer.readi32(Poly, Base + 24); local C07 = buffer.readi32(Poly, Base + 28)
		local C08 = buffer.readi32(Poly, Base + 32); local C09 = buffer.readi32(Poly, Base + 36); local C10 = buffer.readi32(Poly, Base + 40); local C11 = buffer.readi32(Poly, Base + 44)
		local C12 = buffer.readi32(Poly, Base + 48); local C13 = buffer.readi32(Poly, Base + 52); local C14 = buffer.readi32(Poly, Base + 56); local C15 = buffer.readi32(Poly, Base + 60)
		do local Tmp = ModQ(C08 * Y0); C08 = C00 - Tmp; C00 += Tmp end
		do local Tmp = ModQ(C09 * Y0); C09 = C01 - Tmp; C01 += Tmp end
		do local Tmp = ModQ(C10 * Y0); C10 = C02 - Tmp; C02 += Tmp end
		do local Tmp = ModQ(C11 * Y0); C11 = C03 - Tmp; C03 += Tmp end
		do local Tmp = ModQ(C12 * Y0); C12 = C04 - Tmp; C04 += Tmp end
		do local Tmp = ModQ(C13 * Y0); C13 = C05 - Tmp; C05 += Tmp end
		do local Tmp = ModQ(C14 * Y0); C14 = C06 - Tmp; C06 += Tmp end
		do local Tmp = ModQ(C15 * Y0); C15 = C07 - Tmp; C07 += Tmp end
		do local Tmp = ModQ(C04 * Y1); C04 = C00 - Tmp; C00 += Tmp end
		do local Tmp = ModQ(C05 * Y1); C05 = C01 - Tmp; C01 += Tmp end
		do local Tmp = ModQ(C06 * Y1); C06 = C02 - Tmp; C02 += Tmp end
		do local Tmp = ModQ(C07 * Y1); C07 = C03 - Tmp; C03 += Tmp end
		do local Tmp = ModQ(C12 * Y2); C12 = C08 - Tmp; C08 += Tmp end
		do local Tmp = ModQ(C13 * Y2); C13 = C09 - Tmp; C09 += Tmp end
		do local Tmp = ModQ(C14 * Y2); C14 = C10 - Tmp; C10 += Tmp end
		do local Tmp = ModQ(C15 * Y2); C15 = C11 - Tmp; C11 += Tmp end
		do local U = C02 * buffer.readi32(Zeta, ZBase + 12); local P0, P2 = C00 + U, C00 - U; local V1 = C01 * buffer.readi32(Zeta, ZBase + 28) + C03 * buffer.readi32(Zeta, ZBase + 60); local V3 = C01 * buffer.readi32(Zeta, ZBase + 32) - C03 * buffer.readi32(Zeta, ZBase + 64); buffer.writeu32(Poly, Base + 0, ModQ(P0 + V1)); buffer.writeu32(Poly, Base + 4, ModQ(P0 - V1)); buffer.writeu32(Poly, Base + 8, ModQ(P2 + V3)); buffer.writeu32(Poly, Base + 12, ModQ(P2 - V3)) end
		do local U = C06 * buffer.readi32(Zeta, ZBase + 16); local P0, P2 = C04 + U, C04 - U; local V1 = C05 * buffer.readi32(Zeta, ZBase + 36) + C07 * buffer.readi32(Zeta, ZBase + 68); local V3 = C05 * buffer.readi32(Zeta, ZBase + 40) - C07 * buffer.readi32(Zeta, ZBase + 72); buffer.writeu32(Poly, Base + 16, ModQ(P0 + V1)); buffer.writeu32(Poly, Base + 20, ModQ(P0 - V1)); buffer.writeu32(Poly, Base + 24, ModQ(P2 + V3)); buffer.writeu32(Poly, Base + 28, ModQ(P2 - V3)) end
		do local U = C10 * buffer.readi32(Zeta, ZBase + 20); local P0, P2 = C08 + U, C08 - U; local V1 = C09 * buffer.readi32(Zeta, ZBase + 44) + C11 * buffer.readi32(Zeta, ZBase + 76); local V3 = C09 * buffer.readi32(Zeta, ZBase + 48) - C11 * buffer.readi32(Zeta, ZBase + 80); buffer.writeu32(Poly, Base + 32, ModQ(P0 + V1)); buffer.writeu32(Poly, Base + 36, ModQ(P0 - V1)); buffer.writeu32(Poly, Base + 40, ModQ(P2 + V3)); buffer.writeu32(Poly, Base + 44, ModQ(P2 - V3)) end
		do local U = C14 * buffer.readi32(Zeta, ZBase + 24); local P0, P2 = C12 + U, C12 - U; local V1 = C13 * buffer.readi32(Zeta, ZBase + 52) + C15 * buffer.readi32(Zeta, ZBase + 84); local V3 = C13 * buffer.readi32(Zeta, ZBase + 56) - C15 * buffer.readi32(Zeta, ZBase + 88); buffer.writeu32(Poly, Base + 48, ModQ(P0 + V1)); buffer.writeu32(Poly, Base + 52, ModQ(P0 - V1)); buffer.writeu32(Poly, Base + 56, ModQ(P2 + V3)); buffer.writeu32(Poly, Base + 60, ModQ(P2 - V3)) end
	end
end

@native
function Ntt.InverseNTTWithOffset(Poly: buffer, BaseOffset: number): ()
	local Zeta = ZETA_INV_PACKED
	for Block = 0, 15 do
		local Base = BaseOffset + Block * 64
		local ZBase = Block * 100
		local C00 = buffer.readu32(Poly, Base + 0); local C01 = buffer.readu32(Poly, Base + 4); local C02 = buffer.readu32(Poly, Base + 8); local C03 = buffer.readu32(Poly, Base + 12)
		local C04 = buffer.readu32(Poly, Base + 16); local C05 = buffer.readu32(Poly, Base + 20); local C06 = buffer.readu32(Poly, Base + 24); local C07 = buffer.readu32(Poly, Base + 28)
		local C08 = buffer.readu32(Poly, Base + 32); local C09 = buffer.readu32(Poly, Base + 36); local C10 = buffer.readu32(Poly, Base + 40); local C11 = buffer.readu32(Poly, Base + 44)
		local C12 = buffer.readu32(Poly, Base + 48); local C13 = buffer.readu32(Poly, Base + 52); local C14 = buffer.readu32(Poly, Base + 56); local C15 = buffer.readu32(Poly, Base + 60)
		do local S0, D0 = C00 + C01, C00 - C01; local S1, D1 = C02 + C03, C02 - C03; C00 = S0 + S1; C01 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 0) + D1 * buffer.readi32(Zeta, ZBase + 4)); C02 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 32)); C03 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 48) - D1 * buffer.readi32(Zeta, ZBase + 52)) end
		do local S0, D0 = C04 + C05, C04 - C05; local S1, D1 = C06 + C07, C06 - C07; C04 = S0 + S1; C05 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 8) + D1 * buffer.readi32(Zeta, ZBase + 12)); C06 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 36)); C07 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 56) - D1 * buffer.readi32(Zeta, ZBase + 60)) end
		do local S0, D0 = C08 + C09, C08 - C09; local S1, D1 = C10 + C11, C10 - C11; C08 = S0 + S1; C09 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 16) + D1 * buffer.readi32(Zeta, ZBase + 20)); C10 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 40)); C11 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 64) - D1 * buffer.readi32(Zeta, ZBase + 68)) end
		do local S0, D0 = C12 + C13, C12 - C13; local S1, D1 = C14 + C15, C14 - C15; C12 = S0 + S1; C13 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 24) + D1 * buffer.readi32(Zeta, ZBase + 28)); C14 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 44)); C15 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 72) - D1 * buffer.readi32(Zeta, ZBase + 76)) end
		local Y1 = buffer.readi32(Zeta, ZBase + 80); local Y2 = buffer.readi32(Zeta, ZBase + 84); local Y0 = buffer.readi32(Zeta, ZBase + 88); local Y1Y0 = buffer.readi32(Zeta, ZBase + 92); local Y2Y0 = buffer.readi32(Zeta, ZBase + 96)
		do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; C00 = S0 + S1; C04 = ModQ(D0 * Y1 + D1 * Y2); C08 = ModQ((S0 - S1) * Y0); C12 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; C01 = S0 + S1; C05 = ModQ(D0 * Y1 + D1 * Y2); C09 = ModQ((S0 - S1) * Y0); C13 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; C02 = S0 + S1; C06 = ModQ(D0 * Y1 + D1 * Y2); C10 = ModQ((S0 - S1) * Y0); C14 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; C03 = S0 + S1; C07 = ModQ(D0 * Y1 + D1 * Y2); C11 = ModQ((S0 - S1) * Y0); C15 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		buffer.writeu32(Poly, Base + 0, ModQ(C00)); buffer.writeu32(Poly, Base + 4, C01); buffer.writeu32(Poly, Base + 8, C02); buffer.writeu32(Poly, Base + 12, C03)
		buffer.writeu32(Poly, Base + 16, C04); buffer.writeu32(Poly, Base + 20, C05); buffer.writeu32(Poly, Base + 24, C06); buffer.writeu32(Poly, Base + 28, C07)
		buffer.writeu32(Poly, Base + 32, C08); buffer.writeu32(Poly, Base + 36, C09); buffer.writeu32(Poly, Base + 40, C10); buffer.writeu32(Poly, Base + 44, C11)
		buffer.writeu32(Poly, Base + 48, C12); buffer.writeu32(Poly, Base + 52, C13); buffer.writeu32(Poly, Base + 56, C14); buffer.writeu32(Poly, Base + 60, C15)
	end
	for Group = 0, 60, 4 do
		local Base = BaseOffset + Group
		local C00 = buffer.readu32(Poly, Base + 0); local C01 = buffer.readu32(Poly, Base + 64); local C02 = buffer.readu32(Poly, Base + 128); local C03 = buffer.readu32(Poly, Base + 192)
		local C04 = buffer.readu32(Poly, Base + 256); local C05 = buffer.readu32(Poly, Base + 320); local C06 = buffer.readu32(Poly, Base + 384); local C07 = buffer.readu32(Poly, Base + 448)
		local C08 = buffer.readu32(Poly, Base + 512); local C09 = buffer.readu32(Poly, Base + 576); local C10 = buffer.readu32(Poly, Base + 640); local C11 = buffer.readu32(Poly, Base + 704)
		local C12 = buffer.readu32(Poly, Base + 768); local C13 = buffer.readu32(Poly, Base + 832); local C14 = buffer.readu32(Poly, Base + 896); local C15 = buffer.readu32(Poly, Base + 960)
		do local S0, D0 = C00 + C01, C00 - C01; local S1, D1 = C02 + C03, C02 - C03; C00 = S0 + S1; C01 = ModQ(D0 * IZ15 + D1 * IZ14); C02 = ModQ((S0 - S1) * IZ07); C03 = ModQ(D0 * IZ11 - D1 * IZ10) end
		do local S0, D0 = C04 + C05, C04 - C05; local S1, D1 = C06 + C07, C06 - C07; C04 = S0 + S1; C05 = ModQ(D0 * IZ13 + D1 * IZ12); C06 = ModQ((S0 - S1) * IZ06); C07 = ModQ(D0 * IZ08 + D1 * IZ09) end
		do local S0, D0 = C08 + C09, C08 - C09; local S1, D1 = C10 + C11, C10 - C11; C08 = S0 + S1; C09 = ModQ(D0 * IZ11 + D1 * IZ10); C10 = ModQ((S0 - S1) * IZ05); C11 = ModQ(D0 * IZ14 + D1 * IZ15) end
		do local S0, D0 = C12 + C13, C12 - C13; local S1, D1 = C14 + C15, C14 - C15; C12 = S0 + S1; C13 = ModQ(D0 * IZ09 + D1 * IZ08); C14 = ModQ((S0 - S1) * IZ04); C15 = ModQ(-D0 * IZ13 + D1 * IZ12) end
		do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; C00 = ModQ((S0 + S1) * INV_N); C08 = ModQ((S0 - S1) * IZ01_SCALED); C04 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C12 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; C01 = ModQ((S0 + S1) * INV_N); C09 = ModQ((S0 - S1) * IZ01_SCALED); C05 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C13 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; C02 = ModQ((S0 + S1) * INV_N); C10 = ModQ((S0 - S1) * IZ01_SCALED); C06 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C14 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; C03 = ModQ((S0 + S1) * INV_N); C11 = ModQ((S0 - S1) * IZ01_SCALED); C07 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C15 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		buffer.writeu32(Poly, Base + 0, C00); buffer.writeu32(Poly, Base + 64, C01); buffer.writeu32(Poly, Base + 128, C02); buffer.writeu32(Poly, Base + 192, C03)
		buffer.writeu32(Poly, Base + 256, C04); buffer.writeu32(Poly, Base + 320, C05); buffer.writeu32(Poly, Base + 384, C06); buffer.writeu32(Poly, Base + 448, C07)
		buffer.writeu32(Poly, Base + 512, C08); buffer.writeu32(Poly, Base + 576, C09); buffer.writeu32(Poly, Base + 640, C10); buffer.writeu32(Poly, Base + 704, C11)
		buffer.writeu32(Poly, Base + 768, C12); buffer.writeu32(Poly, Base + 832, C13); buffer.writeu32(Poly, Base + 896, C14); buffer.writeu32(Poly, Base + 960, C15)
	end
end

@native
function Ntt.InverseNTTProduct(Factor: buffer, Source: buffer, SourceOffset: number, Poly: buffer, BaseOffset: number): ()
	local Zeta = ZETA_INV_PACKED
	for Block = 0, 15 do
		local Base = BaseOffset + Block * 64
		local FactorBase = Block * 64
		local SourceBase = SourceOffset + Block * 64
		local ZBase = Block * 100
		local C00 = ModQ(buffer.readu32(Factor, FactorBase + 0) * buffer.readu32(Source, SourceBase + 0)); local C01 = ModQ(buffer.readu32(Factor, FactorBase + 4) * buffer.readu32(Source, SourceBase + 4)); local C02 = ModQ(buffer.readu32(Factor, FactorBase + 8) * buffer.readu32(Source, SourceBase + 8)); local C03 = ModQ(buffer.readu32(Factor, FactorBase + 12) * buffer.readu32(Source, SourceBase + 12))
		local C04 = ModQ(buffer.readu32(Factor, FactorBase + 16) * buffer.readu32(Source, SourceBase + 16)); local C05 = ModQ(buffer.readu32(Factor, FactorBase + 20) * buffer.readu32(Source, SourceBase + 20)); local C06 = ModQ(buffer.readu32(Factor, FactorBase + 24) * buffer.readu32(Source, SourceBase + 24)); local C07 = ModQ(buffer.readu32(Factor, FactorBase + 28) * buffer.readu32(Source, SourceBase + 28))
		local C08 = ModQ(buffer.readu32(Factor, FactorBase + 32) * buffer.readu32(Source, SourceBase + 32)); local C09 = ModQ(buffer.readu32(Factor, FactorBase + 36) * buffer.readu32(Source, SourceBase + 36)); local C10 = ModQ(buffer.readu32(Factor, FactorBase + 40) * buffer.readu32(Source, SourceBase + 40)); local C11 = ModQ(buffer.readu32(Factor, FactorBase + 44) * buffer.readu32(Source, SourceBase + 44))
		local C12 = ModQ(buffer.readu32(Factor, FactorBase + 48) * buffer.readu32(Source, SourceBase + 48)); local C13 = ModQ(buffer.readu32(Factor, FactorBase + 52) * buffer.readu32(Source, SourceBase + 52)); local C14 = ModQ(buffer.readu32(Factor, FactorBase + 56) * buffer.readu32(Source, SourceBase + 56)); local C15 = ModQ(buffer.readu32(Factor, FactorBase + 60) * buffer.readu32(Source, SourceBase + 60))
		do local S0, D0 = C00 + C01, C00 - C01; local S1, D1 = C02 + C03, C02 - C03; C00 = S0 + S1; C01 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 0) + D1 * buffer.readi32(Zeta, ZBase + 4)); C02 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 32)); C03 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 48) - D1 * buffer.readi32(Zeta, ZBase + 52)) end
		do local S0, D0 = C04 + C05, C04 - C05; local S1, D1 = C06 + C07, C06 - C07; C04 = S0 + S1; C05 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 8) + D1 * buffer.readi32(Zeta, ZBase + 12)); C06 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 36)); C07 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 56) - D1 * buffer.readi32(Zeta, ZBase + 60)) end
		do local S0, D0 = C08 + C09, C08 - C09; local S1, D1 = C10 + C11, C10 - C11; C08 = S0 + S1; C09 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 16) + D1 * buffer.readi32(Zeta, ZBase + 20)); C10 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 40)); C11 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 64) - D1 * buffer.readi32(Zeta, ZBase + 68)) end
		do local S0, D0 = C12 + C13, C12 - C13; local S1, D1 = C14 + C15, C14 - C15; C12 = S0 + S1; C13 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 24) + D1 * buffer.readi32(Zeta, ZBase + 28)); C14 = ModQ((S0 - S1) * buffer.readi32(Zeta, ZBase + 44)); C15 = ModQ(D0 * buffer.readi32(Zeta, ZBase + 72) - D1 * buffer.readi32(Zeta, ZBase + 76)) end
		local Y1 = buffer.readi32(Zeta, ZBase + 80); local Y2 = buffer.readi32(Zeta, ZBase + 84); local Y0 = buffer.readi32(Zeta, ZBase + 88); local Y1Y0 = buffer.readi32(Zeta, ZBase + 92); local Y2Y0 = buffer.readi32(Zeta, ZBase + 96)
		do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; C00 = S0 + S1; C04 = ModQ(D0 * Y1 + D1 * Y2); C08 = ModQ((S0 - S1) * Y0); C12 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; C01 = S0 + S1; C05 = ModQ(D0 * Y1 + D1 * Y2); C09 = ModQ((S0 - S1) * Y0); C13 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; C02 = S0 + S1; C06 = ModQ(D0 * Y1 + D1 * Y2); C10 = ModQ((S0 - S1) * Y0); C14 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; C03 = S0 + S1; C07 = ModQ(D0 * Y1 + D1 * Y2); C11 = ModQ((S0 - S1) * Y0); C15 = ModQ(D0 * Y1Y0 - D1 * Y2Y0) end
		buffer.writeu32(Poly, Base + 0, ModQ(C00)); buffer.writeu32(Poly, Base + 4, C01); buffer.writeu32(Poly, Base + 8, C02); buffer.writeu32(Poly, Base + 12, C03)
		buffer.writeu32(Poly, Base + 16, C04); buffer.writeu32(Poly, Base + 20, C05); buffer.writeu32(Poly, Base + 24, C06); buffer.writeu32(Poly, Base + 28, C07)
		buffer.writeu32(Poly, Base + 32, C08); buffer.writeu32(Poly, Base + 36, C09); buffer.writeu32(Poly, Base + 40, C10); buffer.writeu32(Poly, Base + 44, C11)
		buffer.writeu32(Poly, Base + 48, C12); buffer.writeu32(Poly, Base + 52, C13); buffer.writeu32(Poly, Base + 56, C14); buffer.writeu32(Poly, Base + 60, C15)
	end
	for Group = 0, 60, 4 do
		local Base = BaseOffset + Group
		local C00 = buffer.readu32(Poly, Base + 0); local C01 = buffer.readu32(Poly, Base + 64); local C02 = buffer.readu32(Poly, Base + 128); local C03 = buffer.readu32(Poly, Base + 192)
		local C04 = buffer.readu32(Poly, Base + 256); local C05 = buffer.readu32(Poly, Base + 320); local C06 = buffer.readu32(Poly, Base + 384); local C07 = buffer.readu32(Poly, Base + 448)
		local C08 = buffer.readu32(Poly, Base + 512); local C09 = buffer.readu32(Poly, Base + 576); local C10 = buffer.readu32(Poly, Base + 640); local C11 = buffer.readu32(Poly, Base + 704)
		local C12 = buffer.readu32(Poly, Base + 768); local C13 = buffer.readu32(Poly, Base + 832); local C14 = buffer.readu32(Poly, Base + 896); local C15 = buffer.readu32(Poly, Base + 960)
		do local S0, D0 = C00 + C01, C00 - C01; local S1, D1 = C02 + C03, C02 - C03; C00 = S0 + S1; C01 = ModQ(D0 * IZ15 + D1 * IZ14); C02 = ModQ((S0 - S1) * IZ07); C03 = ModQ(D0 * IZ11 - D1 * IZ10) end
		do local S0, D0 = C04 + C05, C04 - C05; local S1, D1 = C06 + C07, C06 - C07; C04 = S0 + S1; C05 = ModQ(D0 * IZ13 + D1 * IZ12); C06 = ModQ((S0 - S1) * IZ06); C07 = ModQ(D0 * IZ08 + D1 * IZ09) end
		do local S0, D0 = C08 + C09, C08 - C09; local S1, D1 = C10 + C11, C10 - C11; C08 = S0 + S1; C09 = ModQ(D0 * IZ11 + D1 * IZ10); C10 = ModQ((S0 - S1) * IZ05); C11 = ModQ(D0 * IZ14 + D1 * IZ15) end
		do local S0, D0 = C12 + C13, C12 - C13; local S1, D1 = C14 + C15, C14 - C15; C12 = S0 + S1; C13 = ModQ(D0 * IZ09 + D1 * IZ08); C14 = ModQ((S0 - S1) * IZ04); C15 = ModQ(-D0 * IZ13 + D1 * IZ12) end
		do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; C00 = ModQ((S0 + S1) * INV_N); C08 = ModQ((S0 - S1) * IZ01_SCALED); C04 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C12 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; C01 = ModQ((S0 + S1) * INV_N); C09 = ModQ((S0 - S1) * IZ01_SCALED); C05 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C13 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; C02 = ModQ((S0 + S1) * INV_N); C10 = ModQ((S0 - S1) * IZ01_SCALED); C06 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C14 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; C03 = ModQ((S0 + S1) * INV_N); C11 = ModQ((S0 - S1) * IZ01_SCALED); C07 = ModQ(D0 * IZ03_INVN + D1 * IZ02_INVN); C15 = ModQ(D0 * IZ02_INVN + D1 * IZ03_INVN) end
		buffer.writeu32(Poly, Base + 0, C00); buffer.writeu32(Poly, Base + 64, C01); buffer.writeu32(Poly, Base + 128, C02); buffer.writeu32(Poly, Base + 192, C03)
		buffer.writeu32(Poly, Base + 256, C04); buffer.writeu32(Poly, Base + 320, C05); buffer.writeu32(Poly, Base + 384, C06); buffer.writeu32(Poly, Base + 448, C07)
		buffer.writeu32(Poly, Base + 512, C08); buffer.writeu32(Poly, Base + 576, C09); buffer.writeu32(Poly, Base + 640, C10); buffer.writeu32(Poly, Base + 704, C11)
		buffer.writeu32(Poly, Base + 768, C12); buffer.writeu32(Poly, Base + 832, C13); buffer.writeu32(Poly, Base + 896, C14); buffer.writeu32(Poly, Base + 960, C15)
	end
end

return table.freeze(Ntt)
