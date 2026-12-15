--[=[
	Number Theoretic Transform (NTT) for ML-DSA

	Implements forward and inverse NTT over Z_q[X]/(X^256 + 1) with
	q = 8380417 using precomputed signed root tables.

	Example usage:
		local Poly = buffer.create(256 * 8)
		NTT.ForwardNTTVec(Poly, Poly, 1)
		NTT.InverseNTTVec(Poly, 1)
--]=]

--!strict
--!optimize 2

local Q = 8380417
local INV_N = -32736
local INV_Q = 1 / Q
local BIAS = 2 ^ -24
local IZ01_SCALED = 46690
local IZ_SUM = 3389843
local IZ_DIFF = 32744
local INV_N_INVQ = INV_N * INV_Q
local IZ01_SCALED_INVQ = IZ01_SCALED * INV_Q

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
local NZ01_I = NZ01 * INV_Q
local IZ04 = 3201494
local IZ05 = 2883726
local IZ06 = 3145678
local IZ07 = 3201430
local IZ04_I = IZ04 * INV_Q
local IZ05_I = IZ05 * INV_Q
local IZ06_I = IZ06 * INV_Q
local IZ07_I = IZ07 * INV_Q
local IZ08 = 601683
local IZ09 = -3542485
local IZ10 = -2682288
local IZ11 = -2129892
local IZ12 = -3764867
local IZ13 = 1005239
local IZ14 = -557458
local IZ15 = 1221177

local ZETA_FWD_PACKED: buffer = buffer.fromstring(
	"\147\146\204\255\042\247\054\000\030\145\048\000\241\227\046\000"
		.. "\185\126\019\000\047\201\215\255\239\198\058\000\217\006\000\000"
		.. "\196\119\226\255\059\107\215\255\238\200\233\255\056\152\040\000"
		.. "\253\213\228\255\244\024\255\255\120\078\042\000\198\058\231\255"
		.. "\198\031\032\000\113\247\224\255\002\059\036\000\109\014\008\000"
		.. "\141\035\214\255\255\013\247\255\221\255\017\000\179\000\194\255"
		.. "\063\209\041\000\114\070\201\255\076\213\063\000\233\210\206\255"
		.. "\224\094\208\255\116\209\251\255\035\010\018\000\168\084\001\000"
		.. "\255\183\009\000\134\126\195\255\247\159\195\255\179\245\220\255"
		.. "\077\224\205\255\174\072\199\255\023\192\007\000\211\223\237\255"
		.. "\226\001\228\255\068\015\011\000\062\109\030\000\121\137\022\000"
		.. "\067\252\217\255\007\066\021\000\210\163\040\000\094\136\208\255"
		.. "\162\016\032\000\180\072\038\000\086\242\030\000\162\144\029\000"
		.. "\211\198\197\255\092\147\255\255\013\141\012\000\213\102\015\000"
		.. "\127\141\218\255\151\203\225\255\150\093\024\000\048\159\195\255"
		.. "\151\162\198\255\055\189\060\000\051\051\039\000\093\075\026\000"
		.. "\170\166\024\000\078\193\017\000\199\150\204\255\218\150\230\255"
		.. "\250\013\225\255\137\114\230\255\247\135\056\000\195\178\017\000"
		.. "\155\229\042\000\155\120\210\255\244\017\239\255\136\114\063\000"
		.. "\095\073\230\255\120\245\203\255\006\222\040\000\140\125\198\255"
		.. "\226\208\201\255\052\180\009\000\178\045\252\255\175\136\218\255"
		.. "\186\103\040\000\212\236\045\000\142\074\046\000\244\041\005\000"
		.. "\245\076\063\000\117\222\039\000\247\143\244\255\222\097\061\000"
		.. "\166\056\202\255\164\003\006\000\237\043\014\000\002\081\023\000"
		.. "\089\093\007\000\186\135\017\000\168\204\210\255\168\187\192\255"
		.. "\212\243\228\255\042\118\033\000\144\165\229\255\057\110\036\000"
		.. "\154\227\200\255\088\231\251\255\088\120\207\255\132\168\222\255"
		.. "\050\170\047\000\065\137\222\255\155\003\220\255\230\165\044\000"
		.. "\253\001\250\255\020\255\045\000\078\050\026\000\051\096\249\255"
		.. "\044\183\016\000\052\127\202\255\157\094\247\255\216\150\002\000"
		.. "\236\146\037\000\017\031\205\255\178\045\057\000\035\009\035\000"
		.. "\103\235\018\000\241\109\197\255\028\195\048\000\036\084\040\000"
		.. "\046\035\019\000\127\207\255\255\020\254\028\000\205\017\244\255"
		.. "\214\214\244\255\242\232\239\255\221\225\053\000\157\159\004\000"
		.. "\085\165\060\000\035\149\057\000\238\082\010\000\021\157\031\000"
		.. "\211\172\194\255\231\108\192\255\129\197\202\255\230\084\030\000"
		.. "\192\054\207\255\203\191\045\000\011\042\002\000\043\163\254\255"
		.. "\122\088\038\000\116\083\235\255\118\091\009\000\203\001\236\255"
		.. "\029\038\222\255\214\082\051\000\096\071\003\000\119\062\244\255"
		.. "\160\173\247\255\153\209\255\255\209\011\195\255\149\233\020\000"
		.. "\151\233\209\255\128\157\235\255\244\119\049\000\018\230\032\000"
		.. "\121\126\026\000\143\151\003\000\022\104\206\255\089\184\049\000"
		.. "\012\000\249\255\054\172\226\255\004\166\061\000\059\005\203\255"
		.. "\104\029\031\000\186\080\227\255\183\129\243\255\107\192\222\255"
		.. "\241\192\007\000\010\141\247\255\234\156\208\255\240\213\016\000"
		.. "\036\088\052\000\016\224\242\255\044\220\253\255\168\026\023\000"
		.. "\028\191\206\255\029\028\052\000\115\216\026\000\203\164\216\255"
		.. "\039\072\027\000\207\131\219\255\121\152\221\255\198\058\231\255"
		.. "\198\031\032\000\254\196\219\255\113\247\224\255\001\242\008\000"
		.. "\035\000\238\255\109\014\008\000\141\035\214\255\092\147\255\255"
		.. "\013\141\012\000\127\141\218\255\043\153\240\255\048\159\195\255"
		.. "\151\162\198\255\105\052\030\000\106\162\231\255\119\040\026\000"
		.. "\128\134\243\255\062\117\201\255\094\034\053\000\125\044\192\255"
		.. "\208\041\236\255\049\245\219\255\135\118\233\255\062\109\030\000"
		.. "\189\003\038\000\249\189\234\255\023\192\007\000\211\223\237\255"
		.. "\188\240\244\255\226\001\228\255\226\208\201\255\052\180\009\000"
		.. "\175\136\218\255\078\210\003\000\120\245\203\255\161\182\025\000"
		.. "\250\033\215\255\116\130\057\000\223\113\037\000\246\082\057\000"
		.. "\073\118\226\255\210\228\235\255\203\142\037\000\076\083\046\000"
		.. "\108\122\009\000\114\181\209\255\012\214\250\255\186\103\040\000"
		.. "\212\236\045\000\139\033\216\255\245\076\063\000\009\112\011\000"
		.. "\034\158\194\255\056\152\040\000\253\213\228\255\120\078\042\000"
		.. "\012\231\000\000\196\119\226\255\039\249\255\255\197\148\040\000"
		.. "\018\055\022\000\238\073\022\000\004\205\229\255\027\186\195\255"
		.. "\032\136\059\000\091\072\237\255\248\164\044\000\170\124\051\000"
		.. "\055\189\060\000\051\051\039\000\086\089\231\255\093\075\026\000"
		.. "\038\105\025\000\006\242\030\000\078\193\017\000\199\150\204\255"
		.. "\255\183\009\000\134\126\195\255\221\245\237\255\088\171\254\255"
		.. "\179\245\220\255\009\096\060\000\179\031\050\000\082\183\056\000"
		.. "\188\049\246\255\094\202\211\255\034\182\048\000\160\178\020\000"
		.. "\053\165\213\255\134\241\040\000\092\153\213\255\047\244\060\000"
		.. "\153\209\255\255\107\022\235\255\105\022\046\000\214\082\051\000"
		.. "\096\071\003\000\096\082\008\000\119\062\244\255\178\045\057\000"
		.. "\035\009\035\000\241\109\197\255\153\020\237\255\046\035\019\000"
		.. "\127\207\255\255\228\060\207\255\220\171\215\255\182\075\201\255"
		.. "\056\127\008\000\109\014\059\000\111\022\203\255\134\074\035\000"
		.. "\037\008\246\255\101\254\248\255\022\099\047\000\016\042\239\255"
		.. "\241\192\007\000\010\141\247\255\240\031\013\000\036\088\052\000"
		.. "\212\035\002\000\088\229\232\255\042\118\033\000\144\165\229\255"
		.. "\088\068\063\000\044\012\027\000\154\227\200\255\199\145\219\255"
		.. "\168\024\004\000\168\135\048\000\151\246\042\000\218\131\044\000"
		.. "\110\073\028\000\140\082\005\000\088\255\250\255\023\110\015\000"
		.. "\217\019\220\255\132\168\222\255\050\170\047\000\101\252\035\000"
		.. "\065\137\222\255\236\000\210\255\178\205\229\255\230\165\044\000"
		.. "\253\001\250\255\116\083\235\255\118\091\009\000\029\038\222\255"
		.. "\053\254\019\000\011\042\002\000\053\064\210\255\213\092\001\000"
		.. "\134\167\217\255\213\216\034\000\043\014\051\000\112\091\028\000"
		.. "\125\187\197\255\051\171\226\255\202\222\221\255\123\158\026\000"
		.. "\099\096\251\255\221\225\053\000\171\090\195\255\221\106\198\255"
		.. "\020\254\028\000\205\017\244\255\014\023\016\000\214\214\244\255"
		.. "\004\166\061\000\059\005\203\255\244\255\006\000\202\083\029\000"
		.. "\186\080\227\255\152\226\224\255\073\126\012\000\149\063\033\000"
)

local ZETA_INV_PACKED: buffer = buffer.fromstring(
	"\042\041\011\000\242\232\239\255\051\238\011\000\236\001\227\255"
		.. "\035\149\057\000\085\165\060\000\035\030\202\255\157\159\004\000"
		.. "\133\097\229\255\054\033\034\000\205\084\029\000\131\068\058\000"
		.. "\149\063\033\000\073\126\012\000\152\226\224\255\186\080\227\255"
		.. "\202\083\029\000\244\255\006\000\059\005\203\255\004\166\061\000"
		.. "\144\164\227\255\213\241\204\255\043\039\221\255\238\025\223\255"
		.. "\012\136\206\255\003\254\005\000\026\090\211\255\078\050\026\000"
		.. "\020\255\045\000\191\118\033\000\155\003\220\255\206\085\208\255"
		.. "\124\087\033\000\039\236\035\000\233\145\240\255\168\000\005\000"
		.. "\116\173\250\255\134\167\217\255\213\092\001\000\053\064\210\255"
		.. "\011\042\002\000\053\254\019\000\029\038\222\255\118\091\009\000"
		.. "\116\083\235\255\146\182\227\255\038\124\211\255\105\009\213\255"
		.. "\235\098\224\255\211\172\194\255\168\026\023\000\044\220\253\255"
		.. "\220\167\203\255\016\224\242\255\246\114\008\000\015\063\248\255"
		.. "\240\213\016\000\234\156\208\255\155\001\007\000\219\247\009\000"
		.. "\122\181\220\255\145\233\052\000\168\135\048\000\168\024\004\000"
		.. "\199\145\219\255\154\227\200\255\044\012\027\000\088\068\063\000"
		.. "\144\165\229\255\042\118\033\000\147\241\196\255\200\128\247\255"
		.. "\074\180\054\000\019\212\241\255\092\252\249\255\137\193\011\000"
		.. "\160\173\247\255\160\184\252\255\042\173\204\255\151\233\209\255"
		.. "\149\233\020\000\103\046\000\000\209\011\195\255\164\102\042\000"
		.. "\122\014\215\255\203\090\042\000\096\077\235\255\220\171\215\255"
		.. "\228\060\207\255\127\207\255\255\046\035\019\000\153\020\237\255"
		.. "\241\109\197\255\035\009\035\000\178\045\057\000\222\073\207\255"
		.. "\162\053\044\000\068\206\009\000\052\127\202\255\044\183\016\000"
		.. "\057\105\051\000\178\062\238\255\250\013\225\255\218\150\230\255"
		.. "\163\180\229\255\170\166\024\000\205\204\216\255\201\066\195\255"
		.. "\086\131\204\255\008\091\211\255\165\183\018\000\224\119\196\255"
		.. "\082\183\056\000\179\031\050\000\009\096\060\000\179\245\220\255"
		.. "\088\171\254\255\221\245\237\255\134\126\195\255\255\183\009\000"
		.. "\229\069\060\000\252\050\026\000\018\182\233\255\142\185\054\000"
		.. "\193\046\214\255\222\097\061\000\247\143\244\255\011\179\192\255"
		.. "\117\222\039\000\044\019\210\255\070\152\215\255\244\041\005\000"
		.. "\142\074\046\000\148\133\246\255\180\172\209\255\053\113\218\255"
		.. "\046\027\020\000\018\055\022\000\197\148\040\000\039\249\255\255"
		.. "\196\119\226\255\012\231\000\000\120\078\042\000\253\213\228\255"
		.. "\056\152\040\000\183\137\029\000\010\173\198\255\033\142\218\255"
		.. "\214\008\201\255\030\145\048\000\030\254\027\000\068\015\011\000"
		.. "\045\032\018\000\233\063\248\255\007\066\021\000\067\252\217\255"
		.. "\194\146\225\255\121\137\022\000\207\010\036\000\048\214\019\000"
		.. "\131\211\063\000\162\221\202\255\116\130\057\000\250\033\215\255"
		.. "\161\182\025\000\120\245\203\255\078\210\003\000\175\136\218\255"
		.. "\052\180\009\000\226\208\201\255\194\138\054\000\128\121\012\000"
		.. "\137\215\229\255\009\120\199\255\195\178\017\000\115\220\041\000"
		.. "\147\241\247\255\221\255\017\000\255\013\247\255\143\008\031\000"
		.. "\002\059\036\000\058\224\223\255\058\197\024\000\135\103\034\000"
		.. "\049\124\036\000\217\183\228\255\053\091\039\000\106\162\231\255"
		.. "\105\052\030\000\151\162\198\255\048\159\195\255\043\153\240\255"
		.. "\127\141\218\255\013\141\012\000\092\147\255\255\141\039\229\255"
		.. "\227\227\203\255\228\064\049\000\162\016\032\000\094\136\208\255"
		.. "\149\063\033\000\073\126\012\000\070\175\028\000\152\226\224\255"
		.. "\197\250\052\000\252\089\194\255\202\083\029\000\244\255\006\000"
		.. "\167\071\206\255\234\151\049\000\113\104\252\255\135\129\229\255"
		.. "\168\026\023\000\044\220\253\255\016\224\242\255\036\088\052\000"
		.. "\240\213\016\000\234\156\208\255\010\141\247\255\241\192\007\000"
		.. "\238\025\223\255\012\136\206\255\128\098\020\000\147\241\196\255"
		.. "\200\128\247\255\227\217\033\000\053\254\019\000\138\164\246\255"
		.. "\140\172\020\000\134\167\217\255\213\092\001\000\245\213\253\255"
		.. "\053\064\210\255\064\201\048\000\026\171\225\255\127\058\053\000"
		.. "\025\147\063\000\151\233\209\255\149\233\020\000\209\011\195\255"
		.. "\153\209\255\255\160\173\247\255\119\062\244\255\096\071\003\000"
		.. "\214\082\051\000\045\083\061\000\235\098\224\255\018\173\245\255"
		.. "\162\053\044\000\034\182\048\000\129\048\000\000\210\220\236\255"
		.. "\220\171\215\255\228\060\207\255\015\146\058\000\153\020\237\255"
		.. "\221\246\220\255\078\210\198\255\239\224\050\000\020\109\218\255"
		.. "\040\105\253\255\099\161\008\000\035\149\057\000\085\165\060\000"
		.. "\157\159\004\000\221\225\053\000\242\232\239\255\214\214\244\255"
		.. "\205\017\244\255\020\254\028\000\204\128\053\000\212\072\239\255"
		.. "\205\159\006\000\213\241\204\255\112\091\028\000\168\135\048\000"
		.. "\168\024\004\000\102\028\055\000\199\145\219\255\112\090\026\000"
		.. "\214\137\222\255\044\012\027\000\088\068\063\000\088\051\045\000"
		.. "\070\120\238\255\167\162\248\255\254\174\232\255\078\050\026\000"
		.. "\020\255\045\000\253\001\250\255\230\165\044\000\155\003\220\255"
		.. "\065\137\222\255\050\170\047\000\132\168\222\255\019\212\241\255"
		.. "\092\252\249\255\090\199\053\000\110\073\028\000\218\131\044\000"
		.. "\081\119\037\000\078\210\003\000\204\075\246\255\030\047\054\000"
		.. "\116\130\057\000\250\033\215\255\136\010\052\000\161\182\025\000"
		.. "\120\141\192\255\012\238\016\000\101\135\045\000\101\026\213\255"
		.. "\222\097\061\000\247\143\244\255\117\222\039\000\245\076\063\000"
		.. "\244\041\005\000\142\074\046\000\212\236\045\000\186\103\040\000"
		.. "\061\077\238\255\009\120\199\255\119\141\025\000\183\137\029\000"
		.. "\010\173\198\255\105\093\057\000\208\096\060\000\106\162\231\255"
		.. "\105\052\030\000\129\114\037\000\043\153\240\255\243\114\243\255"
		.. "\164\108\000\000\045\057\058\000\094\111\226\255\170\013\225\255"
		.. "\076\183\217\255\250\013\225\255\218\150\230\255\199\150\204\255"
		.. "\078\193\017\000\170\166\024\000\093\075\026\000\051\051\039\000"
		.. "\055\189\060\000\094\239\223\255\162\119\047\000\046\092\215\255"
		.. "\027\186\195\255\004\205\229\255\082\183\056\000\179\031\050\000"
		.. "\077\010\035\000\009\096\060\000\122\129\060\000\001\072\246\255"
		.. "\088\171\254\255\221\245\237\255\140\046\004\000\032\161\047\000"
		.. "\023\045\049\000\180\042\192\255\007\066\021\000\067\252\217\255"
		.. "\121\137\022\000\062\109\030\000\068\015\011\000\226\001\228\255"
		.. "\211\223\237\255\023\192\007\000\142\185\054\000\193\046\214\255"
		.. "\077\255\061\000\128\121\012\000\062\117\201\255\136\177\213\255"
		.. "\012\231\000\000\003\042\027\000\200\103\215\255\018\055\022\000"
		.. "\197\148\040\000\060\136\029\000\039\249\255\255\017\057\197\255"
		.. "\209\054\040\000\071\129\236\255\015\028\209\255\221\255\017\000"
		.. "\255\013\247\255\141\035\214\255\109\014\008\000\002\059\036\000"
		.. "\113\247\224\255\198\031\032\000\198\058\231\255\226\110\207\255"
		.. "\214\008\201\255\109\109\051\000\115\216\026\000\029\028\052\000"
)

local ZETA_FWD: buffer = buffer.create(16 * 44 * 8)
local ZETA_INV: buffer = buffer.create(16 * 30 * 8)
local NTT_TMP: buffer = buffer.create(256 * 8)

local function CenterModQ(X: number): number
	local R = X % Q
	return if R > 4190208 then R - Q else R
end

local function WriteRadix8Half(
	Dst: buffer,
	Base: number,
	Y: number,
	Z7A: number,
	Z7B: number,
	Z8A: number,
	Z8B: number,
	Z8C: number,
	Z8D: number
): ()
	local YZ7A = CenterModQ(Y * Z7A)
	local YZ7B = CenterModQ(Y * Z7B)
	buffer.writef64(Dst, Base + 0, Y)
	buffer.writef64(Dst, Base + 8, Z7A)
	buffer.writef64(Dst, Base + 16, YZ7A)
	buffer.writef64(Dst, Base + 24, Z7B)
	buffer.writef64(Dst, Base + 32, -YZ7B)
	buffer.writef64(Dst, Base + 40, Z8A)
	buffer.writef64(Dst, Base + 48, CenterModQ(Y * Z8A))
	buffer.writef64(Dst, Base + 56, CenterModQ(Z7A * Z8A))
	buffer.writef64(Dst, Base + 64, CenterModQ(YZ7A * Z8A))
	buffer.writef64(Dst, Base + 72, Z8B)
	buffer.writef64(Dst, Base + 80, CenterModQ(Y * Z8B))
	buffer.writef64(Dst, Base + 88, CenterModQ(-Z7A * Z8B))
	buffer.writef64(Dst, Base + 96, CenterModQ(-YZ7A * Z8B))
	buffer.writef64(Dst, Base + 104, Z8C)
	buffer.writef64(Dst, Base + 112, CenterModQ(-Y * Z8C))
	buffer.writef64(Dst, Base + 120, CenterModQ(Z7B * Z8C))
	buffer.writef64(Dst, Base + 128, CenterModQ(-YZ7B * Z8C))
	buffer.writef64(Dst, Base + 136, Z8D)
	buffer.writef64(Dst, Base + 144, CenterModQ(-Y * Z8D))
	buffer.writef64(Dst, Base + 152, CenterModQ(-Z7B * Z8D))
	buffer.writef64(Dst, Base + 160, CenterModQ(YZ7B * Z8D))
end

for Block = 0, 15 do
	local SrcF = Block * 92
	local DstF = Block * 352
	local Y0 = buffer.readi32(ZETA_FWD_PACKED, SrcF + 0)
	local Y1 = buffer.readi32(ZETA_FWD_PACKED, SrcF + 4)
	local Y2 = buffer.readi32(ZETA_FWD_PACKED, SrcF + 8)
	buffer.writef64(ZETA_FWD, DstF + 0, Y0)
	buffer.writef64(ZETA_FWD, DstF + 8, Y0 * INV_Q)
	WriteRadix8Half(
		ZETA_FWD,
		DstF + 16,
		Y1,
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 12),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 16),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 28),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 32),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 36),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 40)
	)
	WriteRadix8Half(
		ZETA_FWD,
		DstF + 184,
		Y2,
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 20),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 24),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 44),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 48),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 52),
		buffer.readi32(ZETA_FWD_PACKED, SrcF + 56)
	)

	local SrcI = Block * 100
	local DstI = Block * 240
	for J = 0, 24 do
		local V = buffer.readi32(ZETA_INV_PACKED, SrcI + J * 4)
		buffer.writef64(ZETA_INV, DstI + J * 8, V)
	end
	buffer.writef64(ZETA_INV, DstI + 200, buffer.readi32(ZETA_INV_PACKED, SrcI + 32) * INV_Q)
	buffer.writef64(ZETA_INV, DstI + 208, buffer.readi32(ZETA_INV_PACKED, SrcI + 36) * INV_Q)
	buffer.writef64(ZETA_INV, DstI + 216, buffer.readi32(ZETA_INV_PACKED, SrcI + 40) * INV_Q)
	buffer.writef64(ZETA_INV, DstI + 224, buffer.readi32(ZETA_INV_PACKED, SrcI + 44) * INV_Q)
	buffer.writef64(ZETA_INV, DstI + 232, buffer.readi32(ZETA_INV_PACKED, SrcI + 88) * INV_Q)
end

local function ModQParam(Value: number, ModQVal: number, InvQVal: number, BiasVal: number): number
	return Value - math.floor(Value * InvQVal + BiasVal) * ModQVal
end

local function ModQLazyParam(Value: number, ModQVal: number, InvQVal: number): number
	return Value - math.floor(Value * InvQVal) * ModQVal
end

local function MulModQLazyParam(A: number, Z: number, ZInvQ: number, ModQVal: number): number
	return A * Z - math.floor(A * ZInvQ) * ModQVal
end

local function MulModQParam(A: number, Z: number, ZInvQ: number, ModQVal: number, BiasVal: number): number
	return A * Z - math.floor(A * ZInvQ + BiasVal) * ModQVal
end

local Ntt = {}

-- stylua: ignore start
@native
local function ForwardNTTCore(Src: buffer, SrcOffset: number, Dst: buffer, DstOffset: number, Count: number, ModQVal: number, InvQVal: number): ()
	local Zeta = ZETA_FWD
	local TmpBuf = NTT_TMP
	for PolyIdx = Count - 1, 0, -1 do
		local PolySrc = SrcOffset + PolyIdx * 1024
		local PolyDst = DstOffset + PolyIdx * 2048
		for Group = 0, 15 do
			local Base = PolySrc + Group * 4
			local TBase = Group * 8
			local _ = buffer.readu32(Src, Base)
			local _ = buffer.readu32(Src, Base + 960)
			local _ = buffer.readf64(TmpBuf, TBase) -- every "local _" read in this file places a bounds check up front
			local _ = buffer.readf64(TmpBuf, TBase + 1920)
			local A0, T0 = buffer.readu32(Src, Base + 0), MulModQLazyParam(buffer.readu32(Src, Base + 512), NZ01, NZ01_I, ModQVal); local C00, C08 = A0 + T0, A0 - T0
			local A1, T1 = buffer.readu32(Src, Base + 64), MulModQLazyParam(buffer.readu32(Src, Base + 576), NZ01, NZ01_I, ModQVal); local C01, C09 = A1 + T1, A1 - T1
			local A2, T2 = buffer.readu32(Src, Base + 128), MulModQLazyParam(buffer.readu32(Src, Base + 640), NZ01, NZ01_I, ModQVal); local C02, C10 = A2 + T2, A2 - T2
			local A3, T3 = buffer.readu32(Src, Base + 192), MulModQLazyParam(buffer.readu32(Src, Base + 704), NZ01, NZ01_I, ModQVal); local C03, C11 = A3 + T3, A3 - T3
			local A4, T4 = buffer.readu32(Src, Base + 256), MulModQLazyParam(buffer.readu32(Src, Base + 768), NZ01, NZ01_I, ModQVal); local C04, C12 = A4 + T4, A4 - T4
			local A5, T5 = buffer.readu32(Src, Base + 320), MulModQLazyParam(buffer.readu32(Src, Base + 832), NZ01, NZ01_I, ModQVal); local C05, C13 = A5 + T5, A5 - T5
			local A6, T6 = buffer.readu32(Src, Base + 384), MulModQLazyParam(buffer.readu32(Src, Base + 896), NZ01, NZ01_I, ModQVal); local C06, C14 = A6 + T6, A6 - T6
			local A7, T7 = buffer.readu32(Src, Base + 448), MulModQLazyParam(buffer.readu32(Src, Base + 960), NZ01, NZ01_I, ModQVal); local C07, C15 = A7 + T7, A7 - T7
			do
				local U = C04 * NZ02
				local E0, E4 = C00 + U, C00 - U
				local B2 = C02 * NZ04 + C06 * NZ06
				local B6 = C02 * NZ05 - C06 * NZ07
				local P0, P2, P4, P6 = E0 + B2, E0 - B2, E4 + B6, E4 - B6
				do local V = (C01 * NZ08 + C05 * NZ10) + (C03 * NZ12 + C07 * NZ14); buffer.writef64(TmpBuf, TBase + 0, ModQLazyParam(P0 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 128, ModQLazyParam(P0 - V, ModQVal, InvQVal)) end
				do local V = (C01 * NZ09 + C05 * NZ11) - (C03 * NZ13 + C07 * NZ15); buffer.writef64(TmpBuf, TBase + 256, ModQLazyParam(P2 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 384, ModQLazyParam(P2 - V, ModQVal, InvQVal)) end
				do local V = (C01 * NZ10 - C05 * NZ09) + (C03 * NZ15 + C07 * NZ12); buffer.writef64(TmpBuf, TBase + 512, ModQLazyParam(P4 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 640, ModQLazyParam(P4 - V, ModQVal, InvQVal)) end
				do local V = (C01 * NZ11 + C05 * NZ08) + (C03 * NZ14 - C07 * NZ13); buffer.writef64(TmpBuf, TBase + 768, ModQLazyParam(P6 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 896, ModQLazyParam(P6 - V, ModQVal, InvQVal)) end
			end
			do
				local U = C12 * NZ03
				local E0, E4 = C08 + U, C08 - U
				local B2 = C10 * NZ06 - C14 * NZ04
				local B6 = C10 * NZ07 + C14 * NZ05
				local P0, P2, P4, P6 = E0 + B2, E0 - B2, E4 + B6, E4 - B6
				do local V = (C09 * NZ12 + C13 * NZ15) + (C11 * NZ09 - C15 * NZ10); buffer.writef64(TmpBuf, TBase + 1024, ModQLazyParam(P0 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 1152, ModQLazyParam(P0 - V, ModQVal, InvQVal)) end
				do local V = (C09 * NZ13 - C13 * NZ14) + (C11 * NZ08 + C15 * NZ11); buffer.writef64(TmpBuf, TBase + 1280, ModQLazyParam(P2 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 1408, ModQLazyParam(P2 - V, ModQVal, InvQVal)) end
				do local V = (C09 * NZ14 + C13 * NZ12) - (C11 * NZ10 + C15 * NZ08); buffer.writef64(TmpBuf, TBase + 1536, ModQLazyParam(P4 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 1664, ModQLazyParam(P4 - V, ModQVal, InvQVal)) end
				do local V = (C09 * NZ15 + C13 * NZ13) + (C11 * NZ11 + C15 * NZ09); buffer.writef64(TmpBuf, TBase + 1792, ModQLazyParam(P6 + V, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 1920, ModQLazyParam(P6 - V, ModQVal, InvQVal)) end
			end
		end
		for Block = 0, 15 do
			local Base = PolyDst + Block * 128
			local TBase = Block * 128
			local ZBase = Block * 352
			local _ = buffer.readf64(Dst, Base)
			local _ = buffer.readf64(Dst, Base + 120)
			local _ = buffer.readf64(TmpBuf, TBase)
			local _ = buffer.readf64(TmpBuf, TBase + 120)
			local _ = buffer.readf64(Zeta, ZBase)
			local _ = buffer.readf64(Zeta, ZBase + 344)
			local Y0, Y0I = buffer.readf64(Zeta, ZBase + 0), buffer.readf64(Zeta, ZBase + 8)
			local A0, T0 = buffer.readf64(TmpBuf, TBase + 0), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 64), Y0, Y0I, ModQVal); local C00, C08 = A0 + T0, A0 - T0
			local A1, T1 = buffer.readf64(TmpBuf, TBase + 8), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 72), Y0, Y0I, ModQVal); local C01, C09 = A1 + T1, A1 - T1
			local A2, T2 = buffer.readf64(TmpBuf, TBase + 16), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 80), Y0, Y0I, ModQVal); local C02, C10 = A2 + T2, A2 - T2
			local A3, T3 = buffer.readf64(TmpBuf, TBase + 24), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 88), Y0, Y0I, ModQVal); local C03, C11 = A3 + T3, A3 - T3
			local A4, T4 = buffer.readf64(TmpBuf, TBase + 32), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 96), Y0, Y0I, ModQVal); local C04, C12 = A4 + T4, A4 - T4
			local A5, T5 = buffer.readf64(TmpBuf, TBase + 40), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 104), Y0, Y0I, ModQVal); local C05, C13 = A5 + T5, A5 - T5
			local A6, T6 = buffer.readf64(TmpBuf, TBase + 48), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 112), Y0, Y0I, ModQVal); local C06, C14 = A6 + T6, A6 - T6
			local A7, T7 = buffer.readf64(TmpBuf, TBase + 56), MulModQLazyParam(buffer.readf64(TmpBuf, TBase + 120), Y0, Y0I, ModQVal); local C07, C15 = A7 + T7, A7 - T7
			do
				local U = C04 * buffer.readf64(Zeta, ZBase + 16)
				local E0, E4 = C00 + U, C00 - U
				local B2 = C02 * buffer.readf64(Zeta, ZBase + 24) + C06 * buffer.readf64(Zeta, ZBase + 32)
				local B6 = C02 * buffer.readf64(Zeta, ZBase + 40) + C06 * buffer.readf64(Zeta, ZBase + 48)
				local P0, P2, P4, P6 = E0 + B2, E0 - B2, E4 + B6, E4 - B6
				do local V = (C01 * buffer.readf64(Zeta, ZBase + 56) + C05 * buffer.readf64(Zeta, ZBase + 64)) + (C03 * buffer.readf64(Zeta, ZBase + 72) + C07 * buffer.readf64(Zeta, ZBase + 80)); buffer.writef64(Dst, Base + 0, ModQLazyParam(P0 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 8, ModQLazyParam(P0 - V, ModQVal, InvQVal)) end
				do local V = (C01 * buffer.readf64(Zeta, ZBase + 88) + C05 * buffer.readf64(Zeta, ZBase + 96)) + (C03 * buffer.readf64(Zeta, ZBase + 104) + C07 * buffer.readf64(Zeta, ZBase + 112)); buffer.writef64(Dst, Base + 16, ModQLazyParam(P2 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 24, ModQLazyParam(P2 - V, ModQVal, InvQVal)) end
				do local V = (C01 * buffer.readf64(Zeta, ZBase + 120) + C05 * buffer.readf64(Zeta, ZBase + 128)) + (C03 * buffer.readf64(Zeta, ZBase + 136) + C07 * buffer.readf64(Zeta, ZBase + 144)); buffer.writef64(Dst, Base + 32, ModQLazyParam(P4 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 40, ModQLazyParam(P4 - V, ModQVal, InvQVal)) end
				do local V = (C01 * buffer.readf64(Zeta, ZBase + 152) + C05 * buffer.readf64(Zeta, ZBase + 160)) + (C03 * buffer.readf64(Zeta, ZBase + 168) + C07 * buffer.readf64(Zeta, ZBase + 176)); buffer.writef64(Dst, Base + 48, ModQLazyParam(P6 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 56, ModQLazyParam(P6 - V, ModQVal, InvQVal)) end
			end
			do
				local U = C12 * buffer.readf64(Zeta, ZBase + 184)
				local E0, E4 = C08 + U, C08 - U
				local B2 = C10 * buffer.readf64(Zeta, ZBase + 192) + C14 * buffer.readf64(Zeta, ZBase + 200)
				local B6 = C10 * buffer.readf64(Zeta, ZBase + 208) + C14 * buffer.readf64(Zeta, ZBase + 216)
				local P0, P2, P4, P6 = E0 + B2, E0 - B2, E4 + B6, E4 - B6
				do local V = (C09 * buffer.readf64(Zeta, ZBase + 224) + C13 * buffer.readf64(Zeta, ZBase + 232)) + (C11 * buffer.readf64(Zeta, ZBase + 240) + C15 * buffer.readf64(Zeta, ZBase + 248)); buffer.writef64(Dst, Base + 64, ModQLazyParam(P0 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 72, ModQLazyParam(P0 - V, ModQVal, InvQVal)) end
				do local V = (C09 * buffer.readf64(Zeta, ZBase + 256) + C13 * buffer.readf64(Zeta, ZBase + 264)) + (C11 * buffer.readf64(Zeta, ZBase + 272) + C15 * buffer.readf64(Zeta, ZBase + 280)); buffer.writef64(Dst, Base + 80, ModQLazyParam(P2 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 88, ModQLazyParam(P2 - V, ModQVal, InvQVal)) end
				do local V = (C09 * buffer.readf64(Zeta, ZBase + 288) + C13 * buffer.readf64(Zeta, ZBase + 296)) + (C11 * buffer.readf64(Zeta, ZBase + 304) + C15 * buffer.readf64(Zeta, ZBase + 312)); buffer.writef64(Dst, Base + 96, ModQLazyParam(P4 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 104, ModQLazyParam(P4 - V, ModQVal, InvQVal)) end
				do local V = (C09 * buffer.readf64(Zeta, ZBase + 320) + C13 * buffer.readf64(Zeta, ZBase + 328)) + (C11 * buffer.readf64(Zeta, ZBase + 336) + C15 * buffer.readf64(Zeta, ZBase + 344)); buffer.writef64(Dst, Base + 112, ModQLazyParam(P6 + V, ModQVal, InvQVal)); buffer.writef64(Dst, Base + 120, ModQLazyParam(P6 - V, ModQVal, InvQVal)) end
			end
		end
	end
end

@native
local function InverseNTTCore(Poly: buffer, BaseOffset: number, Count: number, ModQVal: number, InvQVal: number, BiasVal: number): ()
	local Zeta = ZETA_INV
	local TmpBuf = NTT_TMP
	for PolyIdx = 0, Count - 1 do
		local PolySrc = BaseOffset + PolyIdx * 2048
		local PolyBase = BaseOffset + PolyIdx * 1024
		for Block = 0, 15 do
			local Base = PolySrc + Block * 128
			local TBase = Block * 128
			local ZBase = Block * 240
			local _ = buffer.readf64(Poly, Base)
			local _ = buffer.readf64(Poly, Base + 120)
			local _ = buffer.readf64(TmpBuf, TBase)
			local _ = buffer.readf64(TmpBuf, TBase + 120)
			local _ = buffer.readf64(Zeta, ZBase)
			local _ = buffer.readf64(Zeta, ZBase + 232)
			local A00, A01, A02, A03 = buffer.readf64(Poly, Base + 0), buffer.readf64(Poly, Base + 8), buffer.readf64(Poly, Base + 16), buffer.readf64(Poly, Base + 24)
			local S00, D00, S01, D01 = A00 + A01, A00 - A01, A02 + A03, A02 - A03
			local C00 = S00 + S01; local C01 = ModQLazyParam(D00 * buffer.readf64(Zeta, ZBase + 0) + D01 * buffer.readf64(Zeta, ZBase + 8), ModQVal, InvQVal); local C02 = MulModQLazyParam(S00 - S01, buffer.readf64(Zeta, ZBase + 64), buffer.readf64(Zeta, ZBase + 200), ModQVal); local C03 = ModQLazyParam(D00 * buffer.readf64(Zeta, ZBase + 96) - D01 * buffer.readf64(Zeta, ZBase + 104), ModQVal, InvQVal)
			local A04, A05, A06, A07 = buffer.readf64(Poly, Base + 32), buffer.readf64(Poly, Base + 40), buffer.readf64(Poly, Base + 48), buffer.readf64(Poly, Base + 56)
			local S02, D02, S03, D03 = A04 + A05, A04 - A05, A06 + A07, A06 - A07
			local C04 = S02 + S03; local C05 = ModQLazyParam(D02 * buffer.readf64(Zeta, ZBase + 16) + D03 * buffer.readf64(Zeta, ZBase + 24), ModQVal, InvQVal); local C06 = MulModQLazyParam(S02 - S03, buffer.readf64(Zeta, ZBase + 72), buffer.readf64(Zeta, ZBase + 208), ModQVal); local C07 = ModQLazyParam(D02 * buffer.readf64(Zeta, ZBase + 112) - D03 * buffer.readf64(Zeta, ZBase + 120), ModQVal, InvQVal)
			local A08, A09, A10, A11 = buffer.readf64(Poly, Base + 64), buffer.readf64(Poly, Base + 72), buffer.readf64(Poly, Base + 80), buffer.readf64(Poly, Base + 88)
			local S04, D04, S05, D05 = A08 + A09, A08 - A09, A10 + A11, A10 - A11
			local C08 = S04 + S05; local C09 = ModQLazyParam(D04 * buffer.readf64(Zeta, ZBase + 32) + D05 * buffer.readf64(Zeta, ZBase + 40), ModQVal, InvQVal); local C10 = MulModQLazyParam(S04 - S05, buffer.readf64(Zeta, ZBase + 80), buffer.readf64(Zeta, ZBase + 216), ModQVal); local C11 = ModQLazyParam(D04 * buffer.readf64(Zeta, ZBase + 128) - D05 * buffer.readf64(Zeta, ZBase + 136), ModQVal, InvQVal)
			local A12, A13, A14, A15 = buffer.readf64(Poly, Base + 96), buffer.readf64(Poly, Base + 104), buffer.readf64(Poly, Base + 112), buffer.readf64(Poly, Base + 120)
			local S06, D06, S07, D07 = A12 + A13, A12 - A13, A14 + A15, A14 - A15
			local C12 = S06 + S07; local C13 = ModQLazyParam(D06 * buffer.readf64(Zeta, ZBase + 48) + D07 * buffer.readf64(Zeta, ZBase + 56), ModQVal, InvQVal); local C14 = MulModQLazyParam(S06 - S07, buffer.readf64(Zeta, ZBase + 88), buffer.readf64(Zeta, ZBase + 224), ModQVal); local C15 = ModQLazyParam(D06 * buffer.readf64(Zeta, ZBase + 144) - D07 * buffer.readf64(Zeta, ZBase + 152), ModQVal, InvQVal)
			local Y1 = buffer.readf64(Zeta, ZBase + 160); local Y2 = buffer.readf64(Zeta, ZBase + 168); local Y0 = buffer.readf64(Zeta, ZBase + 176); local Y1Y0 = buffer.readf64(Zeta, ZBase + 184); local Y2Y0 = buffer.readf64(Zeta, ZBase + 192); local Y0I = buffer.readf64(Zeta, ZBase + 232)
			do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; buffer.writef64(TmpBuf, TBase + 0, ModQLazyParam(S0 + S1, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 32, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 64, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 96, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
			do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; buffer.writef64(TmpBuf, TBase + 8, S0 + S1); buffer.writef64(TmpBuf, TBase + 40, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 72, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 104, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
			do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; buffer.writef64(TmpBuf, TBase + 16, S0 + S1); buffer.writef64(TmpBuf, TBase + 48, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 80, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 112, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
			do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; buffer.writef64(TmpBuf, TBase + 24, S0 + S1); buffer.writef64(TmpBuf, TBase + 56, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 88, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 120, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
		end
		for Group = 0, 15 do
			local TBase = Group * 8
			local Base = PolyBase + Group * 4
			local _ = buffer.readu32(Poly, Base)
			local _ = buffer.readu32(Poly, Base + 960)
			local _ = buffer.readf64(TmpBuf, TBase)
			local _ = buffer.readf64(TmpBuf, TBase + 1920)
			local A00, A01, A02, A03 = buffer.readf64(TmpBuf, TBase + 0), buffer.readf64(TmpBuf, TBase + 128), buffer.readf64(TmpBuf, TBase + 256), buffer.readf64(TmpBuf, TBase + 384)
			local S00, D00, S01, D01 = A00 + A01, A00 - A01, A02 + A03, A02 - A03
			local C00 = S00 + S01; local C01 = ModQLazyParam(D00 * IZ15 + D01 * IZ14, ModQVal, InvQVal); local C02 = MulModQLazyParam(S00 - S01, IZ07, IZ07_I, ModQVal); local C03 = ModQLazyParam(D00 * IZ11 - D01 * IZ10, ModQVal, InvQVal)
			local A04, A05, A06, A07 = buffer.readf64(TmpBuf, TBase + 512), buffer.readf64(TmpBuf, TBase + 640), buffer.readf64(TmpBuf, TBase + 768), buffer.readf64(TmpBuf, TBase + 896)
			local S02, D02, S03, D03 = A04 + A05, A04 - A05, A06 + A07, A06 - A07
			local C04 = S02 + S03; local C05 = ModQLazyParam(D02 * IZ13 + D03 * IZ12, ModQVal, InvQVal); local C06 = MulModQLazyParam(S02 - S03, IZ06, IZ06_I, ModQVal); local C07 = ModQLazyParam(D02 * IZ08 + D03 * IZ09, ModQVal, InvQVal)
			local A08, A09, A10, A11 = buffer.readf64(TmpBuf, TBase + 1024), buffer.readf64(TmpBuf, TBase + 1152), buffer.readf64(TmpBuf, TBase + 1280), buffer.readf64(TmpBuf, TBase + 1408)
			local S04, D04, S05, D05 = A08 + A09, A08 - A09, A10 + A11, A10 - A11
			local C08 = S04 + S05; local C09 = ModQLazyParam(D04 * IZ11 + D05 * IZ10, ModQVal, InvQVal); local C10 = MulModQLazyParam(S04 - S05, IZ05, IZ05_I, ModQVal); local C11 = ModQLazyParam(D04 * IZ14 + D05 * IZ15, ModQVal, InvQVal)
			local A12, A13, A14, A15 = buffer.readf64(TmpBuf, TBase + 1536), buffer.readf64(TmpBuf, TBase + 1664), buffer.readf64(TmpBuf, TBase + 1792), buffer.readf64(TmpBuf, TBase + 1920)
			local S06, D06, S07, D07 = A12 + A13, A12 - A13, A14 + A15, A14 - A15
			local C12 = S06 + S07; local C13 = ModQLazyParam(D06 * IZ09 + D07 * IZ08, ModQVal, InvQVal); local C14 = MulModQLazyParam(S06 - S07, IZ04, IZ04_I, ModQVal); local C15 = ModQLazyParam(-D06 * IZ13 + D07 * IZ12, ModQVal, InvQVal)
			do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 0, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 512, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 256, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 768, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
			do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 64, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 576, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 320, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 832, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
			do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 128, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 640, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 384, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 896, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
			do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 192, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 704, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 448, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 960, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
		end
	end
end

@native
local function InverseNTTProductCore(Factor: buffer, FactorOffset: number, Source: buffer, SourceOffset: number, Poly: buffer, BaseOffset: number, Count: number, ModQVal: number, InvQVal: number, BiasVal: number): ()
	local Zeta = ZETA_INV
	local TmpBuf = NTT_TMP
	for PolyIdx = 0, Count - 1 do
		local PolySrc = SourceOffset + PolyIdx * 2048
		local PolyBase = BaseOffset + PolyIdx * 1024
		for Block = 0, 15 do
			local FactorBase = FactorOffset + Block * 128
			local SourceBase = PolySrc + Block * 128
			local TBase = Block * 128
			local ZBase = Block * 240
			local _ = buffer.readf64(Factor, FactorBase)
			local _ = buffer.readf64(Factor, FactorBase + 120)
			local _ = buffer.readf64(Source, SourceBase)
			local _ = buffer.readf64(Source, SourceBase + 120)
			local _ = buffer.readf64(TmpBuf, TBase)
			local _ = buffer.readf64(TmpBuf, TBase + 120)
			local _ = buffer.readf64(Zeta, ZBase)
			local _ = buffer.readf64(Zeta, ZBase + 232)
			local A00 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 0) * buffer.readf64(Source, SourceBase + 0), ModQVal, InvQVal); local A01 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 8) * buffer.readf64(Source, SourceBase + 8), ModQVal, InvQVal); local A02 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 16) * buffer.readf64(Source, SourceBase + 16), ModQVal, InvQVal); local A03 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 24) * buffer.readf64(Source, SourceBase + 24), ModQVal, InvQVal)
			local S00, D00, S01, D01 = A00 + A01, A00 - A01, A02 + A03, A02 - A03
			local C00 = S00 + S01; local C01 = ModQLazyParam(D00 * buffer.readf64(Zeta, ZBase + 0) + D01 * buffer.readf64(Zeta, ZBase + 8), ModQVal, InvQVal); local C02 = MulModQLazyParam(S00 - S01, buffer.readf64(Zeta, ZBase + 64), buffer.readf64(Zeta, ZBase + 200), ModQVal); local C03 = ModQLazyParam(D00 * buffer.readf64(Zeta, ZBase + 96) - D01 * buffer.readf64(Zeta, ZBase + 104), ModQVal, InvQVal)
			local A04 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 32) * buffer.readf64(Source, SourceBase + 32), ModQVal, InvQVal); local A05 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 40) * buffer.readf64(Source, SourceBase + 40), ModQVal, InvQVal); local A06 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 48) * buffer.readf64(Source, SourceBase + 48), ModQVal, InvQVal); local A07 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 56) * buffer.readf64(Source, SourceBase + 56), ModQVal, InvQVal)
			local S02, D02, S03, D03 = A04 + A05, A04 - A05, A06 + A07, A06 - A07
			local C04 = S02 + S03; local C05 = ModQLazyParam(D02 * buffer.readf64(Zeta, ZBase + 16) + D03 * buffer.readf64(Zeta, ZBase + 24), ModQVal, InvQVal); local C06 = MulModQLazyParam(S02 - S03, buffer.readf64(Zeta, ZBase + 72), buffer.readf64(Zeta, ZBase + 208), ModQVal); local C07 = ModQLazyParam(D02 * buffer.readf64(Zeta, ZBase + 112) - D03 * buffer.readf64(Zeta, ZBase + 120), ModQVal, InvQVal)
			local A08 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 64) * buffer.readf64(Source, SourceBase + 64), ModQVal, InvQVal); local A09 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 72) * buffer.readf64(Source, SourceBase + 72), ModQVal, InvQVal); local A10 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 80) * buffer.readf64(Source, SourceBase + 80), ModQVal, InvQVal); local A11 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 88) * buffer.readf64(Source, SourceBase + 88), ModQVal, InvQVal)
			local S04, D04, S05, D05 = A08 + A09, A08 - A09, A10 + A11, A10 - A11
			local C08 = S04 + S05; local C09 = ModQLazyParam(D04 * buffer.readf64(Zeta, ZBase + 32) + D05 * buffer.readf64(Zeta, ZBase + 40), ModQVal, InvQVal); local C10 = MulModQLazyParam(S04 - S05, buffer.readf64(Zeta, ZBase + 80), buffer.readf64(Zeta, ZBase + 216), ModQVal); local C11 = ModQLazyParam(D04 * buffer.readf64(Zeta, ZBase + 128) - D05 * buffer.readf64(Zeta, ZBase + 136), ModQVal, InvQVal)
			local A12 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 96) * buffer.readf64(Source, SourceBase + 96), ModQVal, InvQVal); local A13 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 104) * buffer.readf64(Source, SourceBase + 104), ModQVal, InvQVal); local A14 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 112) * buffer.readf64(Source, SourceBase + 112), ModQVal, InvQVal); local A15 = ModQLazyParam(buffer.readf64(Factor, FactorBase + 120) * buffer.readf64(Source, SourceBase + 120), ModQVal, InvQVal)
			local S06, D06, S07, D07 = A12 + A13, A12 - A13, A14 + A15, A14 - A15
			local C12 = S06 + S07; local C13 = ModQLazyParam(D06 * buffer.readf64(Zeta, ZBase + 48) + D07 * buffer.readf64(Zeta, ZBase + 56), ModQVal, InvQVal); local C14 = MulModQLazyParam(S06 - S07, buffer.readf64(Zeta, ZBase + 88), buffer.readf64(Zeta, ZBase + 224), ModQVal); local C15 = ModQLazyParam(D06 * buffer.readf64(Zeta, ZBase + 144) - D07 * buffer.readf64(Zeta, ZBase + 152), ModQVal, InvQVal)
			local Y1 = buffer.readf64(Zeta, ZBase + 160); local Y2 = buffer.readf64(Zeta, ZBase + 168); local Y0 = buffer.readf64(Zeta, ZBase + 176); local Y1Y0 = buffer.readf64(Zeta, ZBase + 184); local Y2Y0 = buffer.readf64(Zeta, ZBase + 192); local Y0I = buffer.readf64(Zeta, ZBase + 232)
			do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; buffer.writef64(TmpBuf, TBase + 0, ModQLazyParam(S0 + S1, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 32, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 64, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 96, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
			do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; buffer.writef64(TmpBuf, TBase + 8, S0 + S1); buffer.writef64(TmpBuf, TBase + 40, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 72, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 104, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
			do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; buffer.writef64(TmpBuf, TBase + 16, S0 + S1); buffer.writef64(TmpBuf, TBase + 48, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 80, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 112, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
			do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; buffer.writef64(TmpBuf, TBase + 24, S0 + S1); buffer.writef64(TmpBuf, TBase + 56, ModQLazyParam(D0 * Y1 + D1 * Y2, ModQVal, InvQVal)); buffer.writef64(TmpBuf, TBase + 88, MulModQLazyParam(S0 - S1, Y0, Y0I, ModQVal)); buffer.writef64(TmpBuf, TBase + 120, ModQLazyParam(D0 * Y1Y0 - D1 * Y2Y0, ModQVal, InvQVal)) end
		end
		for Group = 0, 15 do
			local TBase = Group * 8
			local Base = PolyBase + Group * 4
			local _ = buffer.readu32(Poly, Base)
			local _ = buffer.readu32(Poly, Base + 960)
			local _ = buffer.readf64(TmpBuf, TBase)
			local _ = buffer.readf64(TmpBuf, TBase + 1920)
			local A00, A01, A02, A03 = buffer.readf64(TmpBuf, TBase + 0), buffer.readf64(TmpBuf, TBase + 128), buffer.readf64(TmpBuf, TBase + 256), buffer.readf64(TmpBuf, TBase + 384)
			local S00, D00, S01, D01 = A00 + A01, A00 - A01, A02 + A03, A02 - A03
			local C00 = S00 + S01; local C01 = ModQLazyParam(D00 * IZ15 + D01 * IZ14, ModQVal, InvQVal); local C02 = MulModQLazyParam(S00 - S01, IZ07, IZ07_I, ModQVal); local C03 = ModQLazyParam(D00 * IZ11 - D01 * IZ10, ModQVal, InvQVal)
			local A04, A05, A06, A07 = buffer.readf64(TmpBuf, TBase + 512), buffer.readf64(TmpBuf, TBase + 640), buffer.readf64(TmpBuf, TBase + 768), buffer.readf64(TmpBuf, TBase + 896)
			local S02, D02, S03, D03 = A04 + A05, A04 - A05, A06 + A07, A06 - A07
			local C04 = S02 + S03; local C05 = ModQLazyParam(D02 * IZ13 + D03 * IZ12, ModQVal, InvQVal); local C06 = MulModQLazyParam(S02 - S03, IZ06, IZ06_I, ModQVal); local C07 = ModQLazyParam(D02 * IZ08 + D03 * IZ09, ModQVal, InvQVal)
			local A08, A09, A10, A11 = buffer.readf64(TmpBuf, TBase + 1024), buffer.readf64(TmpBuf, TBase + 1152), buffer.readf64(TmpBuf, TBase + 1280), buffer.readf64(TmpBuf, TBase + 1408)
			local S04, D04, S05, D05 = A08 + A09, A08 - A09, A10 + A11, A10 - A11
			local C08 = S04 + S05; local C09 = ModQLazyParam(D04 * IZ11 + D05 * IZ10, ModQVal, InvQVal); local C10 = MulModQLazyParam(S04 - S05, IZ05, IZ05_I, ModQVal); local C11 = ModQLazyParam(D04 * IZ14 + D05 * IZ15, ModQVal, InvQVal)
			local A12, A13, A14, A15 = buffer.readf64(TmpBuf, TBase + 1536), buffer.readf64(TmpBuf, TBase + 1664), buffer.readf64(TmpBuf, TBase + 1792), buffer.readf64(TmpBuf, TBase + 1920)
			local S06, D06, S07, D07 = A12 + A13, A12 - A13, A14 + A15, A14 - A15
			local C12 = S06 + S07; local C13 = ModQLazyParam(D06 * IZ09 + D07 * IZ08, ModQVal, InvQVal); local C14 = MulModQLazyParam(S06 - S07, IZ04, IZ04_I, ModQVal); local C15 = ModQLazyParam(-D06 * IZ13 + D07 * IZ12, ModQVal, InvQVal)
			do local S0, D0 = C00 + C04, C00 - C04; local S1, D1 = C08 + C12, C08 - C12; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 0, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 512, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 256, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 768, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
			do local S0, D0 = C01 + C05, C01 - C05; local S1, D1 = C09 + C13, C09 - C13; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 64, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 576, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 320, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 832, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
			do local S0, D0 = C02 + C06, C02 - C06; local S1, D1 = C10 + C14, C10 - C14; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 128, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 640, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 384, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 896, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
			do local S0, D0 = C03 + C07, C03 - C07; local S1, D1 = C11 + C15, C11 - C15; local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF; buffer.writeu32(Poly, Base + 192, MulModQParam(S0 + S1, INV_N, INV_N_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 704, MulModQParam(S0 - S1, IZ01_SCALED, IZ01_SCALED_INVQ, ModQVal, BiasVal)); buffer.writeu32(Poly, Base + 448, ModQParam(K1 + K2, ModQVal, InvQVal, BiasVal)); buffer.writeu32(Poly, Base + 960, ModQParam(K1 - K2, ModQVal, InvQVal, BiasVal)) end
		end
	end
end
-- stylua: ignore end

function Ntt.ForwardNTTVec(Src: buffer, Dst: buffer, Count: number): ()
	ForwardNTTCore(Src, 0, Dst, 0, Count, Q, INV_Q)
end

function Ntt.InverseNTTVec(Poly: buffer, Count: number): ()
	InverseNTTCore(Poly, 0, Count, Q, INV_Q, BIAS)
end

function Ntt.InverseNTTProductVec(Factor: buffer, Source: buffer, Destination: buffer, Count: number): ()
	InverseNTTProductCore(Factor, 0, Source, 0, Destination, 0, Count, Q, INV_Q, BIAS)
end

function Ntt.InverseNTTProduct(
	Factor: buffer,
	Source: buffer,
	SourceOffset: number,
	Poly: buffer,
	BaseOffset: number
): ()
	InverseNTTProductCore(Factor, 0, Source, SourceOffset, Poly, BaseOffset, 1, Q, INV_Q, BIAS)
end

function Ntt.InverseNTTProductCentered(
	Factor: buffer,
	Source: buffer,
	SourceOffset: number,
	Poly: buffer,
	BaseOffset: number
): ()
	InverseNTTProductCore(Factor, 0, Source, SourceOffset, Poly, BaseOffset, 1, Q, INV_Q, 0.5)
end

function Ntt.ClearCaches(): ()
	buffer.fill(NTT_TMP, 0, 0)
end

return table.freeze(Ntt)
