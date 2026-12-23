--!strict
local Silent = string.lower((...) or "") == "silent"
local Testing = require("./")
Testing.Verbose = not Silent

local function Loaded(Suite: unknown): ()
	if type(Suite) == "string" then
		error(`A test suite failed to load: {Suite}`, 0)
	end
end

Loaded(require("./suites/AEAD"))
Loaded(require("./suites/AES"))
Loaded(require("./suites/Base64"))
Loaded(require("./suites/Blake3"))
Loaded(require("./suites/ChaCha"))
Loaded(require("./suites/ClearCaches"))
Loaded(require("./suites/CSPRNG"))
Loaded(require("./suites/Digests"))
Loaded(require("./suites/Ed25519"))
Loaded(require("./suites/Functions"))
Loaded(require("./suites/HKDF"))
Loaded(require("./suites/HMAC"))
Loaded(require("./suites/KMAC"))
Loaded(require("./suites/MD5"))
Loaded(require("./suites/MLDSA"))
Loaded(require("./suites/MLKEM"))
Loaded(require("./suites/Poly1305"))
Loaded(require("./suites/PreparedKeys"))
Loaded(require("./suites/SHA1"))
Loaded(require("./suites/SHA224"))
Loaded(require("./suites/SHA256"))
Loaded(require("./suites/SHA3"))
Loaded(require("./suites/SHA384"))
Loaded(require("./suites/SHA512"))
Loaded(require("./suites/UntrustedInput"))
Loaded(require("./suites/X25519"))
Loaded(require("./suites/XOR"))

Testing.Complete()

if Testing.Failed > 0 then
	error(`{Testing.Failed} of {Testing.Count} tests failed`, 0)
end

return Testing
