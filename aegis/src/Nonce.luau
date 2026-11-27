--!strict
--[[
	Aegis.Nonce — server-issued, single-use action tokens with expiry.

	Problem this solves: some actions are only valid in a specific order or after
	a server-side precondition (you finished the round, you reached the shop, the
	server rolled your loot). A client that can call the "claim" remote whenever
	it likes can replay it, reorder it, or fire it before the precondition holds.

	Pattern: the SERVER issues a nonce the moment the precondition becomes true,
	tied to a subject (usually the player's UserId) and a purpose. The client must
	present that exact nonce to perform the action. The nonce is consumed on first
	use and expires on a timer, so it cannot be replayed or hoarded.

	Honest scope: the token is an unguessable-enough opaque handle, NOT a
	cryptographic signature. Its security comes from (a) the server being the only
	issuer and (b) single-use consumption — not from the client being unable to
	forge it offline. Do not treat a presented nonce as proof of anything the
	server did not itself gate when it issued the nonce. For value transfer, also
	re-check the precondition at consume time.
]]

local Nonce = {}
Nonce.__index = Nonce

type Record = {
	subject: string,
	purpose: string,
	expiresAt: number,
}

export type Nonce = typeof(setmetatable(
	{} :: {
		ttlSeconds: number,
		clock: () -> number,
		generate: () -> string,
		records: { [string]: Record },
	},
	Nonce
))

export type Options = {
	ttlSeconds: number?, -- default 30s
	clock: (() -> number)?, -- injectable for tests
	generate: (() -> string)?, -- injectable token source
}

-- Default generator: 128 bits of math.random spread across hex. Unpredictable
-- enough that a client cannot practically guess a live nonce; not a KDF.
local function defaultGenerate(): string
	local parts = table.create(8)
	for i = 1, 8 do
		parts[i] = string.format("%04x", math.random(0, 0xffff))
	end
	return table.concat(parts)
end

function Nonce.new(options: Options?): Nonce
	local o = options or {}
	return setmetatable({
		ttlSeconds = o.ttlSeconds or 30,
		clock = o.clock or os.clock,
		generate = o.generate or defaultGenerate,
		records = {},
	}, Nonce)
end

-- Issue a nonce for (subject, purpose). Returns the token string.
function Nonce.issue(self: Nonce, subject: string, purpose: string): string
	local token = self.generate()
	self.records[token] = {
		subject = subject,
		purpose = purpose,
		expiresAt = self.clock() + self.ttlSeconds,
	}
	return token
end

-- Consume a nonce. Returns true only if it exists, matches subject+purpose, and
-- is unexpired. Consumption is atomic: a second call with the same token fails.
function Nonce.consume(self: Nonce, subject: string, purpose: string, token: string): boolean
	if type(token) ~= "string" then
		return false
	end
	local record = self.records[token]
	if not record then
		return false
	end
	-- Invalidate first so a re-entrant/racing call cannot double-consume.
	self.records[token] = nil
	if record.subject ~= subject or record.purpose ~= purpose then
		return false
	end
	if self.clock() > record.expiresAt then
		return false
	end
	return true
end

-- Drop expired records. Call periodically (e.g. every ~ttl seconds) so the
-- table does not grow with nonces that were issued but never consumed.
function Nonce.sweep(self: Nonce)
	local now = self.clock()
	for token, record in self.records do
		if now > record.expiresAt then
			self.records[token] = nil
		end
	end
end

-- Forget every outstanding nonce for a subject (call when a player leaves).
function Nonce.forgetSubject(self: Nonce, subject: string)
	for token, record in self.records do
		if record.subject == subject then
			self.records[token] = nil
		end
	end
end

return Nonce
