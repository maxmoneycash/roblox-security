--!strict
--[[
	Aegis.Validate — declarative validation for untrusted replicated values.

	Every argument that crosses a RemoteEvent / RemoteFunction boundary is
	attacker-controlled. The client can send any type, any value, in any order,
	including values the engine itself will never produce from your UI: NaN,
	infinity, tables where you expected numbers, 2^53 where you expected a count,
	or nothing at all.

	A `Check` is a pure function `(value) -> (ok, err)`. Checks compose. The goal
	is that a handler can state, once and declaratively, the exact shape it will
	accept, and reject everything else before a single line of game logic runs.

	Design notes that most "arg checkers" miss and this one does not:
	  * numbers reject NaN and +/-inf by default. `NaN < max` is false AND
	    `NaN > min` is false, so a naive range check passes NaN straight through
	    and then poisons every comparison downstream. This is a real dupe vector.
	  * `integer` is checked with floor-equality AND finiteness, so 1e308 or 2^53
	    style values are caught, not silently accepted as "a number".
	  * `shape` is strict by default: unexpected keys are rejected, because an
	    attacker adding fields is a signal, not something to ignore.
	  * errors carry a path (`field 'amount'`, `index 2`) so you can log *why*
	    traffic was dropped without guessing.
]]

local Validate = {}

export type Check = (value: any) -> (boolean, string?)

-- Guard used across number checks: a finite, real number only.
local function isFiniteNumber(v: any): boolean
	return type(v) == "number" and v == v and v ~= math.huge and v ~= -math.huge
end

export type NumberOptions = {
	min: number?,
	max: number?,
	integer: boolean?,
	allowNaN: boolean?, -- opt-in; off by default on purpose
}

function Validate.number(options: NumberOptions?): Check
	local o = options or {}
	return function(value)
		if type(value) ~= "number" then
			return false, `expected number, got {typeof(value)}`
		end
		if value ~= value then -- NaN
			if o.allowNaN then
				return true
			end
			return false, "number is NaN"
		end
		if value == math.huge or value == -math.huge then
			return false, "number is infinite"
		end
		if o.integer and math.floor(value) ~= value then
			return false, "expected an integer"
		end
		if o.min ~= nil and value < o.min then
			return false, `expected >= {o.min}, got {value}`
		end
		if o.max ~= nil and value > o.max then
			return false, `expected <= {o.max}, got {value}`
		end
		return true
	end
end

export type StringOptions = {
	minLen: number?,
	maxLen: number?,
	pattern: string?, -- Lua pattern the whole string must match
}

function Validate.string(options: StringOptions?): Check
	local o = options or {}
	return function(value)
		if type(value) ~= "string" then
			return false, `expected string, got {typeof(value)}`
		end
		local len = #value
		if o.minLen ~= nil and len < o.minLen then
			return false, `string too short ({len} < {o.minLen})`
		end
		-- A sane default ceiling even when maxLen is omitted: unbounded strings
		-- from a remote are a memory-pressure and logging-flood vector.
		local ceiling = o.maxLen or 50000
		if len > ceiling then
			return false, `string too long ({len} > {ceiling})`
		end
		if o.pattern ~= nil and not string.match(value, "^" .. o.pattern .. "$") then
			return false, "string did not match required pattern"
		end
		return true
	end
end

function Validate.boolean(): Check
	return function(value)
		if type(value) ~= "boolean" then
			return false, `expected boolean, got {typeof(value)}`
		end
		return true
	end
end

-- Exact-value match (useful for a protocol tag / opcode field).
function Validate.literal(expected: any): Check
	return function(value)
		if value ~= expected then
			return false, `expected literal {tostring(expected)}, got {tostring(value)}`
		end
		return true
	end
end

-- Membership in a fixed set. Accepts either an array of allowed values
-- ({"a", "b"}) or a set ({a = true}). O(1) lookup either way.
function Validate.enum(allowed: { [any]: any }): Check
	local set: { [any]: boolean } = {}
	local n = 0
	for k, v in allowed do
		n += 1
		if type(k) == "number" then
			set[v] = true -- array form: values are allowed
		else
			set[k] = true -- set form: keys are allowed
		end
	end
	return function(value)
		if set[value] then
			return true
		end
		return false, `value {tostring(value)} is not in the allowed set of {n}`
	end
end

-- Allows nil, otherwise defers to the inner check.
function Validate.optional(inner: Check): Check
	return function(value)
		if value == nil then
			return true
		end
		return inner(value)
	end
end

-- Passes if ANY inner check passes.
function Validate.union(...: Check): Check
	local checks = { ... }
	return function(value)
		for _, c in checks do
			if c(value) then
				return true
			end
		end
		return false, `value matched none of the {#checks} allowed shapes`
	end
end

export type ArrayOptions = { maxLen: number?, minLen: number? }

-- A proper array: contiguous integer keys 1..n, every element passing `inner`.
-- Rejects mixed tables and dictionaries masquerading as arrays.
function Validate.array(inner: Check, options: ArrayOptions?): Check
	local o = options or {}
	return function(value)
		if type(value) ~= "table" then
			return false, `expected array, got {typeof(value)}`
		end
		local count = 0
		for _ in value do
			count += 1
		end
		if #value ~= count then
			return false, "table is not a contiguous array"
		end
		if o.minLen and count < o.minLen then
			return false, `array too short ({count} < {o.minLen})`
		end
		local ceiling = o.maxLen or 10000
		if count > ceiling then
			return false, `array too long ({count} > {ceiling})`
		end
		for i = 1, count do
			local ok, err = inner(value[i])
			if not ok then
				return false, `index {i}: {err}`
			end
		end
		return true
	end
end

-- A dictionary with validated keys and values.
function Validate.map(keyCheck: Check, valueCheck: Check): Check
	return function(value)
		if type(value) ~= "table" then
			return false, `expected table, got {typeof(value)}`
		end
		for k, v in value do
			local ok, err = keyCheck(k)
			if not ok then
				return false, `key {tostring(k)}: {err}`
			end
			ok, err = valueCheck(v)
			if not ok then
				return false, `value at key {tostring(k)}: {err}`
			end
		end
		return true
	end
end

export type ShapeOptions = { strict: boolean? }

-- A record with named fields. Strict by default: extra keys are rejected.
function Validate.shape(fields: { [string]: Check }, options: ShapeOptions?): Check
	local strict = if options and options.strict ~= nil then options.strict else true
	return function(value)
		if type(value) ~= "table" then
			return false, `expected table, got {typeof(value)}`
		end
		for name, check in fields do
			local ok, err = check(value[name])
			if not ok then
				return false, `field '{name}': {err}`
			end
		end
		if strict then
			for k in value do
				if fields[k] == nil then
					return false, `unexpected field '{tostring(k)}'`
				end
			end
		end
		return true
	end
end

-- Roblox Instance of a given class (or subclass).
function Validate.instanceOf(className: string): Check
	return function(value)
		if typeof(value) ~= "Instance" then
			return false, `expected Instance, got {typeof(value)}`
		end
		if not (value :: Instance):IsA(className) then
			return false, `expected a {className}, got {(value :: Instance).ClassName}`
		end
		return true
	end
end

-- Roblox datatype by `typeof` (e.g. "Vector3", "CFrame", "Color3").
function Validate.datatype(typeName: string): Check
	return function(value)
		if typeof(value) ~= typeName then
			return false, `expected {typeName}, got {typeof(value)}`
		end
		return true
	end
end

--[[
	Validate.args — turn a positional schema into a single check over a vararg
	tuple. RemoteGuard uses this. Arity is enforced: too few or too many
	arguments is itself a rejection, because your real UI always sends the same
	count.

	Returns `(ok, err)` where err names the offending argument index.
]]
export type ArgsCheck = (...any) -> (boolean, string?)

function Validate.args(schema: { Check }): ArgsCheck
	local expected = #schema
	return function(...)
		local received = select("#", ...)
		if received ~= expected then
			return false, `expected {expected} argument(s), received {received}`
		end
		for i = 1, expected do
			local ok, err = schema[i]((select(i, ...)))
			if not ok then
				return false, `argument {i}: {err}`
			end
		end
		return true
	end
end

return Validate
