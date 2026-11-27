--!strict
--[[
	Aegis.Log — structured, level-filtered logging with a pluggable sink.

	Security tooling that prints free-form strings is useless at 3am when you are
	triaging a live dupe. Aegis logs structured records (an event name plus a data
	table) so you can route them to the Developer Console, an analytics endpoint,
	or a DataStore audit log by swapping one function.

	The default sink prints a compact, grep-able line. Replace `Log.sink` to send
	records wherever you actually watch them.
]]

local Log = {}

export type Level = "debug" | "info" | "warn" | "critical"

local LEVEL_ORDER: { [Level]: number } = {
	debug = 10,
	info = 20,
	warn = 30,
	critical = 40,
}

export type Record = {
	level: Level,
	event: string,
	data: { [string]: any },
	clock: number,
}

-- Minimum level that is emitted. Raise to "warn" in production if info is noisy.
Log.minLevel = "info" :: Level

-- Replace this to route records elsewhere. Must not yield.
Log.sink = function(record: Record)
	local parts = { `[Aegis/{string.upper(record.level)}] {record.event}` }
	for k, v in record.data do
		table.insert(parts, `{k}={tostring(v)}`)
	end
	-- warn() surfaces in the Developer Console's error channel; print for info.
	if record.level == "warn" or record.level == "critical" then
		warn(table.concat(parts, " "))
	else
		print(table.concat(parts, " "))
	end
end

local function emit(level: Level, event: string, data: { [string]: any }?)
	if LEVEL_ORDER[level] < LEVEL_ORDER[Log.minLevel] then
		return
	end
	Log.sink({
		level = level,
		event = event,
		data = data or {},
		clock = os.clock(),
	})
end

function Log.debug(event: string, data: { [string]: any }?)
	emit("debug", event, data)
end

function Log.info(event: string, data: { [string]: any }?)
	emit("info", event, data)
end

function Log.warn(event: string, data: { [string]: any }?)
	emit("warn", event, data)
end

function Log.critical(event: string, data: { [string]: any }?)
	emit("critical", event, data)
end

return Log
